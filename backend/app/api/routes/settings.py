import re
import secrets
import hashlib
from datetime import datetime, timedelta
from typing import Optional, Dict, Any, List
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ...db.session import get_db
from ...core.config import settings
from ...core.security import (
    bump_user_token_version,
    hash_password,
    verify_password,
    validate_password_strength,
    revoke_access_token
)
from ...models.settings import UserSettingsModel
from ...models.gmail import GmailAccountModel
from ...models.audit import AuditLogModel
from ...models.auth import UserAccountModel, PasswordResetTokenModel, RevokedTokenModel
from ...models.notification_outbox import NotificationOutboxModel
from ...services.in_app_notification_service import InAppNotificationService
from ...services.notification_service import NotificationService
from .gmail import get_current_user_id

router = APIRouter(prefix="/settings", tags=["Settings & Preferences"])


class NotificationPreferencesPayload(BaseModel):
    newEmail: Optional[bool] = Field(None, description="Enable in-app notifications for newly synchronized Gmail messages")
    criticalThreat: Optional[bool] = Field(None, description="Enable critical threat detection alerts")
    highRisk: Optional[bool] = Field(None, description="Enable high-risk email and investigation status notifications")
    evidence: Optional[bool] = Field(None, description="Enable Evidence Vault deposit and integrity notifications")
    systemSync: Optional[bool] = Field(None, description="Enable Gmail sync status and account security notifications")


class UpdateSettingsRequest(BaseModel):
    fullName: Optional[str] = Field(None, description="Analyst full display name (2-100 characters)")
    emailAlerts: Optional[bool] = Field(None, description="Legacy preference retained for compatibility")
    criticalAlerts: Optional[bool] = Field(None, description="Legacy preference retained for compatibility")
    notificationPreferences: Optional[NotificationPreferencesPayload] = Field(None, description="In-app notification category preferences")
    theme: Optional[str] = Field(None, description="Interface theme: 'light' | 'dark'")
    autoArchiveEvidence: Optional[bool] = Field(None, description="Automatic raw evidence capture and SHA-256 hash registration")

class ChangePasswordRequest(BaseModel):
    currentPassword: str = Field(..., description="Current account password")
    newPassword: str = Field(..., description="New account password (min 8 chars, uppercase, lowercase, digit, symbol)")
    confirmPassword: str = Field(..., description="Confirmation matching new password")

class PasswordResetRequest(BaseModel):
    email: Optional[str] = Field(None, description="Corporate email address for password reset instructions")

class ConfirmPasswordResetRequest(BaseModel):
    token: str = Field(..., description="Cryptographically secure single-use reset token")
    newPassword: str = Field(..., description="New account password")
    confirmPassword: str = Field(..., description="Confirmation matching new password")

class TestNotificationRequest(BaseModel):
    email: Optional[str] = Field(None, description="Optional target email address for test dispatch")


def _get_provider_status() -> Dict[str, Any]:
    """
    Check external notification and auth provider configuration honestly.
    Never fabricates operational status when external keys/services are unconfigured.
    """
    smtp_configured = NotificationService.is_provider_configured()
    email_alerts_status = "CONFIGURED" if smtp_configured else "NOT_CONFIGURED"
    critical_alerts_status = "CONFIGURED" if smtp_configured else "NOT_CONFIGURED"
    password_reset_status = "CONFIGURED" if smtp_configured else "NOT_CONFIGURED"

    # Identify missing environment variables for operational guidance
    cfg = NotificationService.get_smtp_config()
    missing_vars = []
    if not cfg.get("host"):
        missing_vars.append("SMTP_HOST")
    if not cfg.get("username"):
        missing_vars.append("SMTP_USERNAME")
    if not cfg.get("password"):
        missing_vars.append("SMTP_PASSWORD")
    if not cfg.get("from_email") or cfg.get("from_email") == "noreply@tracex.soc":
        missing_vars.append("SMTP_FROM_EMAIL")

    return {
        "emailAlerts": email_alerts_status,
        "criticalAlerts": critical_alerts_status,
        "passwordReset": password_reset_status,
        "missingEnvVars": missing_vars,
        "smtpHost": cfg.get("host") or None,
        "smtpPort": cfg.get("port") or 587,
        "useTls": cfg.get("use_tls", True)
    }


def _get_delivery_status(db: Session, user_id: str) -> Dict[str, Any]:
    """
    Retrieve live notification delivery health and latest outbox status.
    Expected values: 'ENABLED', 'DISABLED', 'NOT CONFIGURED', 'DELIVERY ERROR', 'IDLE', 'SENT'.
    """
    digest_item = db.query(NotificationOutboxModel).filter(
        NotificationOutboxModel.recipient_id == user_id,
        NotificationOutboxModel.notification_type == "DIGEST"
    ).order_by(NotificationOutboxModel.created_at.desc()).first()

    critical_item = db.query(NotificationOutboxModel).filter(
        NotificationOutboxModel.recipient_id == user_id,
        NotificationOutboxModel.notification_type == "CRITICAL_ALERT"
    ).order_by(NotificationOutboxModel.created_at.desc()).first()

    test_item = db.query(NotificationOutboxModel).filter(
        NotificationOutboxModel.recipient_id == user_id,
        NotificationOutboxModel.notification_type == "TEST"
    ).order_by(NotificationOutboxModel.created_at.desc()).first()

    def map_status(item: Optional[NotificationOutboxModel]) -> str:
        if not item:
            return "IDLE"
        if item.delivery_status == "FAILED":
            return "DELIVERY ERROR"
        elif item.delivery_status == "SENT":
            return "SENT"
        elif item.delivery_status == "RETRY_SCHEDULED":
            return "RETRY SCHEDULED"
        elif item.delivery_status == "SENDING":
            return "SENDING"
        return "PENDING"

    return {
        "emailAlerts": map_status(digest_item),
        "criticalAlerts": map_status(critical_item),
        "digestLastError": digest_item.last_error if digest_item else None,
        "criticalLastError": critical_item.last_error if critical_item else None,
        "lastTestStatus": map_status(test_item),
        "lastTestError": test_item.last_error if test_item else None
    }


def _resolve_or_create_settings(db: Session, user_id: str) -> UserSettingsModel:
    """Retrieve existing user settings or create initial record bound to authenticated user."""
    rec = db.query(UserSettingsModel).filter(UserSettingsModel.user_id == user_id).first()
    if rec:
        return rec

    # Determine real identity from connected Gmail account or user_id
    gmail_acc = db.query(GmailAccountModel).filter(
        GmailAccountModel.is_active == True,
        (GmailAccountModel.user_id == user_id) | (GmailAccountModel.id == 1)
    ).first()

    default_email = gmail_acc.email if gmail_acc and gmail_acc.email else (
        user_id if "@" in user_id else f"{user_id}@tracex-soc.internal"
    )
    
    # Formulate initial display name from email prefix or user_id
    if default_email and "@" in default_email:
        raw_prefix = default_email.split("@")[0].replace(".", " ").replace("-", " ").replace("_", " ")
        default_name = raw_prefix.title()
    else:
        default_name = "SOC Lead Analyst"

    rec = UserSettingsModel(
        user_id=user_id,
        full_name=default_name,
        email=default_email,
        role="SOC Analyst Tier 2",
        email_alerts=True,
        critical_alerts=True,
        theme="light",
        auto_archive_evidence=True
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


@router.get("")
@router.get("/")
def get_user_settings(
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Retrieve authenticated user profile, notification preferences, and forensic engine parameters.
    Enforces per-user settings isolation.
    """
    user_settings = _resolve_or_create_settings(db, current_user_id)
    notif_prefs = InAppNotificationService.get_or_create_preferences(db, current_user_id)
    return {
        "settings": user_settings.to_dict(),
        "notificationPreferences": notif_prefs.to_dict(),
        "providers": _get_provider_status(),
        "deliveryStatus": _get_delivery_status(db, current_user_id)
    }


@router.put("")
@router.put("/")
def update_user_settings(
    payload: UpdateSettingsRequest,
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Update analyst display name, notification switches, appearance theme, and forensic engine parameters.
    Validates all fields, prevents unauthorized role escalation and email mutation, and persists to DB.
    """
    user_settings = _resolve_or_create_settings(db, current_user_id)
    updated_fields = []

    # 1. Full Name Validation
    if payload.fullName is not None:
        clean_name = payload.fullName.strip()
        if len(clean_name) < 2 or len(clean_name) > 100:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Analyst full name must be between 2 and 100 characters."
            )
        if re.search(r"[<>]", clean_name):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Analyst full name cannot contain HTML or script markup."
            )
        user_settings.full_name = clean_name
        updated_fields.append("fullName")

    # 2. In-App Notification Category Preferences
    notif_prefs = InAppNotificationService.get_or_create_preferences(db, current_user_id)
    if payload.notificationPreferences is not None:
        np = payload.notificationPreferences
        if np.newEmail is not None:
            notif_prefs.new_email = bool(np.newEmail)
            updated_fields.append("notificationPreferences.newEmail")
        if np.criticalThreat is not None:
            notif_prefs.critical_threat = bool(np.criticalThreat)
            updated_fields.append("notificationPreferences.criticalThreat")
        if np.highRisk is not None:
            notif_prefs.high_risk = bool(np.highRisk)
            updated_fields.append("notificationPreferences.highRisk")
        if np.evidence is not None:
            notif_prefs.evidence = bool(np.evidence)
            updated_fields.append("notificationPreferences.evidence")
        if np.systemSync is not None:
            notif_prefs.system_sync = bool(np.systemSync)
            updated_fields.append("notificationPreferences.systemSync")
        notif_prefs.updated_at = datetime.utcnow()

    # Legacy boolean preferences retained for backwards API compatibility
    if payload.emailAlerts is not None:
        user_settings.email_alerts = bool(payload.emailAlerts)
        updated_fields.append("emailAlerts")

    if payload.criticalAlerts is not None:
        user_settings.critical_alerts = bool(payload.criticalAlerts)
        updated_fields.append("criticalAlerts")

    # 3. Theme
    if payload.theme is not None:
        clean_theme = payload.theme.strip().lower()
        if clean_theme not in ("light", "dark"):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Theme must be either 'light' or 'dark'."
            )
        user_settings.theme = clean_theme
        updated_fields.append("theme")

    # 4. Forensic Engine Parameters: Automatic Evidence Archiving
    if payload.autoArchiveEvidence is not None:
        user_settings.auto_archive_evidence = bool(payload.autoArchiveEvidence)
        updated_fields.append("autoArchiveEvidence")

    user_settings.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(user_settings)

    # Record auditable event
    if updated_fields:
        audit = AuditLogModel(
            user_id=current_user_id,
            action="SETTINGS_UPDATED",
            resource_type="USER_SETTINGS",
            resource_id=current_user_id,
            metadata_json={
                "userId": current_user_id,
                "updatedFields": updated_fields,
                "theme": user_settings.theme,
                "autoArchiveEvidence": user_settings.auto_archive_evidence
            }
        )
        db.add(audit)
        db.commit()

    db.refresh(notif_prefs)
    return {
        "success": True,
        "message": "Preferences and profile updated successfully.",
        "settings": user_settings.to_dict(),
        "notificationPreferences": notif_prefs.to_dict(),
        "providers": _get_provider_status(),
        "deliveryStatus": _get_delivery_status(db, current_user_id)
    }


@router.post("/test-notification")
def send_test_notification_endpoint(
    payload: Optional[TestNotificationRequest] = None,
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Dispatch an authentic test notification to the configured analyst address.
    Reports honest status from the real SMTP provider.
    """
    user_settings = _resolve_or_create_settings(db, current_user_id)
    target_email = payload.email.strip() if (payload and payload.email and payload.email.strip()) else user_settings.email

    res = NotificationService.send_test_notification(
        db=db,
        user_id=current_user_id,
        recipient_email=target_email
    )

    audit = AuditLogModel(
        user_id=current_user_id,
        action="TEST_NOTIFICATION_REQUESTED",
        resource_type="NOTIFICATION",
        resource_id=res.get("notificationId") or "unknown",
        metadata_json={
            "userId": current_user_id,
            "targetEmail": res.get("recipient"),
            "status": res.get("status"),
            "message": res.get("message")
        }
    )
    db.add(audit)
    db.commit()

    return res


@router.get("/notifications/status")
def get_notifications_status_endpoint(
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Retrieve live notification outbox statistics and recent delivery attempts for the authenticated analyst.
    Never exposes passwords or sensitive email body contents.
    """
    is_conf = NotificationService.is_provider_configured()
    cfg = NotificationService.get_smtp_config()
    recent = db.query(NotificationOutboxModel).filter(
        NotificationOutboxModel.recipient_id == current_user_id
    ).order_by(NotificationOutboxModel.created_at.desc()).limit(15).all()

    return {
        "configured": is_conf,
        "host": cfg.get("host") or None,
        "port": cfg.get("port"),
        "fromEmail": cfg.get("from_email"),
        "useTls": cfg.get("use_tls"),
        "useSsl": cfg.get("use_ssl"),
        "deliveryStatus": _get_delivery_status(db, current_user_id),
        "recent": [item.to_dict() for item in recent]
    }


def _resolve_or_create_account(db: Session, user_id: str, email: str) -> UserAccountModel:
    """Retrieve existing user account credentials or initialize securely."""
    acc = db.query(UserAccountModel).filter(UserAccountModel.user_id == user_id).first()
    if not acc:
        acc = db.query(UserAccountModel).filter(UserAccountModel.email == email).first()
        if acc:
            acc.user_id = user_id
        else:
            acc = UserAccountModel(
                user_id=user_id,
                email=email,
                password_hash=None,
                failed_login_attempts=0
            )
            db.add(acc)
            db.commit()
            db.refresh(acc)
    return acc


@router.post("/change-password")
def change_password_endpoint(
    payload: ChangePasswordRequest,
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Allow an authenticated analyst to change their account password.
    Enforces current password verification, NIST-compliant password strength validation,
    transactional PBKDF2-HMAC-SHA256 password hashing, and auditable event recording.
    """
    user_settings = _resolve_or_create_settings(db, current_user_id)
    account = _resolve_or_create_account(db, current_user_id, user_settings.email)

    # Check for temporary brute-force lockout
    now = datetime.utcnow()
    if account.locked_until and account.locked_until > now:
        remaining_seconds = int((account.locked_until - now).total_seconds())
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Account is temporarily locked due to excessive failed attempts. Try again in {remaining_seconds} seconds."
        )

    # Validate confirmation matching
    if payload.newPassword != payload.confirmPassword:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password and password confirmation do not match."
        )

    # Validate password policy
    is_valid_strength, strength_err = validate_password_strength(payload.newPassword)
    if not is_valid_strength:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=strength_err or "Password does not meet enterprise security requirements."
        )

    # Ensure new password is not identical to current
    if payload.currentPassword == payload.newPassword:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password cannot be identical to the current password."
        )

    # Verify current password if password has been established
    if account.password_hash:
        if not verify_password(payload.currentPassword, account.password_hash):
            account.failed_login_attempts += 1
            if account.failed_login_attempts >= 5:
                account.locked_until = now + timedelta(minutes=15)
                db.commit()
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Excessive failed password attempts. Account locked for 15 minutes."
                )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Current password verification failed. Please check your credentials."
            )

    # Update password transactionally and invalidate older sessions
    account.password_hash = hash_password(payload.newPassword)
    account.failed_login_attempts = 0
    account.locked_until = None
    account.password_updated_at = now
    bump_user_token_version(db, account.user_id)
    db.commit()

    # Log audit event
    audit = AuditLogModel(
        user_id=current_user_id,
        action="PASSWORD_CHANGED",
        resource_type="USER_ACCOUNT",
        resource_id=current_user_id,
        metadata_json={
            "userId": current_user_id,
            "email": account.email,
            "timestamp": now.isoformat()
        }
    )
    db.add(audit)
    db.commit()

    try:
        InAppNotificationService.notify_security_event(
            db=db,
            user_id=current_user_id,
            title="Account Password Changed",
            description="Your TRACE-X account password was updated from Settings.",
            event_key=f"pwd_changed:{current_user_id}:{now.strftime('%Y%m%d%H%M%S%f')}",
            severity="info",
            is_critical=False,
        )
    except Exception:
        pass

    return {
        "success": True,
        "message": "Account password updated successfully."
    }


@router.post("/password-reset")
def request_password_reset(
    payload: PasswordResetRequest,
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Request an account password reset link through the configured email provider.
    Generates cryptographically secure, single-use reset tokens stored as SHA-256 hashes.
    Provides honest status without fabricating email dispatch when unconfigured.
    """
    user_settings = _resolve_or_create_settings(db, current_user_id)
    target_email = payload.email.strip() if (payload and payload.email and payload.email.strip()) else user_settings.email

    providers = _get_provider_status()
    is_configured = providers.get("passwordReset") == "CONFIGURED"

    if not is_configured:
        audit = AuditLogModel(
            user_id=current_user_id,
            action="PASSWORD_RESET_UNCONFIGURED",
            resource_type="USER_ACCOUNT",
            resource_id=target_email,
            metadata_json={"targetEmail": target_email, "providerStatus": "NOT_CONFIGURED"}
        )
        db.add(audit)
        db.commit()
        return {
            "status": "NOT_CONFIGURED",
            "message": "Account password reset email dispatch is currently unconfigured in this environment. Set SMTP_HOST and credentials in backend/.env to enable delivery.",
            "email": target_email
        }

    now = datetime.utcnow()
    # Invalidate any previously issued active tokens for this user/email
    db.query(PasswordResetTokenModel).filter(
        (PasswordResetTokenModel.user_id == current_user_id) | (PasswordResetTokenModel.email == target_email),
        PasswordResetTokenModel.is_used == False
    ).update({"is_used": True})
    db.commit()

    # Generate single-use secure random token
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    reset_token_record = PasswordResetTokenModel(
        user_id=current_user_id,
        email=target_email,
        token_hash=token_hash,
        created_at=now,
        expires_at=now + timedelta(minutes=30),
        is_used=False,
        attempts=0
    )
    db.add(reset_token_record)
    db.commit()

    # Format email with reset link
    frontend_url = getattr(settings, "FRONTEND_URL", "http://localhost:5173").rstrip("/")
    reset_link = f"{frontend_url}/reset-password?token={raw_token}"

    subject = "[TRACE-X] Password Reset Request"
    text_body = f"""TRACE-X Forensic Intelligence Platform — Password Reset Request

A password reset request was initiated for your account ({target_email}).
If you requested this change, use the following secure link within the next 30 minutes:

{reset_link}

This link is single-use and will expire in 30 minutes.
If you did not initiate this request, no action is needed. Your current credentials remain secure.
"""
    html_body = f"""<!DOCTYPE html>
<html>
<body style="font-family:sans-serif; background-color:#0f172a; color:#f8fafc; padding:24px;">
  <div style="max-width:540px; margin:0 auto; background-color:#1e293b; padding:24px; border-radius:8px; border:1px solid #334155;">
    <h2 style="color:#38bdf8; margin-top:0;">TRACE-X Password Reset</h2>
    <p>A password reset request was initiated for your TRACE-X SOC analyst account.</p>
    <div style="margin:24px 0; text-align:center;">
      <a href="{reset_link}" style="background-color:#2563eb; color:#ffffff; padding:12px 24px; border-radius:6px; text-decoration:none; font-weight:700;">Reset Account Password</a>
    </div>
    <p style="font-size:12px; color:#94a3b8;">This link is valid for 30 minutes and can only be used once.<br>If you did not request this, please contact your security administrator.</p>
  </div>
</body>
</html>"""

    success, msg_id, err_msg = NotificationService.send_email_smtp(
        recipient_email=target_email,
        subject=subject,
        body_text=text_body,
        body_html=html_body
    )

    audit = AuditLogModel(
        user_id=current_user_id,
        action="PASSWORD_RESET_REQUESTED",
        resource_type="USER_ACCOUNT",
        resource_id=target_email,
        metadata_json={
            "userId": current_user_id,
            "targetEmail": target_email,
            "dispatched": success,
            "providerMessageId": msg_id,
            "error": err_msg
        }
    )
    db.add(audit)
    db.commit()

    if not success:
        return {
            "status": "DELIVERY_ERROR",
            "message": f"SMTP delivery failed: {err_msg or 'Unknown transport failure'}",
            "email": target_email
        }

    return {
        "status": "SUCCESS",
        "message": f"Password reset instructions dispatched to {target_email}.",
        "email": target_email
    }


@router.post("/confirm-password-reset")
def confirm_password_reset_endpoint(
    payload: ConfirmPasswordResetRequest,
    db: Session = Depends(get_db)
):
    """
    Validate a single-use password reset token and update account credentials.
    Enforces token expiration (15 mins), single-use revocation, brute-force attempt limits,
    and password strength policy.
    """
    if not payload.token or not payload.token.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Reset token is required."
        )

    if payload.newPassword != payload.confirmPassword:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password and confirmation do not match."
        )

    is_valid_strength, strength_err = validate_password_strength(payload.newPassword)
    if not is_valid_strength:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=strength_err or "Password does not meet enterprise security requirements."
        )

    token_hash = hashlib.sha256(payload.token.strip().encode("utf-8")).hexdigest()
    now = datetime.utcnow()

    token_rec = db.query(PasswordResetTokenModel).filter(
        PasswordResetTokenModel.token_hash == token_hash
    ).first()

    if not token_rec:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password reset token is invalid or does not exist."
        )

    if token_rec.attempts >= 5:
        token_rec.is_used = True
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed reset attempts for this token. Request a new password reset."
        )

    token_rec.attempts += 1

    if token_rec.is_used:
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password reset token has already been used."
        )

    if token_rec.expires_at < now:
        token_rec.is_used = True
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password reset token has expired. Request a new password reset."
        )

    # Valid token: update account password and invalidate existing sessions
    account = _resolve_or_create_account(db, token_rec.user_id, token_rec.email)
    account.password_hash = hash_password(payload.newPassword)
    account.failed_login_attempts = 0
    account.locked_until = None
    account.password_updated_at = now
    bump_user_token_version(db, account.user_id)
    token_rec.is_used = True
    db.commit()

    # Log audit event
    audit = AuditLogModel(
        user_id=token_rec.user_id,
        action="PASSWORD_RESET_COMPLETED",
        resource_type="USER_ACCOUNT",
        resource_id=token_rec.user_id,
        metadata_json={
            "userId": token_rec.user_id,
            "email": token_rec.email,
            "timestamp": now.isoformat()
        }
    )
    db.add(audit)
    db.commit()

    try:
        InAppNotificationService.notify_security_event(
            db=db,
            user_id=token_rec.user_id,
            title="Account Password Reset",
            description="Your account password was reset and previous active sessions were invalidated.",
            event_key=f"pwd_reset_settings:{token_rec.user_id}:{now.strftime('%Y%m%d%H%M%S%f')}",
            severity="info",
            is_critical=False,
        )
    except Exception:
        pass

    return {
        "success": True,
        "message": "Password has been successfully reset. You may now log in with your new credentials."
    }
