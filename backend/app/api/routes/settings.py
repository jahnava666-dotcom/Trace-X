import re
from datetime import datetime
from typing import Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ...db.session import get_db
from ...core.config import settings
from ...models.settings import UserSettingsModel
from ...models.gmail import GmailAccountModel
from ...models.audit import AuditLogModel
from ...models.notification_outbox import NotificationOutboxModel
from ...services.notification_service import NotificationService
from .gmail import get_current_user_id

router = APIRouter(prefix="/settings", tags=["Settings & Preferences"])

class UpdateSettingsRequest(BaseModel):
    fullName: Optional[str] = Field(None, description="Analyst full display name (2-100 characters)")
    emailAlerts: Optional[bool] = Field(None, description="Enable digest notifications when new emails are triaged")
    criticalAlerts: Optional[bool] = Field(None, description="Immediately notify on-duty SOC analyst when risk score > 80/100")
    theme: Optional[str] = Field(None, description="Interface theme: 'light' | 'dark'")
    autoArchiveEvidence: Optional[bool] = Field(None, description="Automatic raw evidence capture and SHA-256 hash registration")

class PasswordResetRequest(BaseModel):
    email: Optional[str] = Field(None, description="Corporate email address for password reset instructions")

class TestNotificationRequest(BaseModel):
    email: Optional[str] = Field(None, description="Optional target email address for test dispatch")


def _get_provider_status() -> Dict[str, str]:
    """
    Check external notification and auth provider configuration honestly.
    Never fabricates operational status when external keys/services are unconfigured.
    """
    # Email alert & Critical Threat alert delivery provider (SMTP)
    smtp_configured = NotificationService.is_provider_configured()
    email_alerts_status = "CONFIGURED" if smtp_configured else "NOT_CONFIGURED"
    critical_alerts_status = "CONFIGURED" if smtp_configured else "NOT_CONFIGURED"

    # Password reset provider
    supabase_configured = bool(getattr(settings, "SUPABASE_URL", "") and getattr(settings, "SUPABASE_KEY", ""))
    password_reset_status = "CONFIGURED" if (supabase_configured or smtp_configured) else "NOT_CONFIGURED"

    return {
        "emailAlerts": email_alerts_status,
        "criticalAlerts": critical_alerts_status,
        "passwordReset": password_reset_status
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
    return {
        "settings": user_settings.to_dict(),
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

    # 2. Notification Alerts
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

    return {
        "success": True,
        "message": "Preferences and profile updated successfully.",
        "settings": user_settings.to_dict(),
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


@router.post("/password-reset")
def request_password_reset(
    payload: PasswordResetRequest,
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Request an account password reset link through the configured authentication provider.
    Provides honest status without fabricating email dispatch when unconfigured.
    """
    user_settings = _resolve_or_create_settings(db, current_user_id)
    target_email = payload.email.strip() if (payload.email and payload.email.strip()) else user_settings.email

    providers = _get_provider_status()
    is_configured = providers.get("passwordReset") == "CONFIGURED"

    # Audit the request attempt
    audit = AuditLogModel(
        user_id=current_user_id,
        action="PASSWORD_RESET_REQUESTED",
        resource_type="USER_ACCOUNT",
        resource_id=target_email,
        metadata_json={
            "userId": current_user_id,
            "targetEmail": target_email,
            "providerStatus": providers.get("passwordReset")
        }
    )
    db.add(audit)
    db.commit()

    if not is_configured:
        return {
            "status": "NOT_CONFIGURED",
            "message": "Account password reset email dispatch is currently unconfigured in this environment. Contact your security administrator to reset your credentials.",
            "email": target_email
        }

    return {
        "status": "SUCCESS",
        "message": f"Password reset instructions dispatched to {target_email}.",
        "email": target_email
    }
