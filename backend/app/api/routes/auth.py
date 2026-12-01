import hashlib
import re
import secrets
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from ...core.config import settings
from ...core.security import (
    bump_user_token_version,
    create_access_token,
    get_user_token_version,
    hash_password,
    revoke_access_token,
    validate_password_strength,
    verify_access_token,
    verify_password,
)
from ...db.session import get_db
from ...models.audit import AuditLogModel
from ...models.auth import (
    PasswordResetRateLimitModel,
    PasswordResetTokenModel,
    UserAccountModel,
)
from ...models.settings import UserSettingsModel
from ...services.in_app_notification_service import InAppNotificationService
from ...services.notification_service import NotificationService, validate_email_address

router = APIRouter(prefix="/auth", tags=["Authentication & Password Recovery"])

RESET_TOKEN_EXPIRY_MINUTES = 30
RESET_RATE_LIMIT_WINDOW_MINUTES = 15
RESET_RATE_LIMIT_MAX_PER_EMAIL = 3
RESET_RATE_LIMIT_MAX_PER_IP = 15


class RegisterRequest(BaseModel):
    fullName: str = Field(..., description="Analyst full name (2-100 characters)")
    email: str = Field(..., description="Registered email address")
    password: str = Field(..., description="Account password meeting strength requirements")


class LoginRequest(BaseModel):
    email: str = Field(..., description="Registered email address")
    password: str = Field(..., description="Account password")


class ForgotPasswordRequest(BaseModel):
    email: str = Field(..., description="Registered email address for password recovery")


class ResetPasswordConfirmRequest(BaseModel):
    token: str = Field(..., description="Single-use password reset token")
    newPassword: str = Field(..., description="New account password")
    confirmPassword: str = Field(..., description="Password confirmation")


def _extract_request_token(
    authorization: Optional[str],
    x_tracex_auth: Optional[str],
    request: Optional[Request],
) -> Optional[str]:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    if x_tracex_auth:
        return x_tracex_auth.strip()
    if request and request.cookies.get("tracex_session"):
        return request.cookies.get("tracex_session").strip()
    return None


def _set_session_cookie(response: Response, request: Optional[Request], token: str) -> None:
    is_prod = getattr(settings, "ENVIRONMENT", "development").lower() == "production"
    scheme = request.url.scheme if request else "http"
    response.set_cookie(
        key="tracex_session",
        value=token,
        max_age=86400,
        httponly=True,
        secure=is_prod or scheme == "https",
        samesite="lax",
        path="/",
    )


def _get_smtp_missing_vars() -> Tuple[bool, List[str]]:
    """
    Verify SMTP provider configuration without leaking credentials.
    Localhost SMTP relays (e.g., 127.0.0.1/localhost) do not require username/password
    if unauthenticated relay mode is used in automated testing.
    """
    cfg = NotificationService.get_smtp_config()
    host = (cfg.get("host") or "").strip()
    username = (cfg.get("username") or "").strip()
    password = cfg.get("password") or ""
    from_email = (cfg.get("from_email") or "").strip()

    missing: List[str] = []
    if not host:
        missing.append("SMTP_HOST")

    is_local_relay = host.lower() in {"localhost", "127.0.0.1", "::1"}
    if not is_local_relay:
        if not username:
            missing.append("SMTP_USERNAME")
        if not password:
            missing.append("SMTP_PASSWORD")

    if not from_email or from_email == "noreply@tracex.soc":
        missing.append("SMTP_FROM_EMAIL")

    configured = bool(host) and (is_local_relay or bool(username and password))
    return configured, missing


def _get_or_create_user_settings(
    db: Session,
    user_id: str,
    email: str,
    full_name: Optional[str] = None,
) -> UserSettingsModel:
    rec = db.query(UserSettingsModel).filter(UserSettingsModel.user_id == user_id).first()
    if rec:
        return rec

    derived_name = full_name
    if not derived_name:
        prefix = email.split("@")[0].replace(".", " ").replace("-", " ").replace("_", " ")
        derived_name = prefix.title() or "SOC Lead Analyst"

    rec = UserSettingsModel(
        user_id=user_id,
        full_name=derived_name,
        email=email,
        role="SOC Analyst Tier 2",
        email_alerts=True,
        critical_alerts=True,
        theme="light",
        auto_archive_evidence=True,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


def _get_client_ip(request: Optional[Request]) -> str:
    if not request:
        return "unknown"
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    if request.client and request.client.host:
        return request.client.host[:64]
    return "unknown"


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register_account(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """
    Register a new TRACE-X SOC analyst account with PBKDF2-HMAC-SHA256 password hashing.
    Issues an HMAC-SHA256 signed session token and HttpOnly cookie.
    """
    clean_name = (payload.fullName or "").strip()
    if len(clean_name) < 2 or len(clean_name) > 100:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Analyst full name must be between 2 and 100 characters.",
        )
    if re.search(r"[<>]", clean_name):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Analyst full name cannot contain HTML or script markup.",
        )

    raw_email = (payload.email or "").strip().lower()
    if not validate_email_address(raw_email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please enter a valid email address.",
        )

    is_strong, strength_err = validate_password_strength(payload.password or "")
    if not is_strong:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=strength_err or "Password does not meet security policy requirements.",
        )

    existing = (
        db.query(UserAccountModel)
        .filter(func.lower(UserAccountModel.email) == raw_email)
        .first()
    )
    if existing and existing.password_hash:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    now = datetime.utcnow()
    pw_hash = hash_password(payload.password)

    if existing:
        existing.password_hash = pw_hash
        existing.failed_login_attempts = 0
        existing.locked_until = None
        existing.password_updated_at = now
        account = existing
        token_ver = bump_user_token_version(db, account.user_id)
    else:
        account = UserAccountModel(
            user_id=raw_email,
            email=raw_email,
            password_hash=pw_hash,
            failed_login_attempts=0,
            locked_until=None,
            password_updated_at=now,
            created_at=now,
        )
        db.add(account)
        token_ver = get_user_token_version(db, raw_email)

    db.commit()
    db.refresh(account)

    user_settings = _get_or_create_user_settings(
        db, user_id=account.user_id, email=account.email, full_name=clean_name
    )
    if clean_name and user_settings.full_name != clean_name:
        user_settings.full_name = clean_name
        user_settings.updated_at = now
        db.commit()

    role = user_settings.role or "SOC Analyst Tier 2"
    token = create_access_token(
        user_id=account.user_id,
        role="analyst",
        expires_in_seconds=86400,
        token_version=token_ver,
    )
    _set_session_cookie(response, request, token)

    db.add(
        AuditLogModel(
            user_id=account.user_id,
            action="USER_REGISTERED",
            resource_type="USER_ACCOUNT",
            resource_id=account.user_id,
            metadata_json={"email": account.email, "timestamp": now.isoformat()},
        )
    )
    db.commit()

    try:
        InAppNotificationService.notify_security_event(
            db=db,
            user_id=account.user_id,
            title="Analyst Account Registered",
            description=f"Your TRACE-X analyst account ({account.email}) was created and secured.",
            event_key=f"register:{account.user_id}:{now.strftime('%Y%m%d%H%M%S%f')}",
            severity="success",
            is_critical=False,
        )
    except Exception:
        pass

    return {
        "success": True,
        "accessToken": token,
        "tokenType": "Bearer",
        "expiresIn": 86400,
        "user": {
            "id": account.user_id,
            "email": account.email,
            "fullName": user_settings.full_name,
            "role": role,
        },
    }


@router.post("/login")
def login_account(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """
    Authenticate an analyst using PBKDF2-HMAC-SHA256 verification and brute-force lockout controls.
    Issues an HMAC-SHA256 signed session token and HttpOnly cookie.
    """
    raw_email = (payload.email or "").strip().lower()
    if not validate_email_address(raw_email) or not payload.password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please enter both a valid email address and password.",
        )

    now = datetime.utcnow()
    account = (
        db.query(UserAccountModel)
        .filter(func.lower(UserAccountModel.email) == raw_email)
        .first()
    )

    if not account or not account.password_hash:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if account.locked_until and account.locked_until > now:
        remaining = max(1, int((account.locked_until - now).total_seconds()))
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Account temporarily locked due to repeated failed attempts. Try again in {remaining} seconds.",
        )

    if not verify_password(payload.password, account.password_hash):
        account.failed_login_attempts = (account.failed_login_attempts or 0) + 1
        if account.failed_login_attempts >= 5:
            account.locked_until = now + timedelta(minutes=15)
            db.add(
                AuditLogModel(
                    user_id=account.user_id,
                    action="USER_LOGIN_LOCKED",
                    resource_type="USER_ACCOUNT",
                    resource_id=account.user_id,
                    metadata_json={"email": account.email, "failedAttempts": account.failed_login_attempts},
                )
            )
            db.commit()
            try:
                InAppNotificationService.notify_security_event(
                    db=db,
                    user_id=account.user_id,
                    title="Account Temporarily Locked",
                    description="Your analyst account was locked for 15 minutes after 5 failed login attempts.",
                    event_key=f"login_lockout:{account.user_id}:{int(now.timestamp())}",
                    severity="critical",
                    is_critical=True,
                )
            except Exception:
                pass
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts. Account locked for 15 minutes.",
            )
        db.add(
            AuditLogModel(
                user_id=account.user_id,
                action="USER_LOGIN_FAILED",
                resource_type="USER_ACCOUNT",
                resource_id=account.user_id,
                metadata_json={"email": account.email, "failedAttempts": account.failed_login_attempts},
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    account.failed_login_attempts = 0
    account.locked_until = None
    db.commit()

    user_settings = _get_or_create_user_settings(
        db, user_id=account.user_id, email=account.email
    )

    token = create_access_token(
        user_id=account.user_id,
        role="analyst",
        expires_in_seconds=86400,
        token_version=get_user_token_version(db, account.user_id),
    )
    _set_session_cookie(response, request, token)

    db.add(
        AuditLogModel(
            user_id=account.user_id,
            action="USER_LOGIN",
            resource_type="AUTH_SESSION",
            resource_id=account.user_id,
            metadata_json={"email": account.email, "timestamp": now.isoformat()},
        )
    )
    db.commit()

    try:
        InAppNotificationService.notify_security_event(
            db=db,
            user_id=account.user_id,
            title="New Workspace Login",
            description=f"Authenticated session started for {account.email}.",
            event_key=f"login:{account.user_id}:{now.strftime('%Y%m%d%H%M%S%f')}",
            severity="info",
            is_critical=False,
        )
    except Exception:
        pass

    return {
        "success": True,
        "accessToken": token,
        "tokenType": "Bearer",
        "expiresIn": 86400,
        "user": {
            "id": account.user_id,
            "email": account.email,
            "fullName": user_settings.full_name,
            "role": user_settings.role or "SOC Analyst Tier 2",
        },
    }


@router.get("/me")
def get_current_authenticated_user(
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_tracex_auth: Optional[str] = Header(None, alias="X-TraceX-Auth"),
    request: Request = None,
    db: Session = Depends(get_db),
):
    """
    Validate active session token / HttpOnly cookie and return authenticated analyst profile.
    """
    token = _extract_request_token(authorization, x_tracex_auth, request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = verify_access_token(token, db=db)
    if not payload or not payload.get("sub"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired or invalid.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user_id = payload["sub"]
    account = db.query(UserAccountModel).filter(UserAccountModel.user_id == user_id).first()
    email = account.email if account else (user_id if "@" in user_id else f"{user_id}@tracex-soc.internal")
    user_settings = db.query(UserSettingsModel).filter(UserSettingsModel.user_id == user_id).first()
    full_name = (
        user_settings.full_name
        if user_settings and user_settings.full_name
        else email.split("@")[0].replace(".", " ").title()
    )
    role = user_settings.role if user_settings and user_settings.role else "SOC Analyst Tier 2"

    return {
        "authenticated": True,
        "user": {
            "id": user_id,
            "email": email,
            "fullName": full_name,
            "role": role,
        },
    }


@router.post("/forgot-password")
def forgot_password_endpoint(
    payload: ForgotPasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """
    Initiate secure, non-enumerating password recovery via real SMTP email delivery.
    Enforces rate limiting, hashed 30-minute single-use tokens, and honest provider reporting.
    Never exposes raw reset tokens in API responses, logs, or audit records.
    """
    target_email = (payload.email or "").strip().lower()
    if not validate_email_address(target_email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please enter a valid email address.",
        )

    now = datetime.utcnow()
    client_ip = _get_client_ip(request)
    window_start = now - timedelta(minutes=RESET_RATE_LIMIT_WINDOW_MINUTES)

    # Persistent rate limiting per email and client IP (independent of account existence)
    recent_email_count = (
        db.query(PasswordResetRateLimitModel)
        .filter(
            PasswordResetRateLimitModel.email == target_email,
            PasswordResetRateLimitModel.requested_at >= window_start,
        )
        .count()
    )
    recent_ip_count = (
        db.query(PasswordResetRateLimitModel)
        .filter(
            PasswordResetRateLimitModel.client_ip == client_ip,
            PasswordResetRateLimitModel.requested_at >= window_start,
        )
        .count()
    )

    if (
        recent_email_count >= RESET_RATE_LIMIT_MAX_PER_EMAIL
        or (client_ip != "unknown" and recent_ip_count >= RESET_RATE_LIMIT_MAX_PER_IP)
    ):
        db.add(
            AuditLogModel(
                user_id="anonymous",
                action="PASSWORD_RESET_RATE_LIMITED",
                resource_type="USER_ACCOUNT",
                resource_id="rate_limit",
                metadata_json={"clientIp": client_ip, "windowMinutes": RESET_RATE_LIMIT_WINDOW_MINUTES},
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many password recovery requests. Please wait 15 minutes before trying again.",
            headers={"Retry-After": str(RESET_RATE_LIMIT_WINDOW_MINUTES * 60)},
        )

    # Record attempt in persistent rate limit table before checking provider/account
    db.add(
        PasswordResetRateLimitModel(
            email=target_email,
            client_ip=client_ip,
            requested_at=now,
        )
    )
    db.commit()

    # Check honest SMTP email delivery configuration (never fake or simulate email delivery)
    is_configured, missing_vars = _get_smtp_missing_vars()
    if not is_configured:
        db.add(
            AuditLogModel(
                user_id="anonymous",
                action="PASSWORD_RESET_PROVIDER_UNCONFIGURED",
                resource_type="NOTIFICATION_PROVIDER",
                resource_id="smtp",
                metadata_json={"missingEnvVars": missing_vars, "timestamp": now.isoformat()},
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "status": "NOT_CONFIGURED",
                "message": (
                    "Password recovery email delivery is currently unavailable because the SMTP provider "
                    f"is not configured in backend/.env ({', '.join(missing_vars)})."
                ),
                "missingEnvVars": missing_vars,
            },
        )

    generic_response = {
        "status": "SUCCESS",
        "message": "If an account with that email address exists, password recovery instructions have been sent.",
    }

    account = (
        db.query(UserAccountModel)
        .filter(func.lower(UserAccountModel.email) == target_email)
        .first()
    )

    if not account:
        # Generic non-enumerating completion without creating tokens or sending email
        db.add(
            AuditLogModel(
                user_id="anonymous",
                action="PASSWORD_RESET_REQUESTED",
                resource_type="USER_ACCOUNT",
                resource_id="unregistered",
                metadata_json={"accountFound": False, "timestamp": now.isoformat()},
            )
        )
        db.commit()
        return generic_response

    # Invalidate previously issued active tokens for this account/email
    db.query(PasswordResetTokenModel).filter(
        (PasswordResetTokenModel.user_id == account.user_id)
        | (func.lower(PasswordResetTokenModel.email) == target_email),
        PasswordResetTokenModel.is_used == False,
    ).update({"is_used": True}, synchronize_session=False)
    db.commit()

    # Generate high-entropy single-use token and persist ONLY its SHA-256 hash
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    expires_at = now + timedelta(minutes=RESET_TOKEN_EXPIRY_MINUTES)

    reset_rec = PasswordResetTokenModel(
        user_id=account.user_id,
        email=account.email,
        token_hash=token_hash,
        created_at=now,
        expires_at=expires_at,
        is_used=False,
        attempts=0,
    )
    db.add(reset_rec)
    db.commit()
    db.refresh(reset_rec)

    frontend_url = getattr(settings, "FRONTEND_URL", "http://localhost:5173").rstrip("/")
    reset_link = f"{frontend_url}/reset-password?token={raw_token}"

    subject = "[TRACE-X] Password Recovery Request"
    text_body = f"""TRACE-X Forensic Intelligence Platform — Password Recovery

We received a request to reset the password for your TRACE-X analyst account ({account.email}).

Use the secure, single-use recovery link below within the next {RESET_TOKEN_EXPIRY_MINUTES} minutes:
{reset_link}

Security Notice:
- This link can only be used once and expires in {RESET_TOKEN_EXPIRY_MINUTES} minutes.
- If you did not request a password recovery, you can safely ignore this email. Your existing password remains unchanged.
"""
    html_body = f"""<!DOCTYPE html>
<html>
<body style="font-family:Inter,Arial,sans-serif; background-color:#0f172a; color:#f8fafc; padding:24px;">
  <div style="max-width:560px; margin:0 auto; background-color:#1e293b; padding:28px; border-radius:12px; border:1px solid #334155;">
    <h2 style="color:#38bdf8; margin-top:0; font-size:20px;">TRACE-X Password Recovery</h2>
    <p style="color:#e2e8f0; font-size:14px; line-height:1.6;">
      We received a request to reset the password for your TRACE-X SOC analyst account.
    </p>
    <div style="margin:24px 0; text-align:center;">
      <a href="{reset_link}" style="display:inline-block; background-color:#2563eb; color:#ffffff; padding:12px 24px; border-radius:8px; text-decoration:none; font-weight:700; font-size:14px;">
        Reset Password
      </a>
    </div>
    <p style="font-size:12px; color:#94a3b8; line-height:1.5;">
      If the button does not work, copy and paste this link into your browser:<br>
      <span style="color:#cbd5e1; word-break:break-all;">{reset_link}</span>
    </p>
    <hr style="border:none; border-top:1px solid #334155; margin:20px 0;">
    <p style="font-size:12px; color:#94a3b8; margin-bottom:0;">
      This recovery link expires in <strong>{RESET_TOKEN_EXPIRY_MINUTES} minutes</strong> and can only be used once.
      If you did not initiate this request, no action is required.
    </p>
  </div>
</body>
</html>"""

    success, msg_id, err_msg = NotificationService.send_email_smtp(
        recipient_email=account.email,
        subject=subject,
        body_text=text_body,
        body_html=html_body,
    )

    if not success:
        reset_rec.is_used = True
        db.add(
            AuditLogModel(
                user_id=account.user_id,
                action="PASSWORD_RESET_DELIVERY_FAILED",
                resource_type="USER_ACCOUNT",
                resource_id=account.user_id,
                metadata_json={"email": account.email, "error": err_msg, "timestamp": now.isoformat()},
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={
                "status": "DELIVERY_ERROR",
                "message": f"Unable to deliver password recovery email via SMTP provider: {err_msg or 'Transport failure'}",
            },
        )

    db.add(
        AuditLogModel(
            user_id=account.user_id,
            action="PASSWORD_RESET_EMAIL_DISPATCHED",
            resource_type="USER_ACCOUNT",
            resource_id=account.user_id,
            metadata_json={
                "email": account.email,
                "providerMessageId": msg_id,
                "expiresAt": expires_at.isoformat(),
                "timestamp": now.isoformat(),
            },
        )
    )
    db.commit()

    return generic_response


@router.get("/verify-reset-token")
def verify_reset_token_endpoint(
    token: str = Query(..., description="Raw reset token from recovery URL"),
    db: Session = Depends(get_db),
):
    """
    Validate whether a password reset token is active before displaying the password reset form.
    """
    clean_token = (token or "").strip()
    if not clean_token:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password reset token is missing.",
        )

    token_hash = hashlib.sha256(clean_token.encode("utf-8")).hexdigest()
    now = datetime.utcnow()

    token_rec = (
        db.query(PasswordResetTokenModel)
        .filter(PasswordResetTokenModel.token_hash == token_hash)
        .first()
    )

    if not token_rec:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This password reset link is invalid or does not exist.",
        )

    if token_rec.attempts >= 5:
        token_rec.is_used = True
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="This password reset link has been locked due to excessive attempts. Request a new recovery email.",
        )

    if token_rec.is_used:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This password reset link has already been used.",
        )

    if token_rec.expires_at < now:
        token_rec.is_used = True
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This password reset link has expired. Please request a new recovery email.",
        )

    return {
        "valid": True,
        "expiresAt": token_rec.expires_at.isoformat() + "Z",
    }


@router.post("/reset-password")
def confirm_password_reset_public(
    payload: ResetPasswordConfirmRequest,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    request: Request = None,
    response: Response = None,
    db: Session = Depends(get_db),
):
    """
    Validate a single-use password reset token, update the account password securely,
    invalidate the reset token, and revoke active sessions.
    """
    clean_token = (payload.token or "").strip()
    if not clean_token:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password reset token is required.",
        )

    if payload.newPassword != payload.confirmPassword:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password and confirmation do not match.",
        )

    is_valid_strength, strength_err = validate_password_strength(payload.newPassword)
    if not is_valid_strength:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=strength_err or "Password does not meet security policy requirements.",
        )

    token_hash = hashlib.sha256(clean_token.encode("utf-8")).hexdigest()
    now = datetime.utcnow()

    token_rec = (
        db.query(PasswordResetTokenModel)
        .filter(PasswordResetTokenModel.token_hash == token_hash)
        .first()
    )

    if not token_rec:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password reset token is invalid or does not exist.",
        )

    if token_rec.attempts >= 5:
        token_rec.is_used = True
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many attempts for this reset token. Please request a new recovery email.",
        )

    token_rec.attempts += 1

    if token_rec.is_used:
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password reset token has already been used.",
        )

    if token_rec.expires_at < now:
        token_rec.is_used = True
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password reset token has expired. Please request a new recovery email.",
        )

    account = (
        db.query(UserAccountModel)
        .filter(
            (UserAccountModel.user_id == token_rec.user_id)
            | (func.lower(UserAccountModel.email) == token_rec.email.lower())
        )
        .first()
    )
    if not account:
        token_rec.is_used = True
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Associated user account could not be found.",
        )

    # Update password, invalidate existing sessions via token_version bump, and consume token
    account.password_hash = hash_password(payload.newPassword)
    account.failed_login_attempts = 0
    account.locked_until = None
    account.password_updated_at = now
    bump_user_token_version(db, account.user_id)
    token_rec.is_used = True
    db.commit()

    # Revoke active session token if presented
    active_token = _extract_request_token(authorization, None, request)
    if active_token:
        revoke_access_token(active_token, db=db)

    if response is not None:
        response.delete_cookie(key="tracex_session", path="/", samesite="lax")

    db.add(
        AuditLogModel(
            user_id=account.user_id,
            action="PASSWORD_RESET_COMPLETED",
            resource_type="USER_ACCOUNT",
            resource_id=account.user_id,
            metadata_json={"email": account.email, "timestamp": now.isoformat()},
        )
    )
    db.commit()

    try:
        InAppNotificationService.notify_security_event(
            db=db,
            user_id=account.user_id,
            title="Account Password Reset",
            description="Your account password was reset via recovery link and prior sessions were invalidated.",
            event_key=f"pwd_reset:{account.user_id}:{now.strftime('%Y%m%d%H%M%S%f')}",
            severity="info",
            is_critical=False,
        )
    except Exception:
        pass

    return {
        "success": True,
        "message": "Your password has been updated. Please login with your new password.",
    }
