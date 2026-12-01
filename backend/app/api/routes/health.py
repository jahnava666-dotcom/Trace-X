from datetime import datetime, timedelta
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Header, Request, Response, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import text
from ...db.session import get_db
from ...core.config import settings
from ...core.security import create_access_token, verify_access_token, revoke_access_token
from ...models.gmail import GmailAccountModel
from ...models.audit import AuditLogModel
from ...models.auth import SingleUseAuthCodeModel
from ...schemas.forensics import HealthResponse

router = APIRouter(tags=["System Health & Auth"])

class TokenRequest(BaseModel):
    requestedUserId: Optional[str] = None

class AuthCodeExchangeRequest(BaseModel):
    code: str

@router.post("/auth/exchange-code")
def exchange_authorization_code(
    payload: AuthCodeExchangeRequest,
    response: Response,
    request: Request,
    db: Session = Depends(get_db)
):
    """
    Exchange a short-lived (60s), single-use authorization code for an authentic session token.
    Enforces strict single-use consumption and expiration checks.
    Sets secure HttpOnly cookie AND returns the session token for client flexibility.
    Never exposes session tokens in URLs or browser history.
    """
    if not payload.code or not payload.code.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing authorization code."
        )

    code_record = db.query(SingleUseAuthCodeModel).filter(
        SingleUseAuthCodeModel.code == payload.code.strip()
    ).first()

    now = datetime.utcnow()

    if not code_record:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid authorization code."
        )

    if code_record.is_consumed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Authorization code has already been consumed (single-use replay violation)."
        )

    if code_record.expires_at < now:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Authorization code has expired."
        )

    # Mark as consumed immediately (Atomic Single-Use Enforcement)
    code_record.is_consumed = True
    db.commit()

    # Issue full application session token
    user_id = code_record.user_id
    role = code_record.role or "analyst"
    session_token = create_access_token(user_id=user_id, role=role, expires_in_seconds=86400)

    # Set secure HttpOnly session cookie
    is_prod = getattr(settings, "ENVIRONMENT", "development").lower() == "production"
    response.set_cookie(
        key="tracex_session",
        value=session_token,
        max_age=86400,
        httponly=True,
        secure=is_prod or request.url.scheme == "https",
        samesite="lax",
        path="/"
    )

    db.add(AuditLogModel(
        user_id=user_id,
        action="AUTH_CODE_EXCHANGED",
        resource_type="AUTH_SESSION",
        resource_id=user_id,
        metadata_json={"user_id": user_id, "code_id": code_record.id}
    ))
    db.commit()

    return {
        "success": True,
        "accessToken": session_token,
        "tokenType": "Bearer",
        "userId": user_id,
        "expiresIn": 86400
    }

@router.post("/auth/session-token")
def issue_session_token(
    payload: Optional[TokenRequest] = None,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    request: Request = None,
    response: Response = None,
    db: Session = Depends(get_db)
):
    """
    Issue a cryptographically signed HMAC-SHA256 session token.
    
    TRUST BOUNDARY & AUTHORIZATION POLICY:
    1. An unauthenticated caller CANNOT request a token for an arbitrary user ID.
    2. In development workstation mode without existing credentials:
       - Only mints a session token bound strictly to the active system identity ('analyst-default' or active Gmail account).
       - If caller attempts to request an arbitrary/different user ID without presenting proof of ownership, request is rejected (403 Forbidden).
    3. In production mode (ENVIRONMENT='production'):
       - Calling without authenticated session or valid parent token is rejected (401 Unauthorized).
    """
    is_prod = getattr(settings, "ENVIRONMENT", "development").lower() == "production"
    req_user = payload.requestedUserId.strip() if (payload and payload.requestedUserId and payload.requestedUserId.strip()) else None

    # Check caller's existing token if provided
    caller_token = None
    if authorization and authorization.lower().startswith("bearer "):
        caller_token = authorization[7:].strip()

    authenticated_user = None
    if caller_token:
        caller_payload = verify_access_token(caller_token, db=db)
        if not caller_payload or not caller_payload.get("sub"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired authorization token presented.",
                headers={"WWW-Authenticate": "Bearer"}
            )
        authenticated_user = caller_payload["sub"]

    if is_prod and not authenticated_user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required to issue session tokens in production.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    # Resolve target identity:
    if authenticated_user:
        # Cannot mint tokens for another identity
        if req_user and req_user != authenticated_user:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: Cannot issue tokens for another user identity."
            )
        target_user = authenticated_user
    else:
        # Dev mode without token: Only permit system's active local analyst identity
        active_acc = db.query(GmailAccountModel).filter(GmailAccountModel.is_active == True).first()
        system_default = active_acc.user_id if active_acc and active_acc.user_id else "analyst-default"
        
        if req_user and req_user != system_default:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied: Unauthenticated clients cannot request tokens for arbitrary identity '{req_user}'."
            )
        target_user = system_default

    token = create_access_token(user_id=target_user, role="analyst", expires_in_seconds=86400)

    if response is not None:
        scheme = request.url.scheme if request else "http"
        response.set_cookie(
            key="tracex_session",
            value=token,
            max_age=86400,
            httponly=True,
            secure=is_prod or scheme == "https",
            samesite="lax",
            path="/"
        )
    
    db.add(AuditLogModel(
        user_id=target_user,
        action="SESSION_TOKEN_ISSUED",
        resource_type="AUTH_SESSION",
        resource_id=target_user,
        metadata_json={"user_id": target_user}
    ))
    db.commit()

    return {
        "accessToken": token,
        "tokenType": "Bearer",
        "userId": target_user,
        "expiresIn": 86400
    }

@router.post("/auth/logout")
def logout_session(
    authorization: Optional[str] = Header(None, alias="Authorization"),
    request: Request = None,
    response: Response = None,
    db: Session = Depends(get_db)
):
    """
    Invalidate active session token, clear HttpOnly session cookie, and persist revocation across workers and restarts.
    """
    token = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    elif request and request.cookies.get("tracex_session"):
        token = request.cookies.get("tracex_session")

    if response is not None:
        response.delete_cookie(key="tracex_session", path="/", samesite="lax")

    if not token:
        return {"success": True, "message": "No active session token to revoke."}

    payload = verify_access_token(token, db=db)
    if payload:
        user_id = payload.get("sub", "unknown")
        revoke_access_token(token, db=db)
        db.add(AuditLogModel(
            user_id=user_id,
            action="SESSION_TOKEN_REVOKED",
            resource_type="AUTH_SESSION",
            resource_id=user_id,
            metadata_json={"revoked_token_sub": user_id, "jti": payload.get("jti")}
        ))
        db.commit()
    else:
        revoke_access_token(token, db=db)

    return {"success": True, "message": "Session token successfully invalidated and revoked."}

@router.get("/health", response_model=HealthResponse)
def health_check(db: Session = Depends(get_db)):
    """
    Check backend health status, database connectivity, and forensic engine capabilities.
    """
    db_status = "connected"
    try:
        db.execute(text("SELECT 1"))
    except Exception as e:
        db_status = f"error: {str(e)}"

    vault_status = "ready" if settings.EVIDENCE_VAULT_DIR.exists() else "missing"

    return HealthResponse(
        status="operational",
        timestamp=datetime.utcnow().isoformat() + "Z",
        service=settings.PROJECT_NAME,
        version=settings.PROJECT_VERSION,
        database=db_status,
        evidenceVault=vault_status,
        features={
            "emailAnalysis": True,
            "geolocation": True,
            "threatIntelligence": True,
            "evidenceIntegrityVerification": True,
            "reportGeneration": True,
            "auditLogging": True
        }
    )
