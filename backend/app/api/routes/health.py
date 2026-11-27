from datetime import datetime
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import text
from ...db.session import get_db
from ...core.config import settings
from ...core.security import create_access_token
from ...schemas.forensics import HealthResponse

router = APIRouter(tags=["System Health"])

@router.get("/auth/session-token")
def issue_session_token(user_id: str = "analyst-default"):
    """
    Issue a cryptographically signed HMAC-SHA256 session token for authenticated operations.
    """
    token = create_access_token(user_id=user_id, role="analyst", expires_in_seconds=86400)
    return {
        "accessToken": token,
        "tokenType": "Bearer",
        "userId": user_id,
        "expiresIn": 86400
    }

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
