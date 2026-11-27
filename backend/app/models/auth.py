from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime, Boolean
from ..db.session import Base

class RevokedTokenModel(Base):
    """
    Persistent shared storage for revoked session tokens (JTI & signature hashes).
    Survives application restarts, multiple worker processes, and deployments.
    """
    __tablename__ = "revoked_tokens"

    id = Column(Integer, primary_key=True, autoincrement=True)
    jti = Column(String(64), nullable=False, unique=True, index=True)
    token_signature = Column(String(128), nullable=True, index=True)
    user_id = Column(String(128), nullable=False, index=True)
    revoked_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "jti": self.jti,
            "userId": self.user_id,
            "revokedAt": self.revoked_at.isoformat() if self.revoked_at else None,
            "expiresAt": self.expires_at.isoformat() if self.expires_at else None
        }

class OAuthStateModel(Base):
    """
    Server-side storage for OAuth CSRF state verification.
    Prevents CSRF and replay attacks during Google OAuth handshakes.
    """
    __tablename__ = "oauth_states"

    id = Column(Integer, primary_key=True, autoincrement=True)
    state = Column(String(128), nullable=False, unique=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)
    is_consumed = Column(Boolean, default=False)

class SingleUseAuthCodeModel(Base):
    """
    Short-lived (60s), single-use authorization code for secure application session delivery.
    Used when frontend exchanges an auth code for a session token/cookie without exposing
    application session tokens in query parameters, URLs, or browser history.
    """
    __tablename__ = "single_use_auth_codes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    code = Column(String(128), nullable=False, unique=True, index=True)
    user_id = Column(String(128), nullable=False, index=True)
    role = Column(String(32), default="analyst")
    created_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)
    is_consumed = Column(Boolean, default=False)

