from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime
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
