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

class UserAccountModel(Base):
    """
    Persistent server-side user credentials and account security controls.
    Enforces PBKDF2-HMAC-SHA256 password hashing, brute-force lockout, and transactional updates.
    """
    __tablename__ = "user_accounts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(String(128), nullable=False, unique=True, index=True)
    email = Column(String(255), nullable=False, unique=True, index=True)
    password_hash = Column(String(255), nullable=True)
    failed_login_attempts = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime, nullable=True)
    password_updated_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    def to_dict(self):
        return {
            "userId": self.user_id,
            "email": self.email,
            "hasPassword": bool(self.password_hash),
            "failedLoginAttempts": self.failed_login_attempts,
            "isLocked": bool(self.locked_until and self.locked_until > datetime.utcnow()),
            "passwordUpdatedAt": self.password_updated_at.isoformat() if self.password_updated_at else None,
            "createdAt": self.created_at.isoformat() if self.created_at else None
        }


class UserSessionVersionModel(Base):
    """
    Per-user session token version counter for instant invalidation of prior sessions
    upon password changes or password resets without altering legacy table schemas.
    """
    __tablename__ = "user_session_versions"

    user_id = Column(String(128), primary_key=True, index=True)
    token_version = Column(Integer, default=1, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False)

class PasswordResetTokenModel(Base):
    """
    Single-use cryptographic reset tokens.
    Only the SHA-256 hash of the random token is stored in the database.
    Tokens are short-lived (30 minutes) and invalidated upon use or re-issuance.
    """
    __tablename__ = "password_reset_tokens"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(String(128), nullable=False, index=True)
    email = Column(String(255), nullable=False, index=True)
    token_hash = Column(String(64), nullable=False, unique=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    is_used = Column(Boolean, default=False, nullable=False)
    attempts = Column(Integer, default=0, nullable=False)

class PasswordResetRateLimitModel(Base):
    """
    Persistent rate-limiting ledger for password recovery requests.
    Tracks requests by normalized email and client IP without revealing account existence.
    """
    __tablename__ = "password_reset_rate_limits"

    id = Column(Integer, primary_key=True, autoincrement=True)
    email = Column(String(255), nullable=False, index=True)
    client_ip = Column(String(64), nullable=False, index=True)
    requested_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)


