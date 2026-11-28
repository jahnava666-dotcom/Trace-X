from datetime import datetime
from sqlalchemy import Column, Integer, String, Boolean, DateTime
from ..db.session import Base

class UserSettingsModel(Base):
    """
    Persistent server-side user preferences, profile metadata, and engine parameters.
    Enforces per-user settings isolation.
    """
    __tablename__ = "user_settings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(String(128), unique=True, index=True, nullable=False)
    full_name = Column(String(255), default="SOC Lead Analyst", nullable=False)
    email = Column(String(255), nullable=False)
    role = Column(String(64), default="SOC Analyst Tier 2", nullable=False)
    email_alerts = Column(Boolean, default=True, nullable=False)
    critical_alerts = Column(Boolean, default=True, nullable=False)
    theme = Column(String(16), default="light", nullable=False)
    auto_archive_evidence = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def to_dict(self):
        return {
            "userId": self.user_id,
            "fullName": self.full_name,
            "email": self.email,
            "role": self.role,
            "emailAlerts": self.email_alerts,
            "criticalAlerts": self.critical_alerts,
            "theme": self.theme,
            "autoArchiveEvidence": self.auto_archive_evidence,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
            "updatedAt": self.updated_at.isoformat() if self.updated_at else None
        }
