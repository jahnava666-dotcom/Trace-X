from datetime import datetime
from sqlalchemy import Boolean, Column, DateTime, Integer, JSON, String, Text, UniqueConstraint
from ..db.session import Base


class InAppNotificationModel(Base):
    """
    Persistent, user-scoped in-app notification record triggered by genuine
    TRACE-X application events (Gmail sync, threat detection, evidence vault,
    investigation updates, sync health, and account security).
    """
    __tablename__ = "in_app_notifications"
    __table_args__ = (
        UniqueConstraint("user_id", "dedup_key", name="uq_inapp_notif_user_dedup"),
    )

    id = Column(String(64), primary_key=True, index=True)
    user_id = Column(String(128), nullable=False, index=True)
    category = Column(String(40), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(24), default="info", nullable=False)
    is_read = Column(Boolean, default=False, nullable=False, index=True)
    is_critical = Column(Boolean, default=False, nullable=False, index=True)
    case_id = Column(String(64), nullable=True, index=True)
    resource_type = Column(String(40), nullable=True)
    resource_id = Column(String(128), nullable=True)
    dedup_key = Column(String(255), nullable=False, index=True)
    metadata_json = Column(JSON, default=dict)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    read_at = Column(DateTime, nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "userId": self.user_id,
            "category": self.category,
            "title": self.title,
            "desc": self.description,
            "description": self.description,
            "severity": self.severity,
            "unread": not bool(self.is_read),
            "isRead": bool(self.is_read),
            "urgent": bool(self.is_critical),
            "isCritical": bool(self.is_critical),
            "caseId": self.case_id,
            "resourceType": self.resource_type,
            "resourceId": self.resource_id,
            "metadata": self.metadata_json or {},
            "time": self.created_at.strftime("%b %d, %H:%M") if self.created_at else "Just now",
            "createdAt": (self.created_at.isoformat() + "Z") if self.created_at else None,
            "readAt": (self.read_at.isoformat() + "Z") if self.read_at else None,
        }


class UserNotificationPreferencesModel(Base):
    """
    Per-user in-app notification category preferences.
    Controls which real-time in-app notifications are generated for each analyst.
    """
    __tablename__ = "user_notification_preferences"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(String(128), unique=True, index=True, nullable=False)
    new_email = Column(Boolean, default=True, nullable=False)
    critical_threat = Column(Boolean, default=True, nullable=False)
    high_risk = Column(Boolean, default=True, nullable=False)
    evidence = Column(Boolean, default=True, nullable=False)
    system_sync = Column(Boolean, default=True, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def to_dict(self):
        return {
            "newEmail": bool(self.new_email),
            "criticalThreat": bool(self.critical_threat),
            "highRisk": bool(self.high_risk),
            "evidence": bool(self.evidence),
            "systemSync": bool(self.system_sync),
            "updatedAt": (self.updated_at.isoformat() + "Z") if self.updated_at else None,
        }
