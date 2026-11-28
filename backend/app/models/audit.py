import hashlib
import json
from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, JSON
from ..db.session import Base

GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"

class AuditLogModel(Base):
    __tablename__ = "audit_trail"

    id = Column(Integer, primary_key=True, autoincrement=True)
    event_id = Column(String(64), unique=True, index=True, nullable=True)
    user_id = Column(String(128), default="analyst-default")
    action = Column(String(64), nullable=False)
    resource_type = Column(String(64), nullable=False)
    resource_id = Column(String(128), nullable=True)
    metadata_json = Column(JSON, default=dict)
    user_agent = Column(String(255), nullable=True)
    prev_hash = Column(String(64), nullable=True)
    curr_hash = Column(String(64), nullable=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            "id": str(self.id),
            "event_id": self.event_id or f"evt-{self.id:06d}",
            "user_id": self.user_id,
            "action": self.action,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "metadata": self.metadata_json or {},
            "user_agent": self.user_agent,
            "prev_hash": self.prev_hash or GENESIS_HASH,
            "curr_hash": self.curr_hash or "",
            "created_at": self.created_at.isoformat() if self.created_at else datetime.utcnow().isoformat()
        }
