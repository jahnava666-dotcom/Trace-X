import hashlib
import json
from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Text, DateTime, JSON
from ..db.session import Base

# The authoritative genesis block anchor for the TRACE-X custody audit trail.
# By cryptographic specification, all supported schema versions (v1 legacy and v2 native)
# anchor sequence #1 to a fixed 64-character zero-filled hex string: 0000000000000000...
# (Note: e3b0c442... is the SHA-256 digest of empty bytes b"", which is rejected as an invalid genesis block).
GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"

class AuditLogModel(Base):
    __tablename__ = "audit_trail"

    id = Column(Integer, primary_key=True, autoincrement=True)
    sequence_number = Column(Integer, unique=True, index=True, nullable=True)
    event_id = Column(String(64), unique=True, index=True, nullable=True)
    user_id = Column(String(128), default="analyst-default")
    action = Column(String(64), nullable=False)
    resource_type = Column(String(64), nullable=False)
    resource_id = Column(String(128), nullable=True)
    metadata_json = Column(JSON, default=dict)
    user_agent = Column(String(255), nullable=True)
    prev_hash = Column(String(64), nullable=True)
    curr_hash = Column(String(64), nullable=True, index=True)
    schema_version = Column(String(16), default="v2", nullable=True)
    provenance = Column(String(32), default="native_chain", nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    def to_dict(self):
        created_str = ""
        if self.created_at:
            # Normalize to ISO 8601 UTC
            dt = self.created_at
            if dt.tzinfo is not None:
                dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
            created_str = dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        return {
            "id": str(self.id),
            "sequence_number": self.sequence_number or self.id,
            "event_id": self.event_id or f"evt-{self.id:06d}",
            "user_id": self.user_id,
            "action": self.action,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "metadata": self.metadata_json or {},
            "user_agent": self.user_agent,
            "prev_hash": self.prev_hash or GENESIS_HASH,
            "curr_hash": self.curr_hash or "",
            "schema_version": self.schema_version or "v1",
            "provenance": self.provenance or "legacy_migrated",
            "created_at": created_str or datetime.utcnow().isoformat()
        }
