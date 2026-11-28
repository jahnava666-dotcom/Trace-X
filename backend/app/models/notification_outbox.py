from datetime import datetime
from typing import Dict, Any, Optional
from sqlalchemy import Column, Integer, String, Text, DateTime
from ..db.session import Base

class NotificationOutboxModel(Base):
    """
    Persistent notification outbox for reliable, asynchronous email alert delivery.
    Enforces idempotency, retries with exponential backoff, crash recovery across restarts,
    and auditing without credential or payload leakage.
    """
    __tablename__ = "notifications_outbox"

    id = Column(String(64), primary_key=True, index=True)
    recipient_id = Column(String(128), index=True, nullable=False)
    recipient_email = Column(String(255), nullable=False)
    notification_type = Column(String(32), index=True, nullable=False)  # 'DIGEST', 'CRITICAL_ALERT', 'TEST'
    case_id = Column(String(64), index=True, nullable=True)
    trigger_event_id = Column(String(64), nullable=True)
    idempotency_key = Column(String(128), unique=True, index=True, nullable=False)
    subject = Column(String(255), nullable=False)
    body_text = Column(Text, nullable=False)
    body_html = Column(Text, nullable=False)
    delivery_status = Column(String(32), index=True, default="PENDING", nullable=False)  # PENDING, SENDING, SENT, FAILED, RETRY_SCHEDULED
    retry_count = Column(Integer, default=0, nullable=False)
    max_retries = Column(Integer, default=3, nullable=False)
    next_retry_at = Column(DateTime, nullable=True)
    last_error = Column(Text, nullable=True)
    provider_message_id = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    sent_at = Column(DateTime, nullable=True)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "recipientId": self.recipient_id,
            "recipientEmail": self.recipient_email,
            "notificationType": self.notification_type,
            "caseId": self.case_id,
            "triggerEventId": self.trigger_event_id,
            "idempotencyKey": self.idempotency_key,
            "subject": self.subject,
            "deliveryStatus": self.delivery_status,
            "retryCount": self.retry_count,
            "maxRetries": self.max_retries,
            "nextRetryAt": self.next_retry_at.isoformat() if self.next_retry_at else None,
            "lastError": self.last_error,
            "providerMessageId": self.provider_message_id,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
            "sentAt": self.sent_at.isoformat() if self.sent_at else None
        }
