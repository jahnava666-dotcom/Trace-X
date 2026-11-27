from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, Boolean, DateTime, JSON
from ..db.session import Base

class GmailAccountModel(Base):
    __tablename__ = "gmail_accounts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(String(128), default="analyst-default", index=True)
    email = Column(String(255), nullable=False, index=True)
    encrypted_access_token = Column(Text, nullable=False)
    encrypted_refresh_token = Column(Text, nullable=True)
    token_expiry = Column(DateTime, nullable=True)
    scope = Column(String(512), default="https://www.googleapis.com/auth/gmail.readonly")
    is_active = Column(Boolean, default=True)
    sync_status = Column(String(64), default="idle")  # 'idle' | 'syncing' | 'paused' | 'error'
    last_sync_time = Column(DateTime, nullable=True)
    last_history_id = Column(String(128), nullable=True)
    total_messages_synced = Column(Integer, default=0)
    watch_expiration = Column(DateTime, nullable=True)
    error_message = Column(Text, nullable=True)
    
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def to_dict(self, include_tokens: bool = False):
        data = {
            "id": self.id,
            "userId": self.user_id,
            "email": self.email,
            "scope": self.scope,
            "isActive": self.is_active,
            "syncStatus": self.sync_status,
            "lastSyncTime": self.last_sync_time.isoformat() if self.last_sync_time else None,
            "lastHistoryId": self.last_history_id,
            "totalMessagesSynced": self.total_messages_synced,
            "watchExpiration": self.watch_expiration.isoformat() if self.watch_expiration else None,
            "errorMessage": self.error_message,
            "createdAt": self.created_at.isoformat() if self.created_at else None,
            "updatedAt": self.updated_at.isoformat() if self.updated_at else None
        }
        if include_tokens:
            data["hasRefreshToken"] = bool(self.encrypted_refresh_token)
            data["tokenExpiry"] = self.token_expiry.isoformat() if self.token_expiry else None
        return data


class GmailSyncedMessageModel(Base):
    __tablename__ = "gmail_synced_messages"

    id = Column(String(64), primary_key=True)
    gmail_message_id = Column(String(128), nullable=False, index=True)
    gmail_thread_id = Column(String(128), nullable=True)
    account_id = Column(Integer, nullable=False, index=True)
    user_id = Column(String(128), default="analyst-default", index=True)
    case_id = Column(String(64), nullable=True, index=True)
    
    sender = Column(String(255), nullable=False)
    recipient = Column(String(255), nullable=True)
    subject = Column(String(512), nullable=False)
    date = Column(String(128), nullable=False)
    received_timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    snippet = Column(Text, nullable=True)
    raw_headers = Column(Text, nullable=True)
    body_plain = Column(Text, nullable=True)
    body_html = Column(Text, nullable=True)
    attachments_json = Column(JSON, default=list)
    
    # Gmail Native Location & Labels Metadata
    label_ids = Column(JSON, default=list)  # e.g. ["INBOX", "UNREAD"], ["SPAM"], ["TRASH"]
    is_inbox = Column(Boolean, default=True, index=True)
    is_spam = Column(Boolean, default=False, index=True)
    is_trash = Column(Boolean, default=False, index=True)
    is_archived = Column(Boolean, default=False, index=True)

    # Classification & Triage (TRACE-X Security Verdict)
    folder = Column(String(32), default="review", index=True)  # 'spam' | 'genuine' | 'review'
    risk_score = Column(Integer, default=0)
    verdict = Column(String(64), default="Review Required")
    classification_reason = Column(Text, default="")
    auth_summary = Column(JSON, default=dict)
    threat_indicators = Column(JSON, default=list)
    analysis_status = Column(String(32), default="completed", index=True)  # 'pending' | 'processing' | 'completed' | 'failed'
    analysis_timestamp = Column(DateTime, nullable=True)
    
    # Analyst Override Audit Trail
    user_override = Column(Boolean, default=False)
    user_corrected_folder = Column(String(32), nullable=True)
    correction_notes = Column(Text, nullable=True)
    
    created_at = Column(DateTime, default=datetime.utcnow)

    def to_dict(self):
        has_att = bool(self.attachments_json and len(self.attachments_json) > 0)
        is_arch = bool(self.is_archived or (not self.is_inbox and not self.is_spam and not self.is_trash))
        return {
            "id": self.id,
            "gmailMessageId": self.gmail_message_id,
            "gmailThreadId": self.gmail_thread_id,
            "accountId": self.account_id,
            "userId": self.user_id,
            "caseId": self.case_id,
            "sender": self.sender,
            "recipient": self.recipient,
            "subject": self.subject,
            "date": self.date,
            "receivedTimestamp": self.received_timestamp.isoformat() if self.received_timestamp else None,
            "snippet": self.snippet,
            "rawHeaders": self.raw_headers,
            "bodyPlain": self.body_plain,
            "bodyHtml": self.body_html,
            "attachments": self.attachments_json or [],
            "hasAttachments": has_att,
            "labelIds": self.label_ids or [],
            "isInbox": bool(self.is_inbox),
            "isSpam": bool(self.is_spam),
            "isTrash": bool(self.is_trash),
            "isArchived": is_arch,
            "folder": self.folder,
            "riskScore": self.risk_score,
            "verdict": self.verdict,
            "classificationReason": self.classification_reason,
            "authSummary": self.auth_summary or {},
            "threatIndicators": self.threat_indicators or [],
            "analysisStatus": self.analysis_status or "completed",
            "analysisTimestamp": self.analysis_timestamp.isoformat() if self.analysis_timestamp else None,
            "userOverride": self.user_override,
            "userCorrectedFolder": self.user_corrected_folder,
            "correctionNotes": self.correction_notes,
            "createdAt": self.created_at.isoformat() if self.created_at else None
        }


class GmailSyncLogModel(Base):
    __tablename__ = "gmail_sync_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    account_id = Column(Integer, nullable=False, index=True)
    user_id = Column(String(128), default="analyst-default")
    sync_type = Column(String(64), default="incremental")  # 'initial' | 'incremental' | 'manual' | 'pubsub'
    status = Column(String(32), default="success")  # 'success' | 'partial' | 'failed'
    messages_imported = Column(Integer, default=0)
    spam_count = Column(Integer, default=0)
    genuine_count = Column(Integer, default=0)
    review_count = Column(Integer, default=0)
    details = Column(Text, default="")
    started_at = Column(DateTime, default=datetime.utcnow)
    completed_at = Column(DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "accountId": self.account_id,
            "userId": self.user_id,
            "syncType": self.sync_type,
            "status": self.status,
            "messagesImported": self.messages_imported,
            "spamCount": self.spam_count,
            "genuineCount": self.genuine_count,
            "reviewCount": self.review_count,
            "details": self.details,
            "startedAt": self.started_at.isoformat() if self.started_at else None,
            "completedAt": self.completed_at.isoformat() if self.completed_at else None
        }
