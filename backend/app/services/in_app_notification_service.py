import hashlib
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..models.notification import InAppNotificationModel, UserNotificationPreferencesModel
from ..models.settings import UserSettingsModel

DEMO_CASE_IDS = {"CASE-1024", "CASE-1023", "CASE-1022"}

CATEGORY_TO_PREF_FIELD = {
    "new_email": "new_email",
    "critical_threat": "critical_threat",
    "high_risk": "high_risk",
    "investigation": "high_risk",
    "evidence": "evidence",
    "system_sync": "system_sync",
    "security": "system_sync",
}


class InAppNotificationService:
    """
    Persistent, user-scoped in-app notification service for genuine TRACE-X events.
    Completely independent of SMTP or external email delivery.
    """

    @staticmethod
    def get_or_create_preferences(
        db: Session, user_id: str
    ) -> UserNotificationPreferencesModel:
        clean_uid = (user_id or "analyst-default").strip()
        prefs = (
            db.query(UserNotificationPreferencesModel)
            .filter(UserNotificationPreferencesModel.user_id == clean_uid)
            .first()
        )
        if prefs:
            return prefs

        prefs = UserNotificationPreferencesModel(
            user_id=clean_uid,
            new_email=True,
            critical_threat=True,
            high_risk=True,
            evidence=True,
            system_sync=True,
        )
        db.add(prefs)
        db.commit()
        db.refresh(prefs)
        return prefs

    @staticmethod
    def is_category_enabled(db: Session, user_id: str, category: str) -> bool:
        pref_field = CATEGORY_TO_PREF_FIELD.get(category)
        if not pref_field:
            return True
        prefs = InAppNotificationService.get_or_create_preferences(db, user_id)
        return bool(getattr(prefs, pref_field, True))

    @staticmethod
    def resolve_gmail_target_users(
        db: Session, account_user_id: Optional[str], account_email: Optional[str]
    ) -> List[str]:
        targets: List[str] = []
        primary = (account_user_id or "analyst-default").strip()
        targets.append(primary)

        # In local workstation dev mode, if analyst-default's profile matches the connected
        # Gmail address, mirror the notification for the local analyst-default session as well.
        if primary != "analyst-default" and account_email:
            default_settings = (
                db.query(UserSettingsModel)
                .filter(UserSettingsModel.user_id == "analyst-default")
                .first()
            )
            if (
                default_settings
                and default_settings.email
                and default_settings.email.strip().lower() == account_email.strip().lower()
            ):
                targets.append("analyst-default")

        return list(dict.fromkeys(targets))

    @staticmethod
    def _is_synthetic_case(case_id: Optional[str], is_simulated_demo: bool = False) -> bool:
        if is_simulated_demo:
            return True
        if case_id and case_id.strip().upper() in DEMO_CASE_IDS:
            return True
        return False

    @staticmethod
    def emit(
        db: Session,
        user_id: str,
        category: str,
        title: str,
        description: str,
        dedup_key: str,
        severity: str = "info",
        is_critical: bool = False,
        case_id: Optional[str] = None,
        resource_type: Optional[str] = None,
        resource_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        is_simulated_demo: bool = False,
    ) -> Optional[InAppNotificationModel]:
        if InAppNotificationService._is_synthetic_case(case_id, is_simulated_demo):
            return None

        target_uid = (user_id or "analyst-default").strip()
        if not InAppNotificationService.is_category_enabled(db, target_uid, category):
            return None

        clean_dedup = (dedup_key or f"{category}:{uuid.uuid4().hex[:12]}")[:255]
        existing = (
            db.query(InAppNotificationModel)
            .filter(
                InAppNotificationModel.user_id == target_uid,
                InAppNotificationModel.dedup_key == clean_dedup,
            )
            .first()
        )
        if existing:
            return None

        record = InAppNotificationModel(
            id=f"inapp_{uuid.uuid4().hex[:12]}",
            user_id=target_uid,
            category=category,
            title=title[:255],
            description=description,
            severity=severity,
            is_read=False,
            is_critical=bool(is_critical or severity == "critical"),
            case_id=case_id,
            resource_type=resource_type,
            resource_id=resource_id,
            dedup_key=clean_dedup,
            metadata_json=metadata or {},
            created_at=datetime.utcnow(),
        )
        db.add(record)
        try:
            db.commit()
            db.refresh(record)
            return record
        except IntegrityError:
            db.rollback()
            return None

    @staticmethod
    def notify_gmail_new_email(
        db: Session,
        user_id: str,
        account_email: str,
        gmail_msg_id: str,
        case_dict: Dict[str, Any],
        synced_msg_id: Optional[str] = None,
    ) -> Optional[InAppNotificationModel]:
        case_id = case_dict.get("caseId")
        subject = case_dict.get("subject") or "(No Subject)"
        sender = case_dict.get("from") or case_dict.get("email") or "Unknown Sender"
        risk_score = int(case_dict.get("riskScore") or 0)
        verdict = case_dict.get("verdict") or "Analyzed"

        return InAppNotificationService.emit(
            db=db,
            user_id=user_id,
            category="new_email",
            title=f"New Gmail Email Synced: {subject[:80]}",
            description=f"From {sender} • Verdict: {verdict} (Score: {risk_score}/100) on {account_email}",
            dedup_key=f"gmail_new:{gmail_msg_id}",
            severity="info",
            is_critical=False,
            case_id=case_id,
            resource_type="email",
            resource_id=synced_msg_id or case_id,
            metadata={
                "accountEmail": account_email,
                "gmailMessageId": gmail_msg_id,
                "riskScore": risk_score,
                "verdict": verdict,
            },
            is_simulated_demo=bool(case_dict.get("isSimulatedDemo", False)),
        )

    @staticmethod
    def notify_threat_detection(
        db: Session,
        user_id: str,
        case_dict: Dict[str, Any],
        source: str = "email_analysis",
    ) -> Optional[InAppNotificationModel]:
        case_id = case_dict.get("caseId")
        risk_score = int(case_dict.get("riskScore") or 0)
        verdict = case_dict.get("verdict") or ""
        subject = case_dict.get("subject") or "(No Subject)"
        sender = case_dict.get("from") or case_dict.get("email") or "Unknown Sender"
        is_demo = bool(case_dict.get("isSimulatedDemo", False))

        if risk_score > 80 or verdict == "Critical Threat":
            return InAppNotificationService.emit(
                db=db,
                user_id=user_id,
                category="critical_threat",
                title=f"Critical Threat Detected ({case_id})",
                description=f"{subject[:90]} • Score {risk_score}/100 from {sender}. Immediate SOC triage advised.",
                dedup_key=f"critical_threat:{case_id}",
                severity="critical",
                is_critical=True,
                case_id=case_id,
                resource_type="case",
                resource_id=case_id,
                metadata={"riskScore": risk_score, "verdict": verdict, "source": source},
                is_simulated_demo=is_demo,
            )

        if verdict == "High Risk" or risk_score >= 60:
            return InAppNotificationService.emit(
                db=db,
                user_id=user_id,
                category="high_risk",
                title=f"High-Risk Email Flagged for Review ({case_id})",
                description=f"{subject[:90]} • Score {risk_score}/100 ({verdict}) from {sender}.",
                dedup_key=f"high_risk:{case_id}",
                severity="high",
                is_critical=False,
                case_id=case_id,
                resource_type="case",
                resource_id=case_id,
                metadata={"riskScore": risk_score, "verdict": verdict, "source": source},
                is_simulated_demo=is_demo,
            )

        return None

    @staticmethod
    def notify_evidence_deposited(
        db: Session,
        user_id: str,
        evidence_item: Any,
    ) -> Optional[InAppNotificationModel]:
        case_id = getattr(evidence_item, "investigation_id", None)
        ev_id = getattr(evidence_item, "id", None)
        ev_type = getattr(evidence_item, "evidence_type", "Forensic Artifact")
        sha256 = getattr(evidence_item, "sha256_hash", "") or ""
        meta = getattr(evidence_item, "metadata_json", None) or {}
        filename = meta.get("originalFilename") or ev_type

        return InAppNotificationService.emit(
            db=db,
            user_id=user_id,
            category="evidence",
            title=f"Evidence Deposited in Vault ({ev_id})",
            description=f"{filename} sealed for {case_id or 'case'} (SHA-256: {sha256[:16]}...).",
            dedup_key=f"evidence_deposit:{ev_id}",
            severity="info",
            is_critical=False,
            case_id=case_id,
            resource_type="evidence",
            resource_id=ev_id,
            metadata={"evidenceId": ev_id, "sha256": sha256, "filename": filename},
        )

    @staticmethod
    def notify_evidence_verification_failure(
        db: Session,
        user_id: str,
        evidence_id: str,
        investigation_id: Optional[str],
        status_label: str,
        recalculated_hash: Optional[str],
        message: str,
    ) -> Optional[InAppNotificationModel]:
        hash_part = (recalculated_hash or "missing")[:16]
        return InAppNotificationService.emit(
            db=db,
            user_id=user_id,
            category="evidence",
            title=f"Evidence Integrity Alert: {status_label} ({evidence_id})",
            description=message,
            dedup_key=f"evidence_integrity_fail:{evidence_id}:{status_label}:{hash_part}",
            severity="critical",
            is_critical=True,
            case_id=investigation_id,
            resource_type="evidence",
            resource_id=evidence_id,
            metadata={"status": status_label, "recalculatedHash": recalculated_hash},
        )

    @staticmethod
    def notify_investigation_status_changed(
        db: Session,
        user_id: str,
        case_id: str,
        subject: str,
        old_status: str,
        new_status: str,
    ) -> Optional[InAppNotificationModel]:
        if old_status == new_status:
            return None
        bucket = int(datetime.utcnow().timestamp() // 3)
        return InAppNotificationService.emit(
            db=db,
            user_id=user_id,
            category="investigation",
            title=f"Case {case_id} Status: {new_status}",
            description=f"'{subject[:80]}' transitioned from {old_status} to {new_status}.",
            dedup_key=f"case_status:{case_id}:{old_status}->{new_status}:{bucket}",
            severity="info",
            is_critical=False,
            case_id=case_id,
            resource_type="case",
            resource_id=case_id,
            metadata={"oldStatus": old_status, "newStatus": new_status},
        )

    @staticmethod
    def notify_gmail_sync_issue(
        db: Session,
        user_id: str,
        account_id: int,
        account_email: str,
        sync_status: str,
        error_message: str,
    ) -> Optional[InAppNotificationModel]:
        err_digest = hashlib.sha256((error_message or "").encode("utf-8")).hexdigest()[:12]
        is_auth_exp = sync_status == "auth_expired"
        title = (
            f"Gmail Authorization Expired ({account_email})"
            if is_auth_exp
            else f"Gmail Synchronization Failed ({account_email})"
        )
        return InAppNotificationService.emit(
            db=db,
            user_id=user_id,
            category="system_sync",
            title=title,
            description=error_message or "Mailbox background synchronization encountered an error.",
            dedup_key=f"gmail_sync_err:{account_id}:{sync_status}:{err_digest}",
            severity="critical" if is_auth_exp else "warning",
            is_critical=is_auth_exp,
            case_id=None,
            resource_type="mailbox",
            resource_id=str(account_id),
            metadata={"accountEmail": account_email, "syncStatus": sync_status},
        )

    @staticmethod
    def notify_gmail_sync_recovered(
        db: Session,
        user_id: str,
        account_id: int,
        account_email: str,
        sync_log_id: Any,
    ) -> Optional[InAppNotificationModel]:
        return InAppNotificationService.emit(
            db=db,
            user_id=user_id,
            category="system_sync",
            title=f"Gmail Synchronization Recovered ({account_email})",
            description=f"Automatic mailbox polling resumed normally for {account_email}.",
            dedup_key=f"gmail_sync_recovered:{account_id}:{sync_log_id}",
            severity="success",
            is_critical=False,
            case_id=None,
            resource_type="mailbox",
            resource_id=str(account_id),
            metadata={"accountEmail": account_email},
        )

    @staticmethod
    def notify_security_event(
        db: Session,
        user_id: str,
        title: str,
        description: str,
        event_key: str,
        severity: str = "info",
        is_critical: bool = False,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Optional[InAppNotificationModel]:
        return InAppNotificationService.emit(
            db=db,
            user_id=user_id,
            category="security",
            title=title,
            description=description,
            dedup_key=f"security:{event_key}",
            severity=severity,
            is_critical=is_critical,
            case_id=None,
            resource_type="security",
            resource_id=user_id,
            metadata=metadata or {},
        )

    @staticmethod
    def get_counts(db: Session, user_id: str) -> Dict[str, int]:
        base = db.query(InAppNotificationModel).filter(
            InAppNotificationModel.user_id == user_id
        )
        total = base.count()
        unread = base.filter(InAppNotificationModel.is_read == False).count()
        read = total - unread
        critical = base.filter(InAppNotificationModel.is_critical == True).count()
        return {
            "total": total,
            "unread": unread,
            "read": read,
            "critical": critical,
        }
