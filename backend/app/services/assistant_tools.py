"""
TRACE-X Assistant Tool Registry & Application Copilot Execution Engine.
Provides 17 strictly bounded, authoritative tools connecting the assistant to the entire application:
database, Gmail synchronization, AI threat classification, geolocation, evidence vault, and reports.
"""

import logging
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from sqlalchemy import or_, and_, desc, text

from ..core.config import settings
from ..models.case import CaseModel
from ..models.gmail import GmailAccountModel, GmailSyncedMessageModel, GmailSyncLogModel
from ..models.evidence import EvidenceModel
from ..models.report import ReportModel
from ..services.geo_service import lookup_ip_geolocation
from ..services.evidence_service import verify_evidence_hash as run_verify_evidence_hash
from ..services.report_generator import generate_case_report

logger = logging.getLogger("tracex.assistant_tools")


# 1. get_application_context
def get_application_context(db: Session, user_id: str = "analyst-default") -> Dict[str, Any]:
    """Retrieve runtime application environment, active user, connected accounts, and system inventory."""
    accounts = db.query(GmailAccountModel).all()
    total_synced = db.query(GmailSyncedMessageModel).count()
    total_cases = db.query(CaseModel).count()
    total_reports = db.query(ReportModel).count()
    total_evidence = db.query(EvidenceModel).count()

    acc_list = []
    for a in accounts:
        acc_list.append({
            "id": a.id,
            "email": a.email,
            "isActive": a.is_active,
            "totalSynced": getattr(a, "total_messages_synced", 0),
            "lastSynced": a.last_sync_time.isoformat() if getattr(a, "last_sync_time", None) else None
        })

    return {
        "platform": "TRACE-X AI Forensic Intelligence",
        "version": "2.4.0",
        "environment": getattr(settings, "ENVIRONMENT", "development"),
        "activeUser": user_id,
        "connectedAccounts": acc_list,
        "inventory": {
            "syncedMessages": total_synced,
            "investigationCases": total_cases,
            "forensicReports": total_reports,
            "evidenceItems": total_evidence
        },
        "status": "operational"
    }


# 2. get_dashboard_statistics
def get_dashboard_statistics(db: Session, user_id: str = "analyst-default") -> Dict[str, Any]:
    """Retrieve high-level dashboard metrics across cases and synchronized emails."""
    cases = db.query(CaseModel).all()
    critical_count = sum(1 for c in cases if (c.risk_score or 0) >= 80 or str(c.verdict).lower() in ("critical threat", "critical"))
    suspicious_count = sum(1 for c in cases if 40 <= (c.risk_score or 0) < 80 or str(c.verdict).lower() in ("suspicious", "high risk", "review required"))
    safe_count = sum(1 for c in cases if (c.risk_score or 0) < 40 or str(c.verdict).lower() in ("likely safe", "clean", "genuine"))

    active_threats = sum(1 for c in cases if (c.risk_score or 0) >= 60 and str(c.status).lower() in ("open", "under review"))
    total_evidence = db.query(EvidenceModel).count()

    return {
        "criticalCount": critical_count,
        "suspiciousCount": suspicious_count,
        "likelySafeCount": safe_count,
        "totalInvestigations": len(cases),
        "activeThreatsCount": active_threats,
        "totalEvidence": total_evidence,
        "isRealtimeLive": True
    }


# 3. search_gmail_messages
def search_gmail_messages(
    db: Session,
    user_id: str = "analyst-default",
    query: str = "",
    limit: int = 10
) -> List[Dict[str, Any]]:
    """Search synchronized Gmail messages by sender, recipient, subject, or content."""
    q_str = f"%{query.strip()}%" if query else "%"
    msgs = db.query(GmailSyncedMessageModel).filter(
        or_(
            GmailSyncedMessageModel.sender.ilike(q_str),
            GmailSyncedMessageModel.recipient.ilike(q_str),
            GmailSyncedMessageModel.subject.ilike(q_str),
            GmailSyncedMessageModel.snippet.ilike(q_str)
        )
    ).order_by(desc(GmailSyncedMessageModel.received_timestamp)).limit(limit).all()

    return [m.to_dict() for m in msgs]


# 4. filter_gmail_messages
def filter_gmail_messages(
    db: Session,
    user_id: str = "analyst-default",
    folder: Optional[str] = None,
    min_risk: Optional[int] = None,
    max_risk: Optional[int] = None,
    limit: int = 25
) -> List[Dict[str, Any]]:
    """Filter synchronized Gmail messages by folder ('genuine', 'spam', 'review') and threat score."""
    q = db.query(GmailSyncedMessageModel)

    if folder:
        clean_folder = folder.strip().lower()
        q = q.filter(GmailSyncedMessageModel.folder == clean_folder)

    if min_risk is not None:
        q = q.filter(GmailSyncedMessageModel.risk_score >= min_risk)

    if max_risk is not None:
        q = q.filter(GmailSyncedMessageModel.risk_score <= max_risk)

    results = q.order_by(desc(GmailSyncedMessageModel.received_timestamp)).limit(limit).all()
    return [m.to_dict() for m in results]


# 5. get_email_details
def get_email_details(
    db: Session,
    user_id: str = "analyst-default",
    message_id_or_case_id: str = ""
) -> Optional[Dict[str, Any]]:
    """Retrieve complete metadata, headers, authentication evaluation, and threat indicators for an email."""
    target = message_id_or_case_id.strip()
    msg = db.query(GmailSyncedMessageModel).filter(
        or_(
            GmailSyncedMessageModel.id == target,
            GmailSyncedMessageModel.gmail_message_id == target,
            GmailSyncedMessageModel.case_id == target
        )
    ).first()

    if not msg:
        return None
    return msg.to_dict()


# 6. summarize_email_collection
def summarize_email_collection(
    db: Session,
    user_id: str = "analyst-default",
    folder: Optional[str] = None
) -> Dict[str, Any]:
    """Provide statistical aggregation and threat distribution for a collection of emails."""
    q = db.query(GmailSyncedMessageModel)
    if folder:
        q = q.filter(GmailSyncedMessageModel.folder == folder.strip().lower())

    messages = q.all()
    total = len(messages)
    if total == 0:
        return {
            "totalMessages": 0,
            "folder": folder or "all",
            "summary": "No synchronized messages found matching the criteria."
        }

    folder_counts = {"genuine": 0, "spam": 0, "review": 0}
    senders = {}
    total_risk = 0

    for m in messages:
        f = (m.folder or "review").lower()
        folder_counts[f] = folder_counts.get(f, 0) + 1
        total_risk += (m.risk_score or 0)
        snd = m.sender or "Unknown"
        senders[snd] = senders.get(snd, 0) + 1

    top_senders = sorted(senders.items(), key=lambda x: x[1], reverse=True)[:5]

    return {
        "totalMessages": total,
        "folderBreakdown": folder_counts,
        "averageRiskScore": round(total_risk / total, 1),
        "topSenders": [{"sender": s[0], "count": s[1]} for s in top_senders]
    }


# 7. get_investigation_details
def get_investigation_details(db: Session, case_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve full investigation case record including signals, timeline, IOCs, and remediation actions."""
    case = db.query(CaseModel).filter(CaseModel.case_id.ilike(case_id.strip())).first()
    if not case:
        return None
    return case.to_dict()


# 8. get_case_timeline
def get_case_timeline(db: Session, case_id: str) -> List[Dict[str, Any]]:
    """Retrieve forensic hop sequence, received headers timeline, and event log for a case."""
    case = db.query(CaseModel).filter(CaseModel.case_id.ilike(case_id.strip())).first()
    if not case:
        return []
    c_dict = case.to_dict()
    return c_dict.get("timeline") or c_dict.get("infrastructureHops") or []


# 9. get_ip_candidates
def get_ip_candidates(db: Session, case_id_or_headers: str) -> Dict[str, Any]:
    """Extract candidate IP addresses, classifications, and candidate origins from headers or a case."""
    from .email_parser import extract_all_email_ip_candidates, assess_origin_ip

    raw_text = case_id_or_headers
    case = db.query(CaseModel).filter(CaseModel.case_id.ilike(case_id_or_headers.strip())).first()
    if case and case.raw_headers:
        raw_text = case.raw_headers

    candidates = extract_all_email_ip_candidates(raw_text)
    origin_assessment = assess_origin_ip(candidates)
    return {
        "candidates": candidates,
        "originAssessment": origin_assessment
    }


# 10. get_geolocation_details
def get_geolocation_details(ip: str) -> Dict[str, Any]:
    """Query authoritative IP geolocation telemetry (coordinates, ISP, ASN, reverse DNS)."""
    return lookup_ip_geolocation(ip.strip())


# 11. get_evidence_records
def get_evidence_records(db: Session, investigation_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieve custody records and SHA-256 hashes from the Evidence Vault."""
    q = db.query(EvidenceModel)
    if investigation_id:
        q = q.filter(EvidenceModel.investigation_id.ilike(investigation_id.strip()))
    items = q.order_by(desc(EvidenceModel.created_at)).all()
    return [i.to_dict() for i in items]


# 12. verify_evidence_hash
def verify_evidence_hash(
    db: Session,
    evidence_id: str,
    expected_hash: Optional[str] = None,
    raw_content: Optional[str] = None
) -> Dict[str, Any]:
    """Cryptographically verify the SHA-256 hash of an evidence vault item."""
    return run_verify_evidence_hash(db, evidence_id=evidence_id, expected_hash=expected_hash, raw_content=raw_content)


# 13. list_forensic_reports
def list_forensic_reports(db: Session, case_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """List archived forensic reports, threat levels, and generation timestamps."""
    q = db.query(ReportModel)
    if case_id:
        q = q.filter(ReportModel.case_id.ilike(case_id.strip()))
    reports = q.order_by(desc(ReportModel.created_at)).all()
    return [r.to_dict() for r in reports]


# 14. generate_forensic_report
def generate_forensic_report(
    db: Session,
    case_id: str,
    report_format: str = "PDF"
) -> Dict[str, Any]:
    """Generate an authoritative digital forensic report (PDF, JSON, or STIX 2.1) for an investigation."""
    case = db.query(CaseModel).filter(CaseModel.case_id.ilike(case_id.strip())).first()
    if not case:
        raise ValueError(f"Investigation case '{case_id}' not found.")
    return generate_case_report(db, case_data=case.to_dict(), report_format=report_format)


# 15. get_sync_status
def get_sync_status(db: Session, user_id: str = "analyst-default") -> Dict[str, Any]:
    """Retrieve synchronization health, folder distribution, and last sync logs."""
    accounts = db.query(GmailAccountModel).all()
    total_messages = db.query(GmailSyncedMessageModel).count()
    genuine_count = db.query(GmailSyncedMessageModel).filter(GmailSyncedMessageModel.folder == "genuine").count()
    spam_count = db.query(GmailSyncedMessageModel).filter(GmailSyncedMessageModel.folder == "spam").count()
    review_count = db.query(GmailSyncedMessageModel).filter(GmailSyncedMessageModel.folder == "review").count()

    inbox_count = db.query(GmailSyncedMessageModel).filter(GmailSyncedMessageModel.is_inbox == True).count()
    trash_count = db.query(GmailSyncedMessageModel).filter(GmailSyncedMessageModel.is_trash == True).count()

    recent_logs = db.query(GmailSyncLogModel).order_by(desc(GmailSyncLogModel.started_at)).limit(5).all()

    return {
        "connectedAccountsCount": len(accounts),
        "totalSyncedMessages": total_messages,
        "classificationDistribution": {
            "genuine": genuine_count,
            "spam": spam_count,
            "review": review_count
        },
        "nativeLocations": {
            "inbox": inbox_count,
            "trash": trash_count
        },
        "recentLogs": [
            {
                "id": l.id,
                "accountId": l.account_id,
                "status": l.status,
                "messagesFetched": l.messages_fetched,
                "startedAt": l.started_at.isoformat() if l.started_at else None
            } for l in recent_logs
        ]
    }


# 16. get_recommended_actions
def get_recommended_actions(db: Session, case_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieve security remediation and containment recommendations for an investigation or overall posture."""
    if case_id:
        case = db.query(CaseModel).filter(CaseModel.case_id.ilike(case_id.strip())).first()
        if case:
            c_dict = case.to_dict()
            return c_dict.get("recommendedActions") or []

    # Default SOC Tier 2 operational recommendations
    return [
        {"id": 1, "priority": "High", "action": "Block identified C2 IP addresses at enterprise border firewall."},
        {"id": 2, "priority": "High", "action": "Revoke active session tokens and reset credentials for targeted recipient accounts."},
        {"id": 3, "priority": "Medium", "action": "Submit malicious indicators to SIEM and update mail server DMARC reject policies."},
        {"id": 4, "priority": "Low", "action": "Conduct recipient awareness review for spear-phishing and social engineering tactics."}
    ]


# 17. get_application_health
def get_application_health(db: Session) -> Dict[str, Any]:
    """Check health of backend services, database connectivity, and data stores."""
    try:
        # DB check
        db.execute(text("SELECT 1"))
        db_status = "connected"
    except Exception as err:
        db_status = f"error: {str(err)}"

    return {
        "status": "operational" if db_status == "connected" else "degraded",
        "database": db_status,
        "version": "2.4.0",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


# 18. get_latest_investigation
def get_latest_investigation(db: Session) -> Optional[Dict[str, Any]]:
    """Retrieve the most recently created investigation case."""
    case = db.query(CaseModel).order_by(desc(CaseModel.created_at)).first()
    return case.to_dict() if case else None


# 19. get_highest_risk_emails
def get_highest_risk_emails(db: Session, limit: int = 5) -> List[Dict[str, Any]]:
    """Retrieve synchronized emails with the highest risk scores."""
    msgs = db.query(GmailSyncedMessageModel).order_by(desc(GmailSyncedMessageModel.risk_score)).limit(limit).all()
    return [m.to_dict() for m in msgs]


# 20. filter_emails_by_dmarc_failure
def filter_emails_by_dmarc_failure(db: Session, limit: int = 10) -> List[Dict[str, Any]]:
    """Retrieve synchronized emails where DMARC evaluation failed or was rejected."""
    msgs = db.query(GmailSyncedMessageModel).all()
    fails = []
    for m in msgs:
        auth_s = m.auth_summary or {}
        dmarc = auth_s.get("dmarc", {})
        status = str(dmarc.get("status") if isinstance(dmarc, dict) else dmarc).lower()
        if "fail" in status or "reject" in status or "quarantine" in status:
            fails.append(m.to_dict())
            if len(fails) >= limit:
                break
    return fails


# 21. filter_emails_by_attachments
def filter_emails_by_attachments(db: Session, limit: int = 10) -> List[Dict[str, Any]]:
    """Retrieve synchronized emails containing attached files or archives."""
    msgs = db.query(GmailSyncedMessageModel).all()
    with_att = [m.to_dict() for m in msgs if m.attachments_json and len(m.attachments_json) > 0]
    return with_att[:limit]


# 22. filter_emails_by_native_location
def filter_emails_by_native_location(db: Session, location: str = "spam", limit: int = 10) -> List[Dict[str, Any]]:
    """Retrieve synchronized emails filtered by native Gmail location (inbox, spam, trash)."""
    q = db.query(GmailSyncedMessageModel)
    loc = location.lower()
    if loc == "spam":
        q = q.filter(GmailSyncedMessageModel.is_spam == True)
    elif loc == "trash":
        q = q.filter(GmailSyncedMessageModel.is_trash == True)
    elif loc == "inbox":
        q = q.filter(GmailSyncedMessageModel.is_inbox == True)
    return [m.to_dict() for m in q.limit(limit).all()]


# Tool Registry
TOOL_REGISTRY = {
    "get_application_context": get_application_context,
    "get_dashboard_statistics": get_dashboard_statistics,
    "search_gmail_messages": search_gmail_messages,
    "filter_gmail_messages": filter_gmail_messages,
    "get_email_details": get_email_details,
    "summarize_email_collection": summarize_email_collection,
    "get_investigation_details": get_investigation_details,
    "get_case_timeline": get_case_timeline,
    "get_ip_candidates": get_ip_candidates,
    "get_geolocation_details": get_geolocation_details,
    "get_evidence_records": get_evidence_records,
    "verify_evidence_hash": verify_evidence_hash,
    "list_forensic_reports": list_forensic_reports,
    "generate_forensic_report": generate_forensic_report,
    "get_sync_status": get_sync_status,
    "get_recommended_actions": get_recommended_actions,
    "get_application_health": get_application_health,
    "get_latest_investigation": get_latest_investigation,
    "get_highest_risk_emails": get_highest_risk_emails,
    "filter_emails_by_dmarc_failure": filter_emails_by_dmarc_failure,
    "filter_emails_by_attachments": filter_emails_by_attachments,
    "filter_emails_by_native_location": filter_emails_by_native_location,
}


def execute_assistant_tool(
    tool_name: str,
    args: Dict[str, Any],
    db: Session,
    user_id: str = "analyst-default"
) -> Any:
    """Execute a registered assistant tool with authorized parameters and exception containment."""
    if tool_name not in TOOL_REGISTRY:
        raise ValueError(f"Unknown assistant tool: '{tool_name}'")

    func = TOOL_REGISTRY[tool_name]
    kwargs = dict(args or {})

    # Pass db and user_id where appropriate based on function signature
    import inspect
    sig = inspect.signature(func)
    if "db" in sig.parameters:
        kwargs["db"] = db
    if "user_id" in sig.parameters and "user_id" not in kwargs:
        kwargs["user_id"] = user_id

    try:
        return func(**kwargs)
    except Exception as err:
        logger.error(f"[Assistant Tool Error] Tool '{tool_name}' failed: {err}", exc_info=True)
        return {"error": str(err), "tool": tool_name}
