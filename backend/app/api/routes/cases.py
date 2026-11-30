import csv
import io
from datetime import datetime
from typing import List, Optional, Any
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session
from sqlalchemy import or_, desc, asc
from ...db.session import get_db
from ...models.case import CaseModel
from ...models.evidence import EvidenceModel
from ...models.audit import AuditLogModel
from ...schemas.forensics import UpdateStatusRequest

router = APIRouter(tags=["Investigation Cases"])

@router.get("/cases/stats")
def get_dashboard_statistics(
    db: Session = Depends(get_db)
):
    """
    Compute genuine dashboard statistics from actual database records.
    Returns real counts; handles empty databases without artificial padding.
    """
    total_cases = db.query(CaseModel).count()
    from ...models.gmail import GmailSyncedMessageModel, GmailAccountModel
    mailbox_count = db.query(GmailSyncedMessageModel).count()
    manual_uploads_count = max(0, total_cases - mailbox_count)

    active_acc = db.query(GmailAccountModel).filter(GmailAccountModel.is_active == True).first()
    last_sync_iso = active_acc.last_sync_time.isoformat() if (active_acc and active_acc.last_sync_time) else None

    if total_cases == 0:
        return {
            "analyzedCount": 0,
            "mailboxCount": 0,
            "manualUploadsCount": 0,
            "threatsCount": 0,
            "highRiskCount": 0,
            "criticalCount": 0,
            "likelySafeCount": 0,
            "suspiciousCount": 0,
            "lastSyncTime": last_sync_iso,
            "isRealtimeLive": True
        }

    critical_count = db.query(CaseModel).filter(CaseModel.verdict == "Critical Threat").count()
    high_risk_count = db.query(CaseModel).filter(CaseModel.verdict == "High Risk").count()
    suspicious_count = db.query(CaseModel).filter(CaseModel.verdict == "Suspicious").count()
    likely_safe_count = db.query(CaseModel).filter(CaseModel.verdict == "Likely Safe").count()
    threats_count = critical_count + high_risk_count + suspicious_count

    return {
        "analyzedCount": total_cases,
        "mailboxCount": mailbox_count,
        "manualUploadsCount": manual_uploads_count,
        "threatsCount": threats_count,
        "highRiskCount": high_risk_count,
        "criticalCount": critical_count,
        "likelySafeCount": likely_safe_count,
        "suspiciousCount": suspicious_count,
        "lastSyncTime": last_sync_iso,
        "isRealtimeLive": True
    }

@router.get("/search")
def global_search(
    q: str = Query(..., min_length=1, description="Search query string"),
    db: Session = Depends(get_db)
):
    """
    Global forensic search across Case IDs, IP addresses, sender emails,
    domains, subjects, and evidence SHA-256 hashes.
    """
    query_str = q.strip()
    if not query_str:
        return {"cases": [], "evidence": [], "totalMatches": 0, "query": ""}

    search_pattern = f"%{query_str}%"
    
    # 1. Direct text match on CaseModel
    direct_cases = db.query(CaseModel).filter(
        or_(
            CaseModel.case_id.ilike(search_pattern),
            CaseModel.email.ilike(search_pattern),
            CaseModel.from_address.ilike(search_pattern),
            CaseModel.subject.ilike(search_pattern)
        )
    ).all()
    
    matched_case_ids = {c.case_id: c.to_dict() for c in direct_cases}
    
    # 2. Check JSON fields or all cases for IP / domain matches
    all_cases = db.query(CaseModel).all()
    q_lower = query_str.lower()
    for c in all_cases:
        if c.case_id in matched_case_ids:
            continue
        c_dict = c.to_dict()
        match_found = False
        primary_ip = (c_dict.get("primaryInfrastructure") or {}).get("ip", "").lower()
        if q_lower in primary_ip:
            match_found = True
        if not match_found:
            for hop in c_dict.get("infrastructureHops", []):
                if q_lower in (hop.get("ip") or "").lower() or q_lower in (hop.get("isp") or "").lower() or q_lower in (hop.get("country") or "").lower():
                    match_found = True
                    break
        if not match_found:
            iocs = c_dict.get("iocs", {})
            for ip in iocs.get("ips", []):
                if q_lower in ip.lower():
                    match_found = True; break
            for d in iocs.get("domains", []):
                if q_lower in d.lower():
                    match_found = True; break
            for u in iocs.get("urls", []):
                if q_lower in u.lower():
                    match_found = True; break
            for att in iocs.get("attachments", []):
                if q_lower in (att.get("sha256") or "").lower() or q_lower in (att.get("filename") or "").lower():
                    match_found = True; break
        if match_found:
            matched_case_ids[c.case_id] = c_dict

    # 3. Search Evidence Vault
    matched_evidence = db.query(EvidenceModel).filter(
        or_(
            EvidenceModel.sha256_hash.ilike(search_pattern),
            EvidenceModel.description.ilike(search_pattern),
            EvidenceModel.source.ilike(search_pattern),
            EvidenceModel.investigation_id.ilike(search_pattern)
        )
    ).limit(20).all()
    evidence_dicts = [e.to_dict() for e in matched_evidence]

    for ev in evidence_dicts:
        inv_id = ev.get("investigation_id")
        if inv_id and inv_id not in matched_case_ids:
            c = db.query(CaseModel).filter(CaseModel.case_id.ilike(inv_id)).first()
            if c:
                matched_case_ids[c.case_id] = c.to_dict()

    results_cases = list(matched_case_ids.values())
    return {
        "cases": results_cases,
        "evidence": evidence_dicts,
        "totalMatches": len(results_cases) + len(evidence_dicts),
        "query": query_str
    }

@router.get("/notifications")
def get_system_notifications(
    db: Session = Depends(get_db)
):
    """
    Retrieve real application notifications derived from actual
    investigation records and audit log events.
    """
    audit_logs = db.query(AuditLogModel).order_by(AuditLogModel.created_at.desc()).limit(15).all()
    recent_cases = db.query(CaseModel).order_by(CaseModel.created_at.desc()).limit(10).all()

    notifications = []
    
    # 1. Critical and High-Risk case alerts
    for c in recent_cases:
        if c.verdict in ("Critical Threat", "High Risk"):
            urgent = (c.verdict == "Critical Threat")
            notifications.append({
                "id": f"notif-case-{c.case_id}",
                "caseId": c.case_id,
                "title": f"{c.verdict}: {c.case_id}",
                "desc": f"{c.subject} (Score: {c.risk_score}/100) from {c.from_address}",
                "time": c.date.split(",")[0] if "," in c.date else c.date,
                "unread": True,
                "urgent": urgent,
                "type": "threat_alert"
            })
            
    # 2. Audit log activity
    for log in audit_logs:
        action_title = {
            "EMAIL_ANALYZED": "Email Analysis Completed",
            "CASE_RECORDED": "Investigation Cataloged",
            "CASE_STATUS_UPDATED": "Case Status Changed",
            "CASE_DELETED": "Case Record Archived",
            "EVIDENCE_STORED": "Evidence Secured in Vault"
        }.get(log.action, f"System Event: {log.action}")
        
        meta = log.metadata_json or {}
        desc = meta.get("subject") or meta.get("title") or f"Resource {log.resource_type} {log.resource_id or ''}".strip()
        time_str = log.created_at.strftime("%b %d, %H:%M") if log.created_at else "Recently"
        
        notifications.append({
            "id": f"notif-audit-{log.id}",
            "caseId": log.resource_id if log.resource_type == "INVESTIGATION" else None,
            "title": action_title,
            "desc": desc,
            "time": time_str,
            "unread": False,
            "urgent": False,
            "type": "audit_event"
        })

    return notifications[:12]

@router.get("/cases")
def list_investigation_cases(
    search: Optional[str] = Query(None, description="Search across caseId, sender, subject, IP"),
    verdict: Optional[str] = Query(None, description="Filter by verdict"),
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by status"),
    sort_by: Optional[str] = Query("date", description="Sort by 'date' or 'riskScore'"),
    order: Optional[str] = Query("desc", description="'asc' or 'desc'"),
    db: Session = Depends(get_db)
):
    """List all recorded investigation cases with optional filtering, search, and sorting."""
    query = db.query(CaseModel)

    if verdict and verdict != "All":
        if verdict == "Safe":
            query = query.filter(CaseModel.verdict == "Likely Safe")
        elif verdict == "Threats":
            query = query.filter(CaseModel.verdict != "Likely Safe")
        elif verdict == "Critical":
            query = query.filter(CaseModel.verdict == "Critical Threat")
        else:
            query = query.filter(CaseModel.verdict.ilike(verdict))

    if status_filter and status_filter != "All":
        query = query.filter(CaseModel.status.ilike(status_filter))

    if search and search.strip():
        s = f"%{search.strip()}%"
        query = query.filter(
            or_(
                CaseModel.case_id.ilike(s),
                CaseModel.email.ilike(s),
                CaseModel.from_address.ilike(s),
                CaseModel.subject.ilike(s)
            )
        )

    if sort_by == "riskScore":
        if order == "asc":
            query = query.order_by(asc(CaseModel.risk_score))
        else:
            query = query.order_by(desc(CaseModel.risk_score))
    else:
        if order == "asc":
            query = query.order_by(asc(CaseModel.created_at))
        else:
            query = query.order_by(desc(CaseModel.created_at))

    cases = query.all()
    return [c.to_dict() for c in cases]

@router.post("/cases", status_code=status.HTTP_201_CREATED)
def create_investigation_case(
    payload: dict,
    db: Session = Depends(get_db)
):
    """
    Directly ingest or persist an investigation case record.
    Supports creating new cases and saving customized investigations.
    """
    case_id = payload.get("caseId") or f"CASE-{int(datetime.utcnow().timestamp()) % 10000}"
    
    # Check if case exists already
    existing = db.query(CaseModel).filter(CaseModel.case_id.ilike(case_id)).first()
    if existing:
        # Update existing
        if "subject" in payload: existing.subject = payload["subject"]
        if "verdict" in payload: existing.verdict = payload["verdict"]
        if "riskScore" in payload: existing.risk_score = payload["riskScore"]
        if "status" in payload: existing.status = payload["status"]
        if "summary" in payload: existing.summary = payload["summary"]
        if "auth" in payload: existing.auth = payload["auth"]
        if "signals" in payload: existing.signals = payload["signals"]
        if "infrastructureHops" in payload: existing.infrastructure_hops = payload["infrastructureHops"]
        if "primaryInfrastructure" in payload: existing.primary_infrastructure = payload["primaryInfrastructure"]
        if "threatIntel" in payload: existing.threat_intel = payload["threatIntel"]
        if "iocs" in payload: existing.iocs = payload["iocs"]
        if "recommendedActions" in payload: existing.recommended_actions = payload["recommendedActions"]
        db.commit()
        db.refresh(existing)
        return existing.to_dict()

    new_case = CaseModel(
        case_id=case_id,
        email=payload.get("email") or payload.get("from") or "security@analyzed-threat.org",
        date=payload.get("date") or datetime.utcnow().strftime("%b %d, %Y, %I:%M %p"),
        received_time=payload.get("receivedTime") or datetime.utcnow().strftime("%H:%M:%S UTC"),
        subject=payload.get("subject") or f"Investigation {case_id}",
        from_address=payload.get("from") or payload.get("from_address") or payload.get("email") or "unknown@sender.org",
        reply_to=payload.get("replyTo") or "",
        return_path=payload.get("returnPath") or "",
        message_id=payload.get("messageId") or f"<{case_id.lower()}@tracex.local>",
        risk_score=payload.get("riskScore", 50),
        verdict=payload.get("verdict", "Suspicious"),
        summary=payload.get("summary") or "Investigation case cataloged in TRACE-X.",
        status=payload.get("status", "Open"),
        assigned_analyst=payload.get("assignedAnalyst", "Alex Carter (SOC Tier 2)"),
        auth=payload.get("auth", {}),
        signals=payload.get("signals", []),
        infrastructure_hops=payload.get("infrastructureHops", []),
        primary_infrastructure=payload.get("primaryInfrastructure", {}),
        timeline=payload.get("timeline", []),
        threat_intel=payload.get("threatIntel", []),
        iocs=payload.get("iocs", {"domains": [], "ips": [], "urls": [], "attachments": []}),
        recommended_actions=payload.get("recommendedActions", []),
        raw_headers=payload.get("rawHeaders", ""),
        is_simulated_demo=payload.get("isSimulatedDemo", False),
        geo_metadata=payload.get("geoMetadata", {})
    )
    db.add(new_case)

    audit = AuditLogModel(
        action="CASE_RECORDED",
        resource_type="INVESTIGATION",
        resource_id=case_id,
        metadata_json={
            "subject": new_case.subject,
            "verdict": new_case.verdict,
            "riskScore": new_case.risk_score
        }
    )
    db.add(audit)
    db.commit()
    db.refresh(new_case)
    return new_case.to_dict()

def sanitize_csv_cell(val: Any) -> str:
    """
    Sanitize cell value to prevent CSV Formula / DDE Injection.
    Any string beginning with =, +, -, @, \\t, or \\r will be prefixed with a single quote.
    """
    if val is None:
        return ""
    s = str(val).strip()
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{s}"
    return s

@router.get("/cases/export-csv")
def export_cases_csv(
    view: Optional[str] = Query("operational", description="operational (hide demo) | archive (all)"),
    db: Session = Depends(get_db)
):
    """
    Export all investigation cases as RFC-4180 compliant CSV.
    Strictly prevents CSV Formula / DDE Injection by prefixing leading =, +, -, @, \\t, \\r characters.
    """
    demo_case_ids = {"CASE-1024", "CASE-DOWNLOAD-TEST", "CASE-TEST-1"}
    query = db.query(CaseModel)
    if view != "archive" and view != "all":
        query = query.filter(
            ~CaseModel.case_id.in_(list(demo_case_ids)),
            CaseModel.is_simulated_demo == False,
            ~CaseModel.case_id.ilike("%demo%"),
            ~CaseModel.case_id.ilike("%test%")
        )
    query = query.order_by(desc(CaseModel.created_at))
    cases = query.all()

    from ...models.report import ReportModel
    reports = db.query(ReportModel).all()
    case_to_report = {r.case_id: r.report_id for r in reports}

    output = io.StringIO()
    writer = csv.writer(output, dialect='excel', quoting=csv.QUOTE_MINIMAL)

    headers = [
        "Case ID",
        "Report ID",
        "Date",
        "Received Time",
        "Sender",
        "Subject",
        "Threat Verdict",
        "Risk Score",
        "Status",
        "Assigned Analyst",
        "Origin IP",
        "Origin Country",
        "SPF Status",
        "DKIM Status",
        "DMARC Status"
    ]
    writer.writerow(headers)

    for c in cases:
        c_dict = c.to_dict()
        primary_infra = c_dict.get("primaryInfrastructure") or {}
        auth = c_dict.get("auth") or {}
        report_id = case_to_report.get(c.case_id, "N/A")

        row = [
            sanitize_csv_cell(c.case_id),
            sanitize_csv_cell(report_id),
            sanitize_csv_cell(c.date),
            sanitize_csv_cell(c.received_time),
            sanitize_csv_cell(c.from_address or c.email),
            sanitize_csv_cell(c.subject),
            sanitize_csv_cell(c.verdict),
            sanitize_csv_cell(c.risk_score),
            sanitize_csv_cell(c.status),
            sanitize_csv_cell(c.assigned_analyst),
            sanitize_csv_cell(primary_infra.get("ip")),
            sanitize_csv_cell(primary_infra.get("country")),
            sanitize_csv_cell(auth.get("spf", {}).get("status", "N/A")),
            sanitize_csv_cell(auth.get("dkim", {}).get("status", "N/A")),
            sanitize_csv_cell(auth.get("dmarc", {}).get("status", "N/A"))
        ]
        writer.writerow(row)

    csv_data = output.getvalue()
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"TRACE-X_Investigations_Export_{timestamp}.csv"

    return Response(
        content=csv_data.encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Type": "text/csv; charset=utf-8"
        }
    )

@router.get("/cases/{case_id}")
def get_investigation_case(
    case_id: str,
    db: Session = Depends(get_db)
):
    """Retrieve detailed forensic telemetry for a specific investigation case."""
    case = db.query(CaseModel).filter(CaseModel.case_id.ilike(case_id)).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation case '{case_id}' not found."
        )
    return case.to_dict()

@router.patch("/cases/{case_id}/status")
def update_case_status(
    case_id: str,
    payload: UpdateStatusRequest,
    db: Session = Depends(get_db)
):
    """Update investigation case status ('Open' | 'Under Review' | 'Mitigated' | 'Closed')."""
    valid_statuses = {"Open", "Under Review", "Mitigated", "Closed"}
    if payload.status not in valid_statuses:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid status '{payload.status}'. Allowed: {', '.join(valid_statuses)}"
        )

    case = db.query(CaseModel).filter(CaseModel.case_id.ilike(case_id)).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case '{case_id}' not found."
        )

    old_status = case.status
    case.status = payload.status
    
    audit = AuditLogModel(
        action="CASE_STATUS_UPDATED",
        resource_type="INVESTIGATION",
        resource_id=case.case_id,
        metadata_json={
            "oldStatus": old_status,
            "newStatus": payload.status
        }
    )
    db.add(audit)
    db.commit()
    db.refresh(case)
    return case.to_dict()

@router.delete("/cases/{case_id}")
def delete_investigation_case(
    case_id: str,
    db: Session = Depends(get_db)
):
    """Delete an investigation case and associated telemetry."""
    case = db.query(CaseModel).filter(CaseModel.case_id.ilike(case_id)).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case '{case_id}' not found."
        )

    db.delete(case)
    audit = AuditLogModel(
        action="CASE_DELETED",
        resource_type="INVESTIGATION",
        resource_id=case_id
    )
    db.add(audit)
    db.commit()
    return {"message": f"Case '{case_id}' successfully removed."}
