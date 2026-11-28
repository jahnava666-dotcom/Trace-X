import csv
import io
import json
from datetime import datetime, timedelta
from typing import List, Optional, Any
from fastapi import APIRouter, Depends, Query, HTTPException, Response, status
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import or_, desc, asc

from ...db.session import get_db
from ...models.case import CaseModel
from ...models.report import ReportModel
from ...services.report_generator import generate_case_report, generate_case_pdf
from ...services.ioc_service import (
    validate_and_classify_iocs,
    generate_stix21_bundle,
    generate_ioc_csv,
    generate_ioc_txt
)
from ...schemas.forensics import GeneratedReport, ReportDetailResponse

router = APIRouter(tags=["Forensic Reports"])

DEMO_CASE_IDS = {"CASE-1024", "CASE-DOWNLOAD-TEST", "CASE-TEST-1"}

class GenerateReportRequest(BaseModel):
    caseId: str
    format: Optional[str] = "PDF"  # 'PDF' | 'JSON' | 'STIX 2.1' | 'CSV' | 'TXT'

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

@router.get("/reports", response_model=List[GeneratedReport])
def list_reports(
    search: Optional[str] = Query(None, description="Search by report ID, case ID, or title"),
    threat_level: Optional[str] = Query(None, description="Filter by threat level"),
    format: Optional[str] = Query(None, description="Filter by format: PDF, JSON, STIX 2.1"),
    view: Optional[str] = Query("operational", description="operational (hide demo) | archive (all)"),
    date_range: Optional[str] = Query(None, description="all | today | 7days | 30days"),
    sort: Optional[str] = Query("newest", description="newest | oldest | riskScore"),
    limit: Optional[int] = Query(None, ge=1, le=500),
    offset: Optional[int] = Query(0, ge=0),
    db: Session = Depends(get_db)
):
    """
    List generated forensic dossiers and reports.
    Supports search across report IDs, case IDs and titles, multi-criteria filtering,
    and operational separation from test/demo fixtures.
    """
    query = db.query(ReportModel)

    # Operational view hides demo fixtures
    if view != "archive" and view != "all":
        query = query.filter(
            ~ReportModel.case_id.in_(list(DEMO_CASE_IDS)),
            ~ReportModel.case_id.ilike("%demo%"),
            ~ReportModel.case_id.ilike("%test%")
        )

    if search and search.strip():
        s = f"%{search.strip()}%"
        query = query.filter(
            or_(
                ReportModel.report_id.ilike(s),
                ReportModel.case_id.ilike(s),
                ReportModel.title.ilike(s),
                ReportModel.summary.ilike(s)
            )
        )

    if threat_level and threat_level.lower() != "all":
        query = query.filter(ReportModel.threat_level.ilike(f"%{threat_level.strip()}%"))

    if format and format.lower() != "all":
        query = query.filter(ReportModel.format.ilike(format.strip()))

    if date_range and date_range != "all":
        now = datetime.utcnow()
        if date_range == "today":
            cutoff = now - timedelta(days=1)
            query = query.filter(ReportModel.created_at >= cutoff)
        elif date_range == "7days":
            cutoff = now - timedelta(days=7)
            query = query.filter(ReportModel.created_at >= cutoff)
        elif date_range == "30days":
            cutoff = now - timedelta(days=30)
            query = query.filter(ReportModel.created_at >= cutoff)

    if sort == "oldest":
        query = query.order_by(asc(ReportModel.created_at))
    elif sort == "riskScore":
        query = query.order_by(desc(ReportModel.risk_score))
    else:
        query = query.order_by(desc(ReportModel.created_at))

    if offset:
        query = query.offset(offset)
    if limit:
        query = query.limit(limit)

    reports = query.all()
    return [r.to_dict() for r in reports]

@router.get("/reports/{report_id}", response_model=ReportDetailResponse)
def get_report_detail(
    report_id: str,
    db: Session = Depends(get_db)
):
    """
    Retrieve an individual forensic report and its linked investigation case dossier.
    Enforces exact report matching; never falls back to CASE-1024 or latest report.
    """
    report = db.query(ReportModel).filter(ReportModel.report_id == report_id).first()
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Forensic report '{report_id}' not found."
        )

    case = db.query(CaseModel).filter(CaseModel.case_id == report.case_id).first()
    case_data = case.to_dict() if case else None

    return ReportDetailResponse(
        report=report.to_dict(),
        case=case_data
    )

@router.get("/reports/{report_id}/download")
def download_report(
    report_id: str,
    db: Session = Depends(get_db)
):
    """
    Download forensic report content in authentic binary or text format.
    Serves authentic ReportLab PDF bytes starting with %PDF- for PDF reports.
    """
    report = db.query(ReportModel).filter(ReportModel.report_id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail=f"Forensic report '{report_id}' not found.")

    fmt = (report.format or "PDF").upper()

    if fmt == "PDF":
        case = db.query(CaseModel).filter(CaseModel.case_id == report.case_id).first()
        case_data = case.to_dict() if case else {
            "caseId": report.case_id,
            "verdict": report.threat_level,
            "riskScore": report.risk_score,
            "summary": report.summary,
            "date": report.created_at.strftime("%Y-%m-%d %H:%M:%S UTC") if report.created_at else None,
            "assignedAnalyst": report.author,
            "subject": report.title,
            "auth": {},
            "signals": [],
            "infrastructureHops": [],
            "recommendedActions": []
        }
        pdf_bytes = generate_case_pdf(case_data, report.report_id, report.author)
        filename = f"TRACE-X_Report_{report.report_id}_{report.case_id}.pdf"
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Content-Type": "application/pdf"
            }
        )

    elif fmt in ("JSON", "STIX", "STIX 2.1"):
        ext = "json"
        content_bytes = (report.content or report.summary or "{}").encode("utf-8")
        filename = f"TRACE-X_Report_{report.report_id}_{report.case_id}.{ext}"
        return Response(
            content=content_bytes,
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Content-Type": "application/json"
            }
        )

    else:
        filename = f"TRACE-X_Report_{report.report_id}_{report.case_id}.txt"
        return PlainTextResponse(
            content=report.content or report.summary or "",
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'}
        )

@router.post("/reports/generate", response_model=GeneratedReport)
def generate_report_endpoint(
    payload: GenerateReportRequest,
    db: Session = Depends(get_db)
):
    """
    Generate an authoritative digital forensic report (PDF Dossier, STIX 2.1 CTI bundle, or JSON).
    """
    case = db.query(CaseModel).filter(CaseModel.case_id.ilike(payload.caseId)).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation case '{payload.caseId}' not found."
        )

    report_dict = generate_case_report(
        db=db,
        case_data=case.to_dict(),
        report_format=payload.format or "PDF"
    )
    return report_dict

@router.get("/reports/export-csv")
@router.get("/cases/export-csv")
def export_investigations_csv(
    view: Optional[str] = Query("operational", description="operational (hide demo) | archive (all)"),
    db: Session = Depends(get_db)
):
    """
    Export all investigation cases and forensic dossiers as RFC-4180 compliant CSV.
    Strictly prevents CSV Formula / DDE Injection by prefixing leading =, +, -, @, \\t, \\r characters.
    """
    query = db.query(CaseModel)
    if view != "archive" and view != "all":
        query = query.filter(
            ~CaseModel.case_id.in_(list(DEMO_CASE_IDS)),
            CaseModel.is_simulated_demo == False,
            ~CaseModel.case_id.ilike("%demo%"),
            ~CaseModel.case_id.ilike("%test%")
        )
    query = query.order_by(desc(CaseModel.created_at))
    cases = query.all()

    # Pre-fetch reports indexed by case_id
    reports = db.query(ReportModel).all()
    case_to_report = {r.case_id: r.report_id for r in reports}

    output = io.StringIO()
    writer = csv.writer(output, dialect='excel', quoting=csv.QUOTE_MINIMAL)

    # Header Row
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

@router.get("/cases/{case_id}/iocs/validated")
def get_case_validated_iocs(
    case_id: str,
    db: Session = Depends(get_db)
):
    """Retrieve curated, contextually validated Indicators of Compromise for an investigation case."""
    case = db.query(CaseModel).filter(CaseModel.case_id.ilike(case_id)).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation case '{case_id}' not found."
        )
    return validate_and_classify_iocs(case.to_dict())

@router.get("/cases/{case_id}/iocs/export")
def export_case_iocs(
    case_id: str,
    format: str = Query("stix", pattern="^(stix|json|csv|txt)$", description="Export format: stix | json | csv | txt"),
    db: Session = Depends(get_db)
):
    """
    Export curated threat intelligence indicators in machine-readable formats:
    STIX 2.1 JSON, Standard JSON, RFC-4180 CSV, or Plain Text.
    """
    case = db.query(CaseModel).filter(CaseModel.case_id.ilike(case_id)).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation case '{case_id}' not found."
        )

    ioc_package = validate_and_classify_iocs(case.to_dict())
    fmt = format.lower()

    if fmt == "stix":
        stix_bundle = generate_stix21_bundle(ioc_package)
        content_bytes = json.dumps(stix_bundle, indent=2).encode("utf-8")
        filename = f"{case_id}_Threat_Intel_STIX21.json"
        return Response(
            content=content_bytes,
            media_type="application/vnd.oasis.stix+json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'}
        )
    elif fmt == "json":
        content_bytes = json.dumps(ioc_package, indent=2).encode("utf-8")
        filename = f"{case_id}_Threat_Intel_Package.json"
        return Response(
            content=content_bytes,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'}
        )
    elif fmt == "csv":
        csv_str = generate_ioc_csv(ioc_package)
        filename = f"{case_id}_Indicators_of_Compromise.csv"
        return Response(
            content=csv_str.encode("utf-8"),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'}
        )
    else:  # txt
        txt_str = generate_ioc_txt(ioc_package)
        filename = f"{case_id}_Threat_Intel_Summary.txt"
        return PlainTextResponse(
            content=txt_str,
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'}
        )
