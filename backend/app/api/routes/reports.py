from typing import List, Optional
from fastapi import APIRouter, Depends, Query, HTTPException, Response, status
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel
import json
from sqlalchemy.orm import Session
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
from ...schemas.forensics import GeneratedReport

router = APIRouter(tags=["Forensic Reports"])

class GenerateReportRequest(BaseModel):
    caseId: str
    format: Optional[str] = "PDF"  # 'PDF' | 'JSON' | 'STIX 2.1' | 'CSV' | 'TXT'

@router.get("/reports", response_model=List[GeneratedReport])
def list_reports(
    db: Session = Depends(get_db)
):
    """List all generated forensic dossiers and reports."""
    reports = db.query(ReportModel).order_by(ReportModel.created_at.desc()).all()
    return [r.to_dict() for r in reports]

@router.get("/cases/{case_id}/iocs/validated")
def get_case_validated_iocs(
    case_id: str,
    db: Session = Depends(get_db)
):
    """
    Retrieve curated, contextually validated Indicators of Compromise for an investigation case.
    Prevents loopback, private subnets, and reputable mail infrastructure from being marked as threats.
    """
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

@router.get("/reports/{report_id}/download")
def download_report(
    report_id: str,
    db: Session = Depends(get_db)
):
    """Download forensic report content in authentic binary or text format."""
    report = db.query(ReportModel).filter(ReportModel.report_id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    fmt = (report.format or "PDF").upper()

    if fmt == "PDF":
        case = db.query(CaseModel).filter(CaseModel.case_id == report.case_id).first()
        case_data = case.to_dict() if case else {
            "caseId": report.case_id,
            "verdict": report.threat_level,
            "riskScore": report.risk_score,
            "summary": report.summary,
            "date": report.created_at.strftime("%Y-%m-%d %H:%M:%S UTC") if report.created_at else None
        }
        pdf_bytes = generate_case_pdf(case_data, report.report_id, report.author)
        filename = f"{report.report_id}_{report.case_id}.pdf"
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
        filename = f"{report.report_id}_{report.case_id}.{ext}"
        return Response(
            content=content_bytes,
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Content-Type": "application/json"
            }
        )

    else:
        filename = f"{report.report_id}_{report.case_id}.txt"
        return PlainTextResponse(
            content=report.content or report.summary or "",
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'}
        )
