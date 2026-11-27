from typing import List, Optional
from fastapi import APIRouter, Depends, Query, HTTPException, Response, status
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session
from ...db.session import get_db
from ...models.case import CaseModel
from ...models.report import ReportModel
from ...services.report_generator import generate_case_report, generate_case_pdf
from ...schemas.forensics import GeneratedReport

router = APIRouter(tags=["Forensic Reports"])

class GenerateReportRequest(BaseModel):
    caseId: str
    format: Optional[str] = "PDF"  # 'PDF' | 'JSON' | 'STIX 2.1'

@router.get("/reports", response_model=List[GeneratedReport])
def list_reports(
    db: Session = Depends(get_db)
):
    """List all generated forensic dossiers and reports."""
    reports = db.query(ReportModel).order_by(ReportModel.created_at.desc()).all()
    return [r.to_dict() for r in reports]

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
