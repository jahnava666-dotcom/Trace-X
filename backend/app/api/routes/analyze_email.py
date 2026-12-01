import os
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, UploadFile, File, Form, HTTPException, status
from sqlalchemy.orm import Session
from ...db.session import get_db
from ...core.config import settings
from ...core.security import validate_file_payload
from ...services.email_parser import parse_and_analyze_email, extract_and_geolocate_email_ips
from ...services.evidence_service import store_evidence_file
from ...models.case import CaseModel
from ...models.audit import AuditLogModel
from ...models.threat_intel import ThreatIndicatorModel
from ...models.settings import UserSettingsModel
from ...services.in_app_notification_service import InAppNotificationService
from .gmail import get_current_user_id

router = APIRouter(tags=["Email Analysis"])

@router.post("/analyze-email")
async def analyze_email_endpoint(
    file: Optional[UploadFile] = File(None),
    rawText: Optional[str] = Form(None),
    isDemo: Optional[bool] = Form(False),
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Forensic Email Threat Ingestion Endpoint.
    Parses RFC-822 headers, analyzes SPF/DKIM/DMARC authentication, performs URL/domain extraction,
    correlates BGP transit hops, computes genuine SHA-256 evidence digests, and persists the investigation.
    """
    # 1. Require real forensic payload (Zero synthetic demo fallback)
    if not file and not rawText:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide either an email file (.eml, .msg, .txt) or pasted raw RFC-822 header text. Synthetic demo cases are disabled in production."
        )

    # 2. Extract content
    file_bytes: bytes = b""
    filename: Optional[str] = None

    if file:
        file_bytes = await file.read()
        filename = file.filename or "uploaded_forensic_artifact.eml"
        valid, msg = validate_file_payload(filename, file_bytes, settings.MAX_UPLOAD_SIZE_BYTES)
        if not valid:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=msg)
    elif rawText:
        file_bytes = rawText.encode("utf-8", errors="ignore")
        filename = "pasted_rfc822_headers.txt"
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide either an email file (.eml, .msg, .txt) or pasted raw RFC-822 header text."
        )

    # 3. Perform Deep Forensic Analysis
    try:
        case_dict = await parse_and_analyze_email(
            content=file_bytes,
            filename=filename,
            raw_text=rawText
        )
    except Exception as err:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Forensic parsing engine exception: {str(err)}"
        )

    # 4. Persist or Update Investigation Case to Database (Prevent accidental duplicate primary key)
    existing_case = db.query(CaseModel).filter(CaseModel.case_id == case_dict["caseId"]).first()
    if existing_case:
        # Update existing record
        for k, v in {
            "email": case_dict["email"],
            "date": case_dict["date"],
            "received_time": case_dict["receivedTime"],
            "subject": case_dict["subject"],
            "from_address": case_dict["from"],
            "reply_to": case_dict.get("replyTo", ""),
            "return_path": case_dict.get("returnPath", ""),
            "message_id": case_dict.get("messageId", ""),
            "risk_score": case_dict["riskScore"],
            "verdict": case_dict["verdict"],
            "summary": case_dict["summary"],
            "status": case_dict["status"],
            "assigned_analyst": case_dict["assignedAnalyst"],
            "auth": case_dict["auth"],
            "signals": case_dict["signals"],
            "infrastructure_hops": case_dict["infrastructureHops"],
            "primary_infrastructure": case_dict["primaryInfrastructure"],
            "timeline": case_dict["timeline"],
            "threat_intel": case_dict["threatIntel"],
            "iocs": case_dict["iocs"],
            "recommended_actions": case_dict["recommendedActions"],
            "raw_headers": case_dict.get("rawHeaders", ""),
            "is_simulated_demo": False,
            "geo_metadata": case_dict.get("geoMetadata", {})
        }.items():
            setattr(existing_case, k, v)
        db_case = existing_case
    else:
        db_case = CaseModel(
            case_id=case_dict["caseId"],
            email=case_dict["email"],
            date=case_dict["date"],
            received_time=case_dict["receivedTime"],
            subject=case_dict["subject"],
            from_address=case_dict["from"],
            reply_to=case_dict.get("replyTo", ""),
            return_path=case_dict.get("returnPath", ""),
            message_id=case_dict.get("messageId", ""),
            risk_score=case_dict["riskScore"],
            verdict=case_dict["verdict"],
            summary=case_dict["summary"],
            status=case_dict["status"],
            assigned_analyst=(
                current_user_id
                if (current_user_id and current_user_id != "analyst-default")
                else case_dict["assignedAnalyst"]
            ),
            auth=case_dict["auth"],
            signals=case_dict["signals"],
            infrastructure_hops=case_dict["infrastructureHops"],
            primary_infrastructure=case_dict["primaryInfrastructure"],
            timeline=case_dict["timeline"],
            threat_intel=case_dict["threatIntel"],
            iocs=case_dict["iocs"],
            recommended_actions=case_dict["recommendedActions"],
            raw_headers=case_dict.get("rawHeaders", ""),
            is_simulated_demo=False,
            geo_metadata=case_dict.get("geoMetadata", {})
        )
        db.add(db_case)
    db.commit()

    # 5. Automatically Store Raw Captured Evidence Payload in Private Vault (controlled by user settings)
    user_settings = db.query(UserSettingsModel).filter(UserSettingsModel.user_id == current_user_id).first()
    auto_archive = user_settings.auto_archive_evidence if user_settings is not None else True

    case_dict["autoArchived"] = False
    case_dict["evidenceId"] = None

    if auto_archive:
        try:
            evidence_ext = ".msg" if (filename and filename.lower().endswith(".msg")) else (".eml" if (filename and filename.lower().endswith(".eml")) else ".txt")
            evidence_label = "Outlook MSG Artifact" if evidence_ext == ".msg" else ("RFC-822 EML File" if evidence_ext == ".eml" else "Raw RFC-822 Header Artifact")
            ev_record, _ = store_evidence_file(
                db=db,
                file_bytes=file_bytes,
                filename=filename,
                investigation_id=case_dict["caseId"],
                user_id=current_user_id,
                evidence_type=evidence_label,
                description=f"Raw forensic evidence artifact captured for {case_dict['caseId']}"
            )
            case_dict["autoArchived"] = True
            case_dict["evidenceId"] = ev_record.id
            case_dict["evidenceArchiveStatus"] = f"Archived in TRACE-X Evidence Vault (ID: {ev_record.id})"
            try:
                InAppNotificationService.notify_evidence_deposited(
                    db=db,
                    user_id=current_user_id,
                    evidence_item=ev_record,
                )
            except Exception as ev_notif_err:
                print(f"[TRACE-X In-App Evidence Notification Warning] {ev_notif_err}")
        except Exception as e:
            print(f"[TRACE-X] Non-fatal evidence vault write warning: {e}")
            case_dict["evidenceArchiveStatus"] = f"Archive skipped: {str(e)}"
    else:
        case_dict["autoArchived"] = False
        case_dict["evidenceId"] = None
        case_dict["evidenceArchiveStatus"] = "Automatic evidence archiving disabled in forensic engine settings. Artifact preserved in case record; manual deposit available."

    # 6. Automatically generate initial audit-compliant Forensic Report
    try:
        from ...services.report_generator import generate_case_report
        generate_case_report(
            db=db,
            case_data=case_dict,
            report_format="PDF"
        )
    except Exception as e:
        print(f"[TRACE-X] Non-fatal initial report generation notice: {e}")

    # 7. Record IOCs into threat intelligence pool
    for ind in case_dict.get("threatIntel", []):
        try:
            db.add(ThreatIndicatorModel(
                case_id=case_dict["caseId"],
                indicator=ind["indicator"],
                indicator_type=ind["type"],
                reputation=ind["reputation"],
                details=ind["details"],
                confidence=ind.get("confidence", 85),
                first_seen=datetime.utcnow().strftime("%Y-%m-%d")
            ))
        except Exception:
            pass

    # 7. Audit Logging
    audit = AuditLogModel(
        action="EMAIL_ANALYZED",
        resource_type="INVESTIGATION",
        resource_id=case_dict["caseId"],
        metadata_json={
            "subject": case_dict["subject"],
            "sender": case_dict["from"],
            "verdict": case_dict["verdict"],
            "riskScore": case_dict["riskScore"],
            "fileName": filename
        }
    )
    db.add(audit)
    db.commit()

    # 8. Real-time In-App Threat Notification Trigger (Critical Threat & High-Risk Review)
    try:
        InAppNotificationService.notify_threat_detection(
            db=db,
            user_id=current_user_id,
            case_dict=case_dict,
            source="email_analysis"
        )
    except Exception as alert_err:
        print(f"[TRACE-X In-App Notification Warning] Threat alert notice: {alert_err}")

    return case_dict

@router.post("/extract-email-ips")
async def extract_email_ips_endpoint(
    file: Optional[UploadFile] = File(None),
    rawText: Optional[str] = Form(None)
):
    """
    Dedicated Email-to-IP extraction and origin assessment endpoint.
    Extracts IP candidates from Received, X-Originating-IP, and Authentication headers.
    Classifies all addresses (public, private, loopback, reserved, documentation),
    performs origin assessment with forensic explanations, and passes only public candidates to GeoIP.
    """
    file_bytes: bytes = b""
    if file:
        file_bytes = await file.read()
        valid, msg = validate_file_payload(file.filename or "email.eml", file_bytes, settings.MAX_UPLOAD_SIZE_BYTES)
        if not valid:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=msg)
    elif rawText:
        file_bytes = rawText.encode("utf-8", errors="ignore")
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide either an email file (.eml, .txt) or pasted raw RFC-822 headers."
        )

    try:
        extraction_res = await extract_and_geolocate_email_ips(content=file_bytes, raw_text=rawText)
        return extraction_res
    except Exception as err:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Email IP extraction error: {str(err)}"
        )
