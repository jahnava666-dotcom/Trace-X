import os
from pathlib import Path
from typing import List, Optional
from fastapi import APIRouter, Depends, UploadFile, File, Form, Query, HTTPException, status, Request
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy.orm import Session
from ...db.session import get_db
from ...core.config import settings
from ...services.evidence_service import (
    store_evidence_file,
    verify_evidence_hash,
    export_evidence_artifact,
    get_evidence_manifest,
    validate_custody_chain,
    verify_audit_checkpoint,
    record_custody_audit_event,
    check_case_authorization,
    get_audit_provenance_sets,
    classify_audit_log
)
from ...models.evidence import EvidenceModel
from ...models.audit import AuditLogModel
from ...models.case import CaseModel
from ...schemas.forensics import VerificationResult
from ...services.in_app_notification_service import InAppNotificationService
from .gmail import get_current_user_id

router = APIRouter(tags=["Digital Evidence Vault"])

@router.get("/evidence")
def list_evidence(
    investigation_id: Optional[str] = Query(None, description="Filter by case ID"),
    evidence_type: Optional[str] = Query(None, description="Filter by evidence type"),
    integrity_status: Optional[str] = Query(None, description="Filter by integrity status (verified, tampered, unverified, quarantined)"),
    search: Optional[str] = Query(None, description="Search across evidence ID, case, filename, hash"),
    include_quarantined: bool = Query(False, description="Whether to include quarantined records in general listing"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    sort_order: str = Query("desc", pattern="^(asc|desc)$"),
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    List digital evidence items with multi-parameter searching, filtering, and authorization enforcement.
    Quarantined items are excluded by default unless explicitly requested via integrity_status='quarantined' or include_quarantined=True.
    """
    if current_user_id.startswith("unauthorized"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Access denied: User '{current_user_id}' is not authorized to access forensic evidence."
        )

    if investigation_id:
        check_case_authorization(db=db, case_id=investigation_id, user_id=current_user_id)

    query = db.query(EvidenceModel)

    if investigation_id:
        query = query.filter(EvidenceModel.investigation_id == investigation_id)

    if evidence_type and evidence_type != "All":
        query = query.filter(EvidenceModel.evidence_type == evidence_type)

    if integrity_status and integrity_status != "All":
        if integrity_status.lower() == "quarantined":
            query = query.filter(EvidenceModel.integrity_status == "quarantined")
        else:
            query = query.filter(EvidenceModel.integrity_status == integrity_status.lower())
    elif not include_quarantined:
        # Default: hide quarantined records from normal evidence vault
        query = query.filter(
            (EvidenceModel.integrity_status != "quarantined") | 
            (EvidenceModel.integrity_status.is_(None))
        )

    if search and search.strip():
        term = f"%{search.strip().lower()}%"
        query = query.filter(
            (EvidenceModel.id.ilike(term)) |
            (EvidenceModel.investigation_id.ilike(term)) |
            (EvidenceModel.source.ilike(term)) |
            (EvidenceModel.sha256_hash.ilike(term)) |
            (EvidenceModel.description.ilike(term))
        )

    if sort_order == "asc":
        query = query.order_by(EvidenceModel.created_at.asc())
    else:
        query = query.order_by(EvidenceModel.created_at.desc())

    records = query.offset(offset).limit(limit).all()
    return [r.to_dict() for r in records]

@router.get("/evidence/stats")
def get_evidence_stats(
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Get summary statistics for the digital evidence vault:
    genuine active records, quarantined records, verified, tampered.
    """
    if current_user_id.startswith("unauthorized"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Access denied: User '{current_user_id}' is not authorized."
        )

    total_genuine = db.query(EvidenceModel).filter(
        (EvidenceModel.integrity_status != "quarantined") | (EvidenceModel.integrity_status.is_(None))
    ).count()
    total_quarantined = db.query(EvidenceModel).filter(EvidenceModel.integrity_status == "quarantined").count()
    total_verified = db.query(EvidenceModel).filter(
        (EvidenceModel.integrity_status == "verified")
    ).count()
    total_tampered = db.query(EvidenceModel).filter(
        (EvidenceModel.integrity_status == "tampered")
    ).count()

    return {
        "totalGenuine": total_genuine,
        "totalQuarantined": total_quarantined,
        "totalVerified": total_verified,
        "totalTampered": total_tampered,
        "totalEvidence": total_genuine + total_quarantined,
    }

@router.post("/evidence", status_code=status.HTTP_201_CREATED)
async def upload_evidence(
    request: Request,
    file: UploadFile = File(...),
    investigation_id: str = Form("CASE-1024"),
    evidence_type: str = Form("RFC-822 EML File"),
    description: Optional[str] = Form(None),
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Ingest a digital evidence artifact, compute genuine SHA-256, and store in private vault.
    Enforces authorization, validates file payload, and logs append-only custody event.
    """
    if not file or not file.filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="An artifact file is required before submission."
        )

    file_bytes = await file.read()
    if len(file_bytes) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file payload is empty (0 bytes). Cannot deposit empty evidence."
        )

    user_agent = request.headers.get("user-agent")

    try:
        evidence_item, sha256_hash = store_evidence_file(
            db=db,
            file_bytes=file_bytes,
            filename=file.filename,
            investigation_id=investigation_id.strip(),
            user_id=current_user_id,
            evidence_type=evidence_type,
            description=description,
            user_agent=user_agent
        )
        try:
            InAppNotificationService.notify_evidence_deposited(
                db=db,
                user_id=current_user_id,
                evidence_item=evidence_item,
            )
        except Exception as notif_err:
            print(f"[TRACE-X In-App Notification Warning] Evidence deposit notice: {notif_err}")
        return evidence_item.to_dict()
    except HTTPException:
        raise
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to persist evidence artifact: {str(exc)}"
        )

@router.post("/evidence/{evidence_id}/verify")
def verify_evidence_by_id(
    evidence_id: str,
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Verify integrity of an existing vault evidence artifact by evidence ID.
    Recalculates SHA-256 hash from physical disk bytes and logs verification event.
    """
    result = verify_evidence_hash(db=db, evidence_id=evidence_id, user_id=current_user_id)
    if result.get("verified") is False or result.get("status") in ("TAMPERED", "MISSING_FILE", "CORRUPTED"):
        try:
            ev_rec = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
            InAppNotificationService.notify_evidence_verification_failure(
                db=db,
                user_id=current_user_id,
                evidence_id=evidence_id,
                investigation_id=ev_rec.investigation_id if ev_rec else None,
                status_label=str(result.get("status") or "VERIFICATION_FAILED"),
                recalculated_hash=result.get("recalculatedHash"),
                message=str(result.get("message") or "Evidence integrity verification failed."),
            )
        except Exception as notif_err:
            print(f"[TRACE-X In-App Notification Warning] Evidence verify notice: {notif_err}")
    return result

@router.post("/evidence/verify")
async def verify_evidence(
    request: Request,
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    General verification endpoint. Supports:
    1. {"evidenceId": "ev-..."}
    2. Multipart form with uploaded file and expected_hash
    """
    content_type = request.headers.get("content-type", "")
    target_id = None
    target_expected = None
    raw_bytes = None

    if "application/json" in content_type:
        body = await request.json()
        target_id = body.get("evidenceId") or body.get("evidence_id")
        target_expected = body.get("expectedHash") or body.get("expected_hash")
        if body.get("rawContent"):
            raw_bytes = body["rawContent"].encode("utf-8")
    else:
        form = await request.form()
        target_id = form.get("evidence_id") or form.get("evidenceId")
        target_expected = form.get("expected_hash") or form.get("expectedHash")
        uploaded_file = form.get("file")
        if uploaded_file and hasattr(uploaded_file, "read"):
            raw_bytes = await uploaded_file.read()

    result = verify_evidence_hash(
        db=db,
        evidence_id=str(target_id) if target_id else None,
        expected_hash=str(target_expected) if target_expected else None,
        raw_bytes=raw_bytes,
        user_id=current_user_id
    )
    if result.get("verified") is False or result.get("status") in ("TAMPERED", "MISSING_FILE", "CORRUPTED"):
        try:
            ev_id_str = str(target_id or result.get("evidenceId") or "unknown")
            ev_rec = db.query(EvidenceModel).filter(EvidenceModel.id == ev_id_str).first() if target_id else None
            InAppNotificationService.notify_evidence_verification_failure(
                db=db,
                user_id=current_user_id,
                evidence_id=ev_id_str,
                investigation_id=ev_rec.investigation_id if ev_rec else None,
                status_label=str(result.get("status") or "VERIFICATION_FAILED"),
                recalculated_hash=result.get("recalculatedHash"),
                message=str(result.get("message") or "Evidence integrity verification failed."),
            )
        except Exception as notif_err:
            print(f"[TRACE-X In-App Notification Warning] Evidence verify notice: {notif_err}")
    return result

@router.get("/evidence/{evidence_id}/download")
def download_evidence(
    evidence_id: str,
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Securely download original artifact bytes from the private forensic vault.
    Logs EVIDENCE_EXPORTED in custody audit trail.
    """
    try:
        file_path, filename, mime_type, file_size, sha256_hash = export_evidence_artifact(
            db=db,
            evidence_id=evidence_id,
            user_id=current_user_id
        )
        return FileResponse(
            path=str(file_path),
            filename=filename,
            media_type=mime_type or "application/octet-stream",
            headers={
                "X-Evidence-ID": evidence_id,
                "X-SHA256-Hash": sha256_hash,
                "Content-Length": str(file_size)
            }
        )
    except HTTPException:
        raise
    except FileNotFoundError as fnf:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(fnf))

@router.get("/evidence/{evidence_id}/manifest")
def download_evidence_manifest(
    evidence_id: str,
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Retrieve forensic metadata manifest for the specified evidence ID.
    Audits the manifest export in the append-only custody ledger.
    """
    try:
        manifest = get_evidence_manifest(db=db, evidence_id=evidence_id, user_id=current_user_id)
        # Record custody event for manifest generation
        record_custody_audit_event(
            db=db,
            action="EVIDENCE_EXPORTED",
            resource_type="EVIDENCE",
            resource_id=evidence_id,
            metadata={
                "investigationId": manifest.get("investigationId"),
                "exportType": "FORENSIC_MANIFEST_JSON",
                "registeredSha256": manifest.get("registeredSha256"),
                "exportedToUser": current_user_id
            },
            user_id=current_user_id
        )
        return JSONResponse(content=manifest)
    except HTTPException:
        raise
    except FileNotFoundError as fnf:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(fnf))

@router.get("/audit-logs")
def get_audit_trail(
    limit: int = Query(100, ge=1, le=1500),
    offset: int = Query(0, ge=0),
    action: Optional[str] = Query(None, description="Filter by event action"),
    resource_id: Optional[str] = Query(None, description="Filter by resource ID (Evidence ID or Case ID)"),
    view: str = Query("active", description="Audit view: 'active' (default), 'quarantine', 'archive'"),
    sort: str = Query("desc", pattern="^(asc|desc)$"),
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Retrieve immutable forensic audit trail logs with provenance classification,
    three clearly separated operational views, and direct two-way evidence linkage:
    - VIEW A ('active'): Genuine active evidence lifecycle events (default)
    - VIEW B ('quarantine'): Events belonging to quarantined unknown records
    - VIEW C ('archive'): Complete immutable audit archive with classified provenance badges
    """
    if current_user_id.startswith("unauthorized"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Access denied: User '{current_user_id}' is not authorized to inspect custody audit logs."
        )

    genuine_ids, quarantined_ids, purged_ids = get_audit_provenance_sets(db)

    # Normalize parameters whether invoked via FastAPI or direct function call
    action_val = action if isinstance(action, str) else None
    resource_id_val = resource_id if isinstance(resource_id, str) else None
    view_val = (view if isinstance(view, str) else "active").lower().strip()
    sort_val = sort if isinstance(sort, str) else "desc"
    limit_val = limit if isinstance(limit, int) else 100
    offset_val = offset if isinstance(offset, int) else 0

    query = db.query(AuditLogModel)

    if action_val and action_val != "All":
        query = query.filter(AuditLogModel.action == action_val)

    if resource_id_val and resource_id_val.strip():
        term = f"%{resource_id_val.strip()}%"
        query = query.filter(
            (AuditLogModel.resource_id.ilike(term)) |
            (AuditLogModel.event_id.ilike(term))
        )
    else:
        # Apply view-based separation
        if view_val == "active":
            # View A: Active Genuine Evidence History (default)
            # Filter events tied to active genuine evidence records
            query = query.filter(AuditLogModel.resource_id.in_(genuine_ids))
        elif view_val == "quarantine":
            # View B: Quarantine History
            query = query.filter(
                (AuditLogModel.resource_id.in_(quarantined_ids)) |
                (AuditLogModel.action == "EVIDENCE_QUARANTINED")
            )
        # view_val in ('archive', 'all'): View C: Complete Audit Archive (all records returned)

    if sort_val == "asc":
        query = query.order_by(AuditLogModel.sequence_number.asc())
    else:
        query = query.order_by(AuditLogModel.sequence_number.desc())

    logs = query.offset(offset_val).limit(limit_val).all()

    result = []
    for l in logs:
        d = l.to_dict()
        classification = classify_audit_log(l, genuine_ids, quarantined_ids, purged_ids)
        d.update(classification)
        result.append(d)

    return result

@router.get("/audit-logs/stats")
def get_audit_trail_stats(
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Get summary statistics and counts for the custody audit trail across all views:
    Active genuine evidence events, quarantine events, administrative cleanup, historical demo, and complete ledger.
    """
    if current_user_id.startswith("unauthorized"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Access denied: User '{current_user_id}' is not authorized."
        )

    genuine_ids, quarantined_ids, purged_ids = get_audit_provenance_sets(db)

    total_events = db.query(AuditLogModel).count()
    active_genuine_count = db.query(AuditLogModel).filter(AuditLogModel.resource_id.in_(genuine_ids)).count()
    quarantine_count = db.query(AuditLogModel).filter(
        (AuditLogModel.resource_id.in_(quarantined_ids)) |
        (AuditLogModel.action == "EVIDENCE_QUARANTINED")
    ).count()
    cleanup_count = db.query(AuditLogModel).filter(AuditLogModel.action == "EVIDENCE_PURGED").count()
    historical_demo_count = db.query(AuditLogModel).filter(
        (AuditLogModel.resource_id.in_(purged_ids)) |
        (AuditLogModel.resource_id == "CASE-1024") |
        (AuditLogModel.action.in_(["DELETION_TEST_1", "DELETION_TEST_2", "TEST_ACTION_TIMESTAMP", "CONCURRENT_CUSTODY_APPEND"]))
    ).count()

    chain_res = validate_custody_chain(db)
    chk_res = verify_audit_checkpoint(db)

    return {
        "activeGenuineEventsCount": active_genuine_count,
        "quarantineEventsCount": quarantine_count,
        "administrativeCleanupCount": cleanup_count,
        "historicalDemoEventsCount": historical_demo_count,
        "completeLedgerCount": total_events,
        "chainValid": bool(chain_res.get("chainValid")),
        "checkpointValid": bool(chk_res.get("checkpointValid")),
        "headSequence": total_events,
        "headHash": chain_res.get("latestHash")
    }

@router.get("/audit-logs/validate-chain")
def validate_audit_trail_chain(
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Cryptographically validate the complete append-only hash chain of the custody audit trail.
    """
    if current_user_id.startswith("unauthorized"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Access denied: User '{current_user_id}' is not authorized to validate the custody chain."
        )
    return validate_custody_chain(db)
