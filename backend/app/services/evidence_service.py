import os
import json
import hashlib
import secrets
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, Any, Tuple, List
from sqlalchemy.orm import Session
from ..core.config import settings
from ..core.security import (
    compute_sha256_bytes,
    compute_sha256_file,
    sanitize_filename,
    validate_evidence_payload,
    FORENSIC_INTEGRITY_DISCLAIMER
)
from ..models.evidence import EvidenceModel
from ..models.audit import AuditLogModel, GENESIS_HASH
from ..models.case import CaseModel

def compute_audit_hash(prev_hash: str, event_data: dict) -> str:
    """
    Compute cryptographic SHA-256 hash chaining link using canonical JSON serialization.
    """
    canonical_json = json.dumps(event_data, sort_keys=True, separators=(',', ':'))
    payload = f"{prev_hash}:{canonical_json}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()

def record_custody_audit_event(
    db: Session,
    action: str,
    resource_type: str,
    resource_id: Optional[str],
    metadata: Dict[str, Any],
    user_id: str = "analyst-soc",
    user_agent: Optional[str] = None
) -> AuditLogModel:
    """
    Append-only custody audit logger with cryptographic SHA-256 hash chaining.
    """
    # 1. Retrieve the latest audit log entry to establish chaining
    last_log = db.query(AuditLogModel).order_by(AuditLogModel.id.desc()).first()
    prev_hash = last_log.curr_hash if (last_log and last_log.curr_hash) else GENESIS_HASH

    # 2. Generate unique event ID
    timestamp_now = datetime.utcnow()
    event_id = f"evt-{timestamp_now.strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(4)}"

    # 3. Canonical event payload for cryptographic digest
    event_data = {
        "event_id": event_id,
        "user_id": user_id,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id or "",
        "created_at": timestamp_now.isoformat(),
        "metadata": metadata
    }
    curr_hash = compute_audit_hash(prev_hash, event_data)

    # 4. Persist to database
    audit_entry = AuditLogModel(
        event_id=event_id,
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        metadata_json=metadata,
        user_agent=user_agent or "TRACE-X SOC Forensic Engine",
        prev_hash=prev_hash,
        curr_hash=curr_hash,
        created_at=timestamp_now
    )
    db.add(audit_entry)
    db.commit()
    db.refresh(audit_entry)
    return audit_entry

def validate_custody_chain(db: Session) -> Dict[str, Any]:
    """
    Validate complete cryptographic audit trail chain integrity.
    Verifies that every entry points to the previous hash and no records have been altered.
    """
    logs: List[AuditLogModel] = db.query(AuditLogModel).order_by(AuditLogModel.id.asc()).all()
    if not logs:
        return {
            "chainValid": True,
            "totalEvents": 0,
            "genesisHash": GENESIS_HASH,
            "latestHash": GENESIS_HASH,
            "verifiedAt": datetime.utcnow().isoformat(),
            "tamperedEventId": None,
            "message": "Audit chain is empty. Genesis state intact."
        }

    expected_prev = GENESIS_HASH
    for idx, log in enumerate(logs):
        # Backfill or verify prev_hash
        if log.prev_hash != expected_prev:
            return {
                "chainValid": False,
                "totalEvents": len(logs),
                "brokenIndex": idx,
                "tamperedEventId": log.event_id or str(log.id),
                "expectedPrevHash": expected_prev,
                "foundPrevHash": log.prev_hash,
                "verifiedAt": datetime.utcnow().isoformat(),
                "message": f"Chain discontinuity detected at event #{log.id} ({log.event_id})."
            }

        # Re-compute current hash
        event_data = {
            "event_id": log.event_id or f"evt-{log.id:06d}",
            "user_id": log.user_id,
            "action": log.action,
            "resource_type": log.resource_type,
            "resource_id": log.resource_id or "",
            "created_at": log.created_at.isoformat() if log.created_at else "",
            "metadata": log.metadata_json or {}
        }
        computed = compute_audit_hash(expected_prev, event_data)
        if log.curr_hash and log.curr_hash != computed:
            return {
                "chainValid": False,
                "totalEvents": len(logs),
                "brokenIndex": idx,
                "tamperedEventId": log.event_id or str(log.id),
                "expectedCurrHash": computed,
                "foundCurrHash": log.curr_hash,
                "verifiedAt": datetime.utcnow().isoformat(),
                "message": f"Tampered event payload detected at event #{log.id} ({log.event_id})."
            }

        expected_prev = log.curr_hash or computed

    return {
        "chainValid": True,
        "totalEvents": len(logs),
        "genesisHash": GENESIS_HASH,
        "latestHash": logs[-1].curr_hash or expected_prev,
        "verifiedAt": datetime.utcnow().isoformat(),
        "tamperedEventId": None,
        "message": f"Cryptographic audit chain fully verified across {len(logs)} tamper-evident custody events."
    }

def store_evidence_file(
    db: Session,
    file_bytes: bytes,
    filename: str,
    investigation_id: str,
    user_id: str = "analyst-soc",
    evidence_type: str = "RFC-822 EML File",
    description: Optional[str] = None,
    user_agent: Optional[str] = None
) -> Tuple[EvidenceModel, str]:
    """
    Store an evidence artifact in the private vault, compute authentic SHA-256,
    validate against CaseModel, and persist metadata with chained audit log.
    Guarantees atomic consistency between file on disk and DB record.
    """
    # 1. Validate that associated Case ID exists
    case_record = db.query(CaseModel).filter(CaseModel.case_id == investigation_id).first()
    if not case_record:
        raise ValueError(
            f"Associated case ID '{investigation_id}' does not exist in TRACE-X database. "
            "Evidence must be associated with an existing investigation case."
        )

    # 2. Validate payload bytes and file type
    is_valid, msg, mime_type = validate_evidence_payload(
        filename=filename,
        content=file_bytes,
        evidence_type=evidence_type,
        max_size=settings.MAX_UPLOAD_SIZE_BYTES
    )
    if not is_valid:
        raise ValueError(msg)

    # 3. Compute authentic SHA-256 hash from exact original bytes
    sha256_hash = compute_sha256_bytes(file_bytes)

    # 4. Sanitize and prepare private storage path
    clean_name = sanitize_filename(filename)
    timestamp_prefix = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    stored_filename = f"{timestamp_prefix}_{sha256_hash[:12]}_{clean_name}"

    inv_dir = settings.EVIDENCE_VAULT_DIR / investigation_id
    inv_dir.mkdir(parents=True, exist_ok=True)
    target_path = inv_dir / stored_filename

    evidence_id = f"ev-{datetime.utcnow().strftime('%y%m')}-{int(datetime.utcnow().timestamp() * 1000) % 900000 + 100000}-{secrets.token_hex(2)}"

    metadata = {
        "fileName": clean_name,
        "fileSize": len(file_bytes),
        "mimeType": mime_type or "application/octet-stream",
        "storagePath": str(target_path),
        "collectedAt": datetime.utcnow().isoformat(),
        "verifiedAt": datetime.utcnow().isoformat(),
        "lastVerifiedAt": datetime.utcnow().isoformat(),
        "storageStatus": "persisted_vault",
        "forensicDisclaimer": FORENSIC_INTEGRITY_DISCLAIMER
    }

    # 5. Write to disk and persist to DB atomically
    try:
        with open(target_path, "wb") as f:
            f.write(file_bytes)

        db_item = EvidenceModel(
            id=evidence_id,
            investigation_id=investigation_id,
            user_id=user_id,
            evidence_type=evidence_type,
            description=description or f"Captured digital evidence payload for {investigation_id}",
            source=clean_name,
            sha256_hash=sha256_hash,
            integrity_status="verified",
            metadata_json=metadata,
            storage_path=str(target_path)
        )
        db.add(db_item)
        db.flush()

        # 6. Record append-only custody event
        record_custody_audit_event(
            db=db,
            action="EVIDENCE_COLLECTED",
            resource_type="EVIDENCE",
            resource_id=evidence_id,
            metadata={
                "investigationId": investigation_id,
                "fileName": clean_name,
                "sha256Hash": sha256_hash,
                "fileSize": len(file_bytes),
                "mimeType": mime_type,
                "evidenceType": evidence_type,
                "storagePath": str(target_path)
            },
            user_id=user_id,
            user_agent=user_agent
        )

        db.commit()
        db.refresh(db_item)
        return db_item, sha256_hash

    except Exception as exc:
        db.rollback()
        if target_path.exists():
            target_path.unlink(missing_ok=True)
        raise exc

def verify_evidence_hash(
    db: Session,
    evidence_id: Optional[str] = None,
    expected_hash: Optional[str] = None,
    raw_bytes: Optional[bytes] = None,
    user_id: str = "analyst-soc"
) -> Dict[str, Any]:
    """
    Verify SHA-256 evidence integrity by recalculating hash from actual stored bytes.
    Records EVIDENCE_VERIFIED on match, or EVIDENCE_TAMPER_DETECTED on mismatch.
    Never alters original registered hash or replaces corrupted evidence.
    """
    timestamp = datetime.utcnow().isoformat()

    # Case A: If raw bytes provided directly (e.g. ad-hoc check)
    if raw_bytes is not None:
        computed_hash = compute_sha256_bytes(raw_bytes)
        target_expected = (expected_hash or "").strip().lower()
        is_verified = computed_hash.lower() == target_expected if target_expected else False
        return {
            "status": "VERIFIED" if is_verified else "TAMPERED",
            "verified": is_verified,
            "originalHash": expected_hash,
            "recalculatedHash": computed_hash,
            "evidenceId": evidence_id,
            "timestamp": timestamp,
            "message": "Recalculated SHA-256 from provided byte stream matches expected digest." if is_verified else "Recalculated SHA-256 does NOT match expected digest.",
            "forensicDisclaimer": FORENSIC_INTEGRITY_DISCLAIMER
        }

    # Case B: Verify by evidence_id from vault storage
    if not evidence_id:
        return {
            "status": "VERIFICATION FAILED",
            "verified": False,
            "originalHash": expected_hash,
            "recalculatedHash": None,
            "evidenceId": None,
            "timestamp": timestamp,
            "message": "Evidence ID is required for vault verification.",
            "forensicDisclaimer": FORENSIC_INTEGRITY_DISCLAIMER
        }

    db_item = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
    if not db_item:
        record_custody_audit_event(
            db=db,
            action="EVIDENCE_ACCESS_ATTEMPTED",
            resource_type="EVIDENCE",
            resource_id=evidence_id,
            metadata={"result": "NOT_FOUND", "message": "Verification requested for non-existent evidence ID."},
            user_id=user_id
        )
        return {
            "status": "VERIFICATION FAILED",
            "verified": False,
            "originalHash": expected_hash,
            "expectedHash": expected_hash,
            "recalculatedHash": None,
            "computedHash": None,
            "evidenceId": evidence_id,
            "timestamp": timestamp,
            "message": f"Evidence item '{evidence_id}' not found in forensic vault.",
            "forensicDisclaimer": FORENSIC_INTEGRITY_DISCLAIMER
        }

    # Verify physical file existence
    if not db_item.storage_path or not os.path.exists(db_item.storage_path):
        record_custody_audit_event(
            db=db,
            action="EVIDENCE_ACCESS_ATTEMPTED",
            resource_type="EVIDENCE",
            resource_id=evidence_id,
            metadata={
                "result": "MISSING_ARTIFACT",
                "storagePath": db_item.storage_path or "None",
                "investigationId": db_item.investigation_id
            },
            user_id=user_id
        )
        db_item.integrity_status = "unverified"
        db.commit()
        return {
            "status": "VERIFICATION FAILED",
            "verified": False,
            "originalHash": db_item.sha256_hash,
            "expectedHash": db_item.sha256_hash,
            "recalculatedHash": None,
            "computedHash": None,
            "evidenceId": evidence_id,
            "timestamp": timestamp,
            "message": f"Artifact file is missing or inaccessible on disk at '{db_item.storage_path}'.",
            "forensicDisclaimer": FORENSIC_INTEGRITY_DISCLAIMER
        }

    # Read stored file bytes and recalculate authentic SHA-256
    try:
        with open(db_item.storage_path, "rb") as f:
            stored_bytes = f.read()
    except Exception as read_err:
        return {
            "status": "VERIFICATION FAILED",
            "verified": False,
            "originalHash": db_item.sha256_hash,
            "expectedHash": db_item.sha256_hash,
            "recalculatedHash": None,
            "computedHash": None,
            "evidenceId": evidence_id,
            "timestamp": timestamp,
            "message": f"Failed to read artifact bytes from storage: {str(read_err)}",
            "forensicDisclaimer": FORENSIC_INTEGRITY_DISCLAIMER
        }

    recalculated_hash = compute_sha256_bytes(stored_bytes)
    original_hash = db_item.sha256_hash.strip().lower()
    is_verified = recalculated_hash.lower() == original_hash

    if is_verified:
        db_item.integrity_status = "verified"
        current_meta = dict(db_item.metadata_json or {})
        current_meta["lastVerifiedAt"] = timestamp
        current_meta["lastVerificationStatus"] = "VERIFIED"
        current_meta["verificationMessage"] = "Bitstream SHA-256 confirmed identical to recorded capture digest."
        db_item.metadata_json = current_meta

        # Record EVIDENCE_VERIFIED audit event
        record_custody_audit_event(
            db=db,
            action="EVIDENCE_VERIFIED",
            resource_type="EVIDENCE",
            resource_id=evidence_id,
            metadata={
                "status": "VERIFIED",
                "originalHash": db_item.sha256_hash,
                "recalculatedHash": recalculated_hash,
                "fileSize": len(stored_bytes),
                "investigationId": db_item.investigation_id,
                "fileName": current_meta.get("fileName", db_item.source)
            },
            user_id=user_id
        )
        db.commit()

        return {
            "status": "VERIFIED",
            "verified": True,
            "originalHash": db_item.sha256_hash,
            "expectedHash": db_item.sha256_hash,
            "recalculatedHash": recalculated_hash,
            "computedHash": recalculated_hash,
            "evidenceId": evidence_id,
            "timestamp": timestamp,
            "message": "Cryptographic SHA-256 bitstream verified. Stored payload bytes match registered hash.",
            "forensicDisclaimer": FORENSIC_INTEGRITY_DISCLAIMER
        }
    else:
        db_item.integrity_status = "tampered"
        current_meta = dict(db_item.metadata_json or {})
        current_meta["lastVerifiedAt"] = timestamp
        current_meta["lastVerificationStatus"] = "TAMPERED"
        current_meta["verificationMessage"] = f"Hash mismatch! Recalculated {recalculated_hash[:16]}... != Expected {db_item.sha256_hash[:16]}..."
        db_item.metadata_json = current_meta

        # Record EVIDENCE_TAMPER_DETECTED audit event
        record_custody_audit_event(
            db=db,
            action="EVIDENCE_TAMPER_DETECTED",
            resource_type="EVIDENCE",
            resource_id=evidence_id,
            metadata={
                "status": "TAMPERED",
                "originalHash": db_item.sha256_hash,
                "recalculatedHash": recalculated_hash,
                "fileSize": len(stored_bytes),
                "investigationId": db_item.investigation_id,
                "alert": "Bitstream corruption or unauthorized payload modification detected!"
            },
            user_id=user_id
        )
        db.commit()

        return {
            "status": "TAMPERED",
            "verified": False,
            "originalHash": db_item.sha256_hash,
            "expectedHash": db_item.sha256_hash,
            "recalculatedHash": recalculated_hash,
            "computedHash": recalculated_hash,
            "evidenceId": evidence_id,
            "timestamp": timestamp,
            "message": f"CRITICAL INTEGRITY ALERT: Recalculated hash ({recalculated_hash[:16]}...) does NOT match registered hash ({db_item.sha256_hash[:16]}...). Artifact has been tampered with or corrupted in storage.",
            "forensicDisclaimer": FORENSIC_INTEGRITY_DISCLAIMER
        }

def export_evidence_artifact(
    db: Session,
    evidence_id: str,
    user_id: str = "analyst-soc"
) -> Tuple[Path, str, str, int, str]:
    """
    Retrieve exact original artifact for export and log EVIDENCE_EXPORTED audit event.
    Returns: (file_path, filename, mime_type, file_size, sha256_hash)
    """
    item = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
    if not item:
        raise FileNotFoundError(f"Evidence item '{evidence_id}' not found.")

    if not item.storage_path or not os.path.exists(item.storage_path):
        record_custody_audit_event(
            db=db,
            action="EVIDENCE_ACCESS_ATTEMPTED",
            resource_type="EVIDENCE",
            resource_id=evidence_id,
            metadata={"result": "EXPORT_FAILED_MISSING_FILE", "storagePath": item.storage_path},
            user_id=user_id
        )
        raise FileNotFoundError(f"Original artifact file is missing from vault storage.")

    meta = item.metadata_json or {}
    filename = meta.get("fileName", item.source or f"{evidence_id}.bin")
    mime_type = meta.get("mimeType", "application/octet-stream")
    file_path = Path(item.storage_path)
    file_size = os.path.getsize(file_path)

    # Record EVIDENCE_EXPORTED
    record_custody_audit_event(
        db=db,
        action="EVIDENCE_EXPORTED",
        resource_type="EVIDENCE",
        resource_id=evidence_id,
        metadata={
            "fileName": filename,
            "sha256Hash": item.sha256_hash,
            "fileSize": file_size,
            "investigationId": item.investigation_id
        },
        user_id=user_id
    )

    return file_path, filename, mime_type, file_size, item.sha256_hash

def get_evidence_manifest(
    db: Session,
    evidence_id: str
) -> Dict[str, Any]:
    """
    Generate authentic forensic evidence manifest JSON.
    """
    item = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
    if not item:
        raise FileNotFoundError(f"Evidence item '{evidence_id}' not found.")

    meta = item.metadata_json or {}
    audit_events = db.query(AuditLogModel).filter(AuditLogModel.resource_id == evidence_id).count()

    return {
        "manifestVersion": "1.0",
        "evidenceId": item.id,
        "investigationId": item.investigation_id,
        "evidenceType": item.evidence_type,
        "description": item.description,
        "source": item.source,
        "originalFileName": meta.get("fileName", item.source),
        "sha256Hash": item.sha256_hash,
        "fileSizeBytes": meta.get("fileSize", 0),
        "mimeType": meta.get("mimeType", "application/octet-stream"),
        "integrityStatus": item.integrity_status,
        "collectedAt": item.created_at.isoformat() if item.created_at else "",
        "lastVerifiedAt": meta.get("lastVerifiedAt"),
        "custodyEventsCount": audit_events,
        "forensicDisclaimer": FORENSIC_INTEGRITY_DISCLAIMER
    }
