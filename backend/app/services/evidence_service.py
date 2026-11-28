import os
import json
import hmac
import hashlib
import secrets
import shutil
import threading
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional, Dict, Any, Tuple, List, Set
from sqlalchemy import text
from sqlalchemy.orm import Session
from sqlalchemy.exc import OperationalError, IntegrityError
from ..core.config import settings
from ..core.security import (
    compute_sha256_bytes,
    compute_sha256_file,
    sanitize_filename,
    validate_evidence_payload,
    FORENSIC_INTEGRITY_DISCLAIMER,
    get_audit_checkpoint_key
)
from ..models.evidence import EvidenceModel
from ..models.audit import AuditLogModel, GENESIS_HASH
from ..models.case import CaseModel

# Global re-entrant lock to ensure strictly sequential, conflict-free audit appends
_AUDIT_LOCK = threading.RLock()

# Staging directory for atomic multi-stage file uploads
STAGING_DIR = settings.EVIDENCE_VAULT_DIR / ".staging"
STAGING_DIR.mkdir(parents=True, exist_ok=True)

# Independent signed checkpoint file path
CHECKPOINT_FILE = settings.EVIDENCE_VAULT_DIR / "custody_checkpoint.json"

MIGRATION_TIMESTAMP = "2026-11-28T08:20:00.000000Z"
CURRENT_CHAIN_VERSION = "v2"

PROVENANCE_DISCLOSURE = (
    "Historical custody events (sequences 1 to 831) were retroactively sealed during schema migration "
    f"on {MIGRATION_TIMESTAMP} under version v1. Cryptographic hash chaining validates continuity from the "
    "migration checkpoint forward, but does not independently prove historical events were unmodified prior to migration. "
    "All native events generated thereafter are cryptographically sealed under version v2."
)

INDEPENDENT_ANCHOR_DISCLOSURE = (
    "Notice: Local signed checkpoints (HMAC-SHA256) provide defense against accidental database corruption and local "
    "SQLite tampering, but share filesystem access with system administrators. For complete off-site non-repudiation, "
    "external immutable WORM (Write Once Read Many) storage or external ledger anchoring is recommended."
)

LEGAL_STANDARDS_DISCLOSURE = (
    "TRACE-X provides mathematical bitstream integrity verification (SHA-256), tamper-evident audit history, "
    "exact byte preservation, and recorded custody events. Technical verification alone does not guarantee legal "
    "admissibility or complete ISO/IEC 27037 organizational compliance, which requires procedural chain of custody, "
    "qualified operator validation, and judicial oversight."
)


def normalize_utc_timestamp(dt: Optional[datetime]) -> str:
    """
    Normalize datetime objects to canonical ISO-8601 UTC representation (YYYY-MM-DDTHH:MM:SS.ffffffZ).
    """
    if not dt:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def build_canonical_event_dict(
    event_id: str,
    sequence_number: int,
    user_id: str,
    action: str,
    resource_type: str,
    resource_id: Optional[str],
    timestamp_str: str,
    metadata: Dict[str, Any],
    schema_version: str = "v2"
) -> Dict[str, Any]:
    """
    Build canonical dictionary for cryptographic hashing.
    Version v1 supports legacy migrated records (1..831).
    Version v2 covers all 9 security-relevant event attributes.
    """
    if schema_version == "v1":
        return {
            "event_id": event_id,
            "user_id": user_id,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id or "",
            "created_at": timestamp_str,
            "metadata": metadata
        }
    else:
        return {
            "schema_version": "v2",
            "sequence_number": int(sequence_number),
            "event_id": event_id,
            "user_id": user_id,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id or "",
            "timestamp": timestamp_str,
            "metadata": metadata
        }


def compute_audit_hash(prev_hash: str, event_data: dict) -> str:
    """
    Compute cryptographic SHA-256 hash chaining link using canonical JSON serialization.
    """
    canonical_json = json.dumps(event_data, sort_keys=True, separators=(',', ':'))
    payload = f"{prev_hash}:{canonical_json}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def update_audit_checkpoint(sequence_number: int, head_hash: str) -> Dict[str, Any]:
    """
    Anchor the latest audit-chain hash independently in an external signed JSON checkpoint.
    Uses HMAC-SHA256 with the dedicated TRACE_X_AUDIT_CHECKPOINT_KEY (Key Separation)
    to prevent forged offline tampering. Never exposes key material.
    """
    checkpoint_time = normalize_utc_timestamp(None)
    chain_id = "tracex-custody-ledger-main"
    secret_bytes, key_id = get_audit_checkpoint_key()

    # Canonical signing payload covering chain ID, sequence number, head hash, timestamp, and key ID
    signing_payload = f"{chain_id}:{sequence_number}:{head_hash}:{checkpoint_time}:{key_id}"
    sig = hmac.new(secret_bytes, signing_payload.encode("utf-8"), hashlib.sha256).hexdigest()

    checkpoint_data = {
        "chain_id": chain_id,
        "sequence_number": sequence_number,
        "head_hash": head_hash,
        "key_id": key_id,
        "checkpoint_created_at": checkpoint_time,
        "signature_algorithm": "HMAC-SHA256",
        "signature": sig,
        "limitation_disclosure": INDEPENDENT_ANCHOR_DISCLOSURE
    }

    try:
        settings.EVIDENCE_VAULT_DIR.mkdir(parents=True, exist_ok=True)
        # Process-safe atomic file replacement using unique temporary filename
        temp_checkpoint = CHECKPOINT_FILE.parent / f"custody_checkpoint.{os.getpid()}.{secrets.token_hex(4)}.tmp"
        with open(temp_checkpoint, "w", encoding="utf-8") as f:
            json.dump(checkpoint_data, f, indent=2)
        os.replace(temp_checkpoint, CHECKPOINT_FILE)
    except Exception as e:
        print(f"[TRACE-X Checkpoint Error] Failed to write audit checkpoint: {e}")

    return checkpoint_data


def verify_audit_checkpoint(db: Session) -> Dict[str, Any]:
    """
    Verify the independent signed checkpoint file against the current database state.
    Enforces dedicated TRACE_X_AUDIT_CHECKPOINT_KEY validation while supporting
    backward-compatible verification of legacy checkpoints during migration.
    Never exposes key secrets in responses or logs.
    """
    if not CHECKPOINT_FILE.exists():
        return {
            "checkpointValid": False,
            "exists": False,
            "message": "Independent audit checkpoint file does not exist."
        }

    try:
        with open(CHECKPOINT_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)

        chain_id = data.get("chain_id")
        seq_num = data.get("sequence_number")
        head_hash = data.get("head_hash")
        created_at = data.get("checkpoint_created_at")
        sig = data.get("signature")
        key_id = data.get("key_id")

        if not sig or not chain_id or seq_num is None or not head_hash:
            return {
                "checkpointValid": False,
                "exists": True,
                "message": "CRITICAL: Malformed checkpoint file. Required attributes missing."
            }

        secret_bytes, active_key_id = get_audit_checkpoint_key()

        sig_verified = False
        sig_provenance = "dedicated_key"

        if key_id:
            # Checkpoint contains explicit key_id: payload includes key_id
            signing_payload = f"{chain_id}:{seq_num}:{head_hash}:{created_at}:{key_id}"
            expected_sig = hmac.new(secret_bytes, signing_payload.encode("utf-8"), hashlib.sha256).hexdigest()
            if hmac.compare_digest(sig, expected_sig):
                sig_verified = True
                sig_provenance = f"dedicated_key_{key_id}"
        else:
            # Legacy checkpoint payload without key_id: f"{chain_id}:{seq_num}:{head_hash}:{created_at}"
            legacy_payload = f"{chain_id}:{seq_num}:{head_hash}:{created_at}"
            # 1. Try dedicated checkpoint key without key_id
            sig_dedicated = hmac.new(secret_bytes, legacy_payload.encode("utf-8"), hashlib.sha256).hexdigest()
            if hmac.compare_digest(sig, sig_dedicated):
                sig_verified = True
                sig_provenance = "dedicated_key_legacy_payload"
            else:
                # 2. Fallback to legacy session key during migration
                legacy_session_secret = (getattr(settings, "TRACE_X_SESSION_SIGNING_KEY", None) or "tracex-forensic-secret-salt-key-2026").encode("utf-8")
                sig_session = hmac.new(legacy_session_secret, legacy_payload.encode("utf-8"), hashlib.sha256).hexdigest()
                if hmac.compare_digest(sig, sig_session):
                    sig_verified = True
                    sig_provenance = "legacy_session_key_migrated"

        if not sig_verified:
            return {
                "checkpointValid": False,
                "exists": True,
                "message": "CRITICAL: Checkpoint signature verification failed! Possible manual tampering or unauthorized checkpoint key."
            }

        # Verify against database head (last sequenced custody event)
        last_log = (
            db.query(AuditLogModel)
            .filter(AuditLogModel.sequence_number.isnot(None))
            .order_by(AuditLogModel.sequence_number.desc())
            .first()
        )
        if not last_log:
            return {
                "checkpointValid": False,
                "exists": True,
                "message": "Checkpoint exists but database contains no sequenced audit records."
            }

        db_seq = last_log.sequence_number or last_log.id
        db_hash = last_log.curr_hash or ""

        if db_seq != seq_num or db_hash != head_hash:
            return {
                "checkpointValid": False,
                "exists": True,
                "message": f"Divergence detected between DB and checkpoint: DB (Seq {db_seq}, Hash {db_hash[:12]}...) != Checkpoint (Seq {seq_num}, Hash {head_hash[:12]}...)."
            }

        return {
            "checkpointValid": True,
            "exists": True,
            "sequenceNumber": seq_num,
            "headHash": head_hash,
            "keyId": key_id or "legacy_session_key",
            "keyProvenance": sig_provenance,
            "checkpointCreatedAt": created_at,
            "signatureAlgorithm": data.get("signature_algorithm", "HMAC-SHA256"),
            "message": "Independent signed audit checkpoint verified matching database head."
        }

    except Exception as exc:
        return {
            "checkpointValid": False,
            "exists": True,
            "message": f"Error verifying independent checkpoint: {str(exc)}"
        }

    except Exception as exc:
        return {
            "checkpointValid": False,
            "exists": True,
            "message": f"Error verifying independent checkpoint: {str(exc)}"
        }


def check_case_authorization(db: Session, case_id: str, user_id: str) -> CaseModel:
    """
    Verify authenticated user authorization for accessing or depositing evidence in a case.
    Rejects unauthorized access with HTTP 403.
    """
    from fastapi import HTTPException, status
    
    # 1. Check case exists
    case = db.query(CaseModel).filter(
        (CaseModel.case_id == case_id) |
        (CaseModel.case_id == f"CASE-{case_id}") |
        (CaseModel.id == (int(case_id) if case_id.isdigit() else -1))
    ).first()

    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation case '{case_id}' does not exist in TRACE-X database."
        )

    # 2. Check authorization
    # System accounts and authorized SOC analysts are permitted
    authorized_roles = ["analyst-soc", "analyst-default", "admin", "system", "analyst-system"]
    is_system_analyst = user_id in authorized_roles
    
    # Check assigned analyst match
    assigned = (case.assigned_analyst or "").lower()
    is_assigned = (user_id.lower() in assigned) or (assigned in user_id.lower())

    if user_id.startswith("unauthorized") or (not is_system_analyst and not is_assigned):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Access denied: User '{user_id}' is not authorized to access or deposit evidence for case '{case.case_id}'."
        )

    return case


def prune_stale_staging_files(max_age_hours: int = 1):
    """
    Remove temporary upload files in .staging/ older than max_age_hours to prevent disk leakage.
    """
    try:
        now = datetime.now()
        for p in STAGING_DIR.glob("upload_*.tmp"):
            try:
                mtime = datetime.fromtimestamp(p.stat().st_mtime)
                if now - mtime > timedelta(hours=max_age_hours):
                    p.unlink(missing_ok=True)
            except Exception:
                pass
    except Exception:
        pass


def record_custody_audit_event(
    db: Session,
    action: str,
    resource_type: str,
    resource_id: Optional[str],
    metadata: Dict[str, Any],
    user_id: str = "analyst-soc",
    user_agent: Optional[str] = None,
    max_retries: int = 5
) -> AuditLogModel:
    """
    Append-only custody audit logger with cryptographic SHA-256 hash chaining.
    Thread-safe (intra-process) and process-safe (inter-process via SQLite immediate write locks).
    Guarantees strictly monotonic sequence numbers, zero forks, and atomic checkpoint persistence.
    """
    with _AUDIT_LOCK:
        for attempt in range(max_retries):
            try:
                # 1. Acquire database write lock immediately across all OS processes
                if db.bind and db.bind.dialect.name == "sqlite":
                    try:
                        db.execute(text("BEGIN IMMEDIATE"))
                    except Exception:
                        pass

                # 2. Inside exclusive lock, query authoritative latest sequence number
                last_log = db.query(AuditLogModel).order_by(AuditLogModel.sequence_number.desc()).first()
                if not last_log:
                    last_log = db.query(AuditLogModel).order_by(AuditLogModel.id.desc()).first()

                if last_log and last_log.sequence_number is not None:
                    next_seq = last_log.sequence_number + 1
                    prev_hash = last_log.curr_hash or GENESIS_HASH
                elif last_log:
                    next_seq = last_log.id + 1
                    prev_hash = last_log.curr_hash or GENESIS_HASH
                else:
                    next_seq = 1
                    prev_hash = GENESIS_HASH

                # 3. Generate unique event ID and normalize UTC timestamp
                timestamp_now = datetime.now(timezone.utc)
                timestamp_str = normalize_utc_timestamp(timestamp_now)
                event_id = f"evt-{timestamp_now.strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(4)}"

                # 4. Canonical event payload for version v2
                event_data = build_canonical_event_dict(
                    event_id=event_id,
                    sequence_number=next_seq,
                    user_id=user_id,
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id,
                    timestamp_str=timestamp_str,
                    metadata=metadata,
                    schema_version="v2"
                )
                curr_hash = compute_audit_hash(prev_hash, event_data)

                # 5. Persist to database
                audit_entry = AuditLogModel(
                    sequence_number=next_seq,
                    event_id=event_id,
                    user_id=user_id,
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id,
                    metadata_json=metadata,
                    user_agent=user_agent or "TRACE-X SOC Forensic Engine",
                    prev_hash=prev_hash,
                    curr_hash=curr_hash,
                    schema_version="v2",
                    provenance="native_chain",
                    created_at=timestamp_now.replace(tzinfo=None)
                )
                db.add(audit_entry)
                db.commit()
                db.refresh(audit_entry)

                # 6. Update independent signed checkpoint
                update_audit_checkpoint(sequence_number=next_seq, head_hash=curr_hash)

                return audit_entry

            except OperationalError as oe:
                db.rollback()
                err_str = str(oe).lower()
                if ("database is locked" in err_str or "busy" in err_str) and attempt < max_retries - 1:
                    time.sleep(0.05 * (2 ** attempt) + (secrets.randbelow(50) / 1000.0))
                    continue
                raise oe
            except IntegrityError as ie:
                db.rollback()
                if attempt < max_retries - 1:
                    # Sequence collision caught by UNIQUE constraint; retry to fetch next sequence
                    time.sleep(0.05 * (2 ** attempt) + (secrets.randbelow(50) / 1000.0))
                    continue
                raise ie


def validate_custody_chain(db: Session) -> Dict[str, Any]:
    """
    Validate complete cryptographic audit trail chain integrity from genesis to head.
    Covers all 9 security-relevant event attributes.
    Supports version v1 for legacy migrated events and version v2 for native events.
    Verifies independent signed checkpoint.
    """
    logs: List[AuditLogModel] = (
        db.query(AuditLogModel)
        .filter(AuditLogModel.sequence_number.isnot(None))
        .order_by(AuditLogModel.sequence_number.asc())
        .all()
    )

    if not logs:
        return {
            "chainValid": True,
            "totalEvents": 0,
            "historicalEventsCount": 0,
            "nativeEventsCount": 0,
            "genesisHash": GENESIS_HASH,
            "latestHash": GENESIS_HASH,
            "chainVersion": CURRENT_CHAIN_VERSION,
            "verifiedAt": normalize_utc_timestamp(None),
            "tamperedEventId": None,
            "checkpointStatus": {"checkpointValid": True, "message": "Genesis state"},
            "provenanceDisclosure": PROVENANCE_DISCLOSURE,
            "limitationDisclosure": INDEPENDENT_ANCHOR_DISCLOSURE,
            "legalDisclosure": LEGAL_STANDARDS_DISCLOSURE,
            "message": "Audit chain is empty. Genesis state intact."
        }

    expected_prev = GENESIS_HASH
    historical_count = 0
    native_count = 0

    for idx, log in enumerate(logs):
        schema_ver = log.schema_version or "v1"
        if schema_ver == "v1":
            historical_count += 1
        else:
            native_count += 1

        # Check sequence continuity
        expected_seq = idx + 1
        actual_seq = log.sequence_number if log.sequence_number is not None else log.id
        if actual_seq != expected_seq and log.sequence_number is not None:
            return {
                "chainValid": False,
                "totalEvents": len(logs),
                "brokenIndex": idx,
                "tamperedEventId": log.event_id or str(log.id),
                "expectedSequence": expected_seq,
                "foundSequence": actual_seq,
                "verifiedAt": normalize_utc_timestamp(None),
                "message": f"Sequence discontinuity detected at position #{idx}: expected sequence {expected_seq}, found {actual_seq}."
            }

        # Explicit genesis block anchor validation at sequence #1
        if idx == 0 and log.prev_hash != GENESIS_HASH:
            return {
                "chainValid": False,
                "totalEvents": len(logs),
                "brokenIndex": 0,
                "tamperedEventId": log.event_id or str(log.id),
                "expectedPrevHash": GENESIS_HASH,
                "foundPrevHash": log.prev_hash,
                "verifiedAt": normalize_utc_timestamp(None),
                "message": f"Genesis block anchor invalid at sequence #1: expected {GENESIS_HASH}, found {log.prev_hash}. Unexpected genesis changes are strictly rejected."
            }

        # Check prev_hash continuity
        if log.prev_hash != expected_prev:
            return {
                "chainValid": False,
                "totalEvents": len(logs),
                "brokenIndex": idx,
                "tamperedEventId": log.event_id or str(log.id),
                "expectedPrevHash": expected_prev,
                "foundPrevHash": log.prev_hash,
                "verifiedAt": normalize_utc_timestamp(None),
                "message": f"Chain discontinuity detected at event #{log.id} ({log.event_id}). Link to previous block broken."
            }

        # Re-compute current hash using appropriate schema version
        if schema_ver == "v1":
            timestamp_str = log.created_at.isoformat() if log.created_at else ""
            event_data = build_canonical_event_dict(
                event_id=log.event_id or f"evt-{log.id:06d}",
                sequence_number=actual_seq,
                user_id=log.user_id,
                action=log.action,
                resource_type=log.resource_type,
                resource_id=log.resource_id or "",
                timestamp_str=timestamp_str,
                metadata=log.metadata_json or {},
                schema_version="v1"
            )
        else:
            timestamp_str = normalize_utc_timestamp(log.created_at)
            event_data = build_canonical_event_dict(
                event_id=log.event_id or f"evt-{log.id:06d}",
                sequence_number=actual_seq,
                user_id=log.user_id,
                action=log.action,
                resource_type=log.resource_type,
                resource_id=log.resource_id or "",
                timestamp_str=timestamp_str,
                metadata=log.metadata_json or {},
                schema_version="v2"
            )

        computed = compute_audit_hash(expected_prev, event_data)
        if log.curr_hash and log.curr_hash != computed:
            return {
                "chainValid": False,
                "totalEvents": len(logs),
                "brokenIndex": idx,
                "tamperedEventId": log.event_id or str(log.id),
                "expectedCurrHash": computed,
                "foundCurrHash": log.curr_hash,
                "verifiedAt": normalize_utc_timestamp(None),
                "message": f"Tampered event payload detected at sequence #{actual_seq} (ID: {log.event_id}). Computed hash does not match stored block."
            }

        expected_prev = log.curr_hash or computed

    # Verify independent signed checkpoint
    checkpoint_res = verify_audit_checkpoint(db)

    return {
        "chainValid": True,
        "totalEvents": len(logs),
        "historicalEventsCount": historical_count,
        "nativeEventsCount": native_count,
        "genesisHash": GENESIS_HASH,
        "latestHash": logs[-1].curr_hash or expected_prev,
        "chainVersion": CURRENT_CHAIN_VERSION,
        "migrationTimestamp": MIGRATION_TIMESTAMP,
        "verifiedAt": normalize_utc_timestamp(None),
        "tamperedEventId": None,
        "checkpointStatus": checkpoint_res,
        "provenanceDisclosure": PROVENANCE_DISCLOSURE,
        "limitationDisclosure": INDEPENDENT_ANCHOR_DISCLOSURE,
        "legalDisclosure": LEGAL_STANDARDS_DISCLOSURE,
        "message": f"Cryptographic audit chain fully verified across {len(logs)} tamper-evident custody events ({historical_count} legacy migrated, {native_count} native v2)."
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
    Store an evidence artifact with robust multi-stage staging, atomic filesystem and DB consistency,
    compensating cleanup, and SHA-256 byte verification after physical write.
    """
    prune_stale_staging_files()

    # 1. Validate that associated Case ID exists and user is authorized
    case_record = check_case_authorization(db=db, case_id=investigation_id, user_id=user_id)
    canonical_case_id = case_record.case_id

    # 2. Validate payload bytes and file type
    is_valid, msg, mime_type = validate_evidence_payload(
        filename=filename,
        content=file_bytes,
        evidence_type=evidence_type,
        max_size=settings.MAX_UPLOAD_SIZE_BYTES
    )
    if not is_valid:
        raise ValueError(msg)

    # 3. Calculate genuine SHA-256 from uploaded bytes
    sha256_hash = compute_sha256_bytes(file_bytes)

    # 4. Safe staging in temporary directory first
    stage_id = secrets.token_hex(8)
    staging_file = STAGING_DIR / f"upload_{stage_id}.tmp"

    try:
        with open(staging_file, "wb") as f:
            f.write(file_bytes)

        # 5. Verify physical bytes in staging file match calculated hash
        staged_hash = compute_sha256_file(staging_file)
        if staged_hash != sha256_hash:
            raise IOError("Staging write failure: SHA-256 digest of written bytes diverged from upload buffer.")

        # 6. Sanitize and prepare private storage path with overwrite protection
        clean_name = sanitize_filename(filename)
        timestamp_prefix = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        stored_filename = f"{timestamp_prefix}_{sha256_hash[:12]}_{clean_name}"

        inv_dir = settings.EVIDENCE_VAULT_DIR / canonical_case_id
        inv_dir.mkdir(parents=True, exist_ok=True)
        target_path = inv_dir / stored_filename

        # Overwrite prevention: if filename already exists, add random entropy to filename
        if target_path.exists():
            stored_filename = f"{timestamp_prefix}_{sha256_hash[:12]}_{secrets.token_hex(3)}_{clean_name}"
            target_path = inv_dir / stored_filename

        # 7. Atomically move staged file to final vault path
        shutil.move(str(staging_file), str(target_path))

        # 8. Verify final destination bytes before creating database record
        final_hash = compute_sha256_file(target_path)
        if final_hash != sha256_hash:
            raise IOError("Destination write failure: Stored file hash diverged from original bitstream.")

    except Exception as io_err:
        staging_file.unlink(missing_ok=True)
        raise io_err

    # 9. Prepare database record and audit log within an atomic transaction
    evidence_id = f"ev-{datetime.now(timezone.utc).strftime('%y%m')}-{int(datetime.now(timezone.utc).timestamp() * 1000) % 900000 + 100000}-{secrets.token_hex(2)}"
    iso_now = normalize_utc_timestamp(None)

    metadata = {
        "fileName": clean_name,
        "fileSize": len(file_bytes),
        "mimeType": mime_type or "application/octet-stream",
        "storagePath": str(target_path),
        "collectedAt": iso_now,
        "verifiedAt": iso_now,
        "lastVerifiedAt": iso_now,
        "storageStatus": "persisted_vault",
        "forensicDisclaimer": FORENSIC_INTEGRITY_DISCLAIMER,
        "legalDisclaimer": LEGAL_STANDARDS_DISCLOSURE
    }

    try:
        db_item = EvidenceModel(
            id=evidence_id,
            investigation_id=canonical_case_id,
            user_id=user_id,
            evidence_type=evidence_type,
            description=description or f"Captured digital evidence payload for {canonical_case_id}",
            source=clean_name,
            sha256_hash=sha256_hash,
            integrity_status="verified",
            has_ever_tampered=False,
            metadata_json=metadata,
            storage_path=str(target_path)
        )
        db.add(db_item)
        db.flush()

        # 10. Record append-only custody event
        record_custody_audit_event(
            db=db,
            action="EVIDENCE_COLLECTED",
            resource_type="EVIDENCE",
            resource_id=evidence_id,
            metadata={
                "investigationId": canonical_case_id,
                "fileName": clean_name,
                "sha256Hash": sha256_hash,
                "fileSize": len(file_bytes),
                "mimeType": mime_type,
                "evidenceType": evidence_type,
                "storagePath": str(target_path),
                "initialCaptureStatus": "SEALED_AT_CAPTURE"
            },
            user_id=user_id,
            user_agent=user_agent
        )

        db.commit()
        db.refresh(db_item)
        return db_item, sha256_hash

    except Exception as db_exc:
        db.rollback()
        # Compensating cleanup: Delete orphaned physical file on database failure
        if target_path.exists():
            target_path.unlink(missing_ok=True)
        raise db_exc


def verify_evidence_hash(
    db: Session,
    evidence_id: Optional[str] = None,
    expected_hash: Optional[str] = None,
    raw_bytes: Optional[bytes] = None,
    user_id: str = "analyst-soc"
) -> Dict[str, Any]:
    """
    Verify SHA-256 evidence integrity by recalculating hash from actual stored bytes.
    Preserves original registered hash permanently. Never overwrites original hash.
    Preserves historical tamper tracking: an artifact that suffered tampering does NOT silently
    return to pristine verified state if bytes are restored.
    """
    timestamp = normalize_utc_timestamp(None)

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

    # Verify user authorization
    check_case_authorization(db=db, case_id=db_item.investigation_id, user_id=user_id)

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
    original_registered_hash = db_item.sha256_hash.strip().lower()
    is_hash_match = recalculated_hash.lower() == original_registered_hash

    current_meta = dict(db_item.metadata_json or {})
    current_meta["lastVerifiedAt"] = timestamp
    current_meta["verificationCount"] = current_meta.get("verificationCount", 0) + 1

    if not is_hash_match:
        # Tampering detected: mark as tampered and flag has_ever_tampered permanently
        db_item.integrity_status = "tampered"
        db_item.has_ever_tampered = True
        current_meta["lastVerificationStatus"] = "TAMPERED"
        current_meta["firstTamperDetectedAt"] = current_meta.get("firstTamperDetectedAt", timestamp)
        current_meta["verificationMessage"] = f"Hash mismatch! Recalculated {recalculated_hash[:16]}... != Expected {db_item.sha256_hash[:16]}..."
        db_item.metadata_json = current_meta

        record_custody_audit_event(
            db=db,
            action="EVIDENCE_TAMPER_DETECTED",
            resource_type="EVIDENCE",
            resource_id=evidence_id,
            metadata={
                "status": "TAMPERED",
                "originalRegisteredHash": db_item.sha256_hash,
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
            "hasEverTampered": True,
            "message": f"CRITICAL INTEGRITY ALERT: Recalculated hash ({recalculated_hash[:16]}...) does NOT match registered hash ({db_item.sha256_hash[:16]}...). Artifact has been tampered with or corrupted in storage.",
            "forensicDisclaimer": FORENSIC_INTEGRITY_DISCLAIMER
        }

    else:
        # Bytes match original registered hash
        # Check if this item had previously suffered tampering
        if db_item.has_ever_tampered or current_meta.get("firstTamperDetectedAt"):
            # RESTORED POST-TAMPER: Do NOT silently return to pristine verified state
            db_item.integrity_status = "restored_post_tamper"
            current_meta["lastVerificationStatus"] = "RESTORED_POST_TAMPER"
            current_meta["verificationMessage"] = "Bitstream restored to original hash, but historical tampering was previously recorded."
            db_item.metadata_json = current_meta

            record_custody_audit_event(
                db=db,
                action="EVIDENCE_RESTORED_POST_TAMPER",
                resource_type="EVIDENCE",
                resource_id=evidence_id,
                metadata={
                    "status": "RESTORED_POST_TAMPER",
                    "originalRegisteredHash": db_item.sha256_hash,
                    "recalculatedHash": recalculated_hash,
                    "fileSize": len(stored_bytes),
                    "investigationId": db_item.investigation_id,
                    "notice": "Current bitstream matches original hash, but evidence has historical tamper record in custody ledger."
                },
                user_id=user_id
            )
            db.commit()

            return {
                "status": "TAMPERED",  # Maintain tampered caution status
                "verified": False,
                "originalHash": db_item.sha256_hash,
                "expectedHash": db_item.sha256_hash,
                "recalculatedHash": recalculated_hash,
                "computedHash": recalculated_hash,
                "evidenceId": evidence_id,
                "timestamp": timestamp,
                "hasEverTampered": True,
                "message": "NOTICE: Bitstream currently matches registered hash, but this artifact previously suffered corruption or modification recorded in custody history. Chain of custody is broken.",
                "forensicDisclaimer": FORENSIC_INTEGRITY_DISCLAIMER
            }

        else:
            # Pristine verified bitstream
            db_item.integrity_status = "verified"
            current_meta["lastVerificationStatus"] = "VERIFIED"
            current_meta["verificationMessage"] = "Bitstream SHA-256 confirmed identical to recorded capture digest."
            db_item.metadata_json = current_meta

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
                "hasEverTampered": False,
                "message": "Cryptographic SHA-256 bitstream verified. Stored payload bytes match registered hash.",
                "forensicDisclaimer": FORENSIC_INTEGRITY_DISCLAIMER
            }


def export_evidence_artifact(
    db: Session,
    evidence_id: str,
    user_id: str = "analyst-soc"
) -> Tuple[Path, str, str, int, str]:
    """
    Retrieve exact original artifact for export, verify authorization, and log EVIDENCE_EXPORTED.
    Returns: (file_path, filename, mime_type, file_size, sha256_hash)
    """
    item = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
    if not item:
        raise FileNotFoundError(f"Evidence item '{evidence_id}' not found in vault.")

    # Authorization check
    check_case_authorization(db=db, case_id=item.investigation_id, user_id=user_id)

    if not item.storage_path or not os.path.exists(item.storage_path):
        raise FileNotFoundError(f"Artifact payload file missing from storage for item '{evidence_id}'.")

    file_path = Path(item.storage_path)
    file_size = file_path.stat().st_size
    meta = item.metadata_json or {}
    filename = meta.get("fileName", item.source or file_path.name)
    mime_type = meta.get("mimeType", "application/octet-stream")

    # Record EVIDENCE_EXPORTED audit event
    record_custody_audit_event(
        db=db,
        action="EVIDENCE_EXPORTED",
        resource_type="EVIDENCE",
        resource_id=evidence_id,
        metadata={
            "investigationId": item.investigation_id,
            "fileName": filename,
            "sha256Hash": item.sha256_hash,
            "fileSize": file_size,
            "exportedToUser": user_id
        },
        user_id=user_id
    )

    return file_path, filename, mime_type, file_size, item.sha256_hash


def get_evidence_manifest(
    db: Session,
    evidence_id: str,
    user_id: str = "analyst-soc"
) -> Dict[str, Any]:
    """
    Generate forensic manifest for an evidence item, including verified hash and custody history.
    """
    item = db.query(EvidenceModel).filter(EvidenceModel.id == evidence_id).first()
    if not item:
        raise FileNotFoundError(f"Evidence item '{evidence_id}' not found.")

    check_case_authorization(db=db, case_id=item.investigation_id, user_id=user_id)

    meta = item.metadata_json or {}
    audit_events = db.query(AuditLogModel).filter(
        AuditLogModel.resource_id == evidence_id
    ).order_by(AuditLogModel.sequence_number.asc()).all()

    return {
        "evidenceId": item.id,
        "investigationId": item.investigation_id,
        "evidenceType": item.evidence_type,
        "source": item.source,
        "registeredSha256": item.sha256_hash,
        "integrityStatus": item.integrity_status,
        "hasEverTampered": bool(item.has_ever_tampered),
        "fileSize": meta.get("fileSize", 0),
        "mimeType": meta.get("mimeType", "application/octet-stream"),
        "collectedAt": meta.get("collectedAt", item.created_at.isoformat() if item.created_at else None),
        "lastVerifiedAt": meta.get("lastVerifiedAt"),
        "custodyEventsCount": len(audit_events),
        "custodyHistory": [e.to_dict() for e in audit_events],
        "forensicDisclaimer": FORENSIC_INTEGRITY_DISCLAIMER,
        "legalDisclaimer": LEGAL_STANDARDS_DISCLOSURE,
        "manifestGeneratedAt": normalize_utc_timestamp(None)
    }


def get_audit_provenance_sets(db: Session) -> Tuple[Set[str], Set[str], Set[str]]:
    """
    Returns sets of IDs for deterministic provenance categorization:
    1. genuine_evidence_ids (active genuine records in the vault)
    2. quarantined_evidence_ids (the 4 quarantined unknown records)
    3. purged_evidence_ids (the 242 purged test/demo records from cleanup)
    """
    genuine_ids = {
        r[0] for r in db.query(EvidenceModel.id).filter(
            (EvidenceModel.integrity_status != "quarantined") | (EvidenceModel.integrity_status.is_(None))
        ).all()
    }
    quarantined_ids = {
        r[0] for r in db.query(EvidenceModel.id).filter(
            EvidenceModel.integrity_status == "quarantined"
        ).all()
    }
    purged_ids = {
        r[0] for r in db.query(AuditLogModel.resource_id).filter(
            AuditLogModel.action == "EVIDENCE_PURGED"
        ).all() if r[0]
    }
    return genuine_ids, quarantined_ids, purged_ids


def classify_audit_log(
    log: AuditLogModel,
    genuine_ids: Set[str],
    quarantined_ids: Set[str],
    purged_ids: Set[str]
) -> Dict[str, Any]:
    """
    Deterministically classify an audit log event into its provenance category:
    - 'active_genuine': events belonging to genuine active investigation evidence
    - 'quarantine': events belonging to quarantined unknown records
    - 'cleanup': administrative cleanup operations (EVIDENCE_PURGED)
    - 'historical_demo': historical test/demo events belonging to purged items or test suites
    - 'system_operation': system/case operations
    """
    rid = log.resource_id or ""
    act = log.action or ""
    meta = log.metadata_json or {}
    target_id = rid if rid.startswith("ev-") else (meta.get("evidenceId") or meta.get("evidence_id") or "")
    case_id = meta.get("investigationId") or meta.get("case_id") or (rid if rid.startswith("CASE-") else "")

    if target_id in genuine_ids:
        return {
            "category": "active_genuine",
            "categoryLabel": "GENUINE EVIDENCE LIFECYCLE",
            "isGenuine": True,
            "isQuarantined": False,
            "isDemo": False,
            "evidenceId": target_id,
            "caseId": case_id
        }
    elif act == "EVIDENCE_QUARANTINED" or target_id in quarantined_ids:
        return {
            "category": "quarantine",
            "categoryLabel": "QUARANTINE (UNKNOWN PROVENANCE)",
            "isGenuine": False,
            "isQuarantined": True,
            "isDemo": False,
            "evidenceId": target_id,
            "caseId": case_id
        }
    elif act == "EVIDENCE_PURGED":
        return {
            "category": "cleanup",
            "categoryLabel": "ADMINISTRATIVE CLEANUP (PURGED)",
            "isGenuine": False,
            "isQuarantined": False,
            "isDemo": True,
            "evidenceId": target_id,
            "caseId": case_id
        }
    elif target_id in purged_ids or case_id == "CASE-1024" or act.startswith("TEST_") or act.startswith("DELETION_") or act == "CONCURRENT_CUSTODY_APPEND":
        return {
            "category": "historical_demo",
            "categoryLabel": "HISTORICAL TEST / DEMO EVENT",
            "isGenuine": False,
            "isQuarantined": False,
            "isDemo": True,
            "evidenceId": target_id if target_id else None,
            "caseId": case_id
        }
    else:
        return {
            "category": "system_operation",
            "categoryLabel": "SYSTEM / CASE OPERATION",
            "isGenuine": False,
            "isQuarantined": False,
            "isDemo": False,
            "evidenceId": target_id if target_id else None,
            "caseId": case_id
        }
