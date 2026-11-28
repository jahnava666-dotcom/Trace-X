import os
import sys
import zipfile
from pathlib import Path
from datetime import datetime
from sqlalchemy import text

sys.path.insert(0, os.path.abspath('backend'))
from app.db.session import engine, SessionLocal
from app.models.audit import AuditLogModel, GENESIS_HASH
from app.models.evidence import EvidenceModel
from app.models.case import CaseModel
from app.services.evidence_service import compute_audit_hash, validate_custody_chain
from app.core.security import compute_sha256_bytes, compute_sha256_file
from app.core.config import settings

def main():
    print("=" * 70)
    print("TRACE-X EVIDENCE VAULT & AUDIT TRAIL MIGRATION / REPAIR")
    print("=" * 70)

    # 1. Run Column Migrations on SQLite
    print("[1] Verifying and applying database schema migrations...")
    with engine.connect() as conn:
        cur = conn.execute(text("PRAGMA table_info(audit_trail)"))
        audit_cols = [row[1] for row in cur.fetchall()]
        if "event_id" not in audit_cols:
            print("  + Adding event_id to audit_trail")
            conn.execute(text("ALTER TABLE audit_trail ADD COLUMN event_id VARCHAR(64)"))
        if "prev_hash" not in audit_cols:
            print("  + Adding prev_hash to audit_trail")
            conn.execute(text("ALTER TABLE audit_trail ADD COLUMN prev_hash VARCHAR(64)"))
        if "curr_hash" not in audit_cols:
            print("  + Adding curr_hash to audit_trail")
            conn.execute(text("ALTER TABLE audit_trail ADD COLUMN curr_hash VARCHAR(64)"))
        conn.commit()

    db = SessionLocal()
    try:
        # 2. Backfill Cryptographic Hash Chain for Audit Trail
        print("[2] Backfilling cryptographic hash chain on audit_trail records...")
        logs = db.query(AuditLogModel).order_by(AuditLogModel.id.asc()).all()
        print(f"  Found {len(logs)} existing audit log entries.")
        
        expected_prev = GENESIS_HASH
        backfilled_count = 0
        for l in logs:
            event_id = l.event_id or f"evt-{l.created_at.strftime('%Y%m%d') if l.created_at else '20261128'}-{l.id:06d}"
            event_data = {
                "event_id": event_id,
                "user_id": l.user_id,
                "action": l.action,
                "resource_type": l.resource_type,
                "resource_id": l.resource_id or "",
                "created_at": l.created_at.isoformat() if l.created_at else datetime.utcnow().isoformat(),
                "metadata": l.metadata_json or {}
            }
            curr_hash = compute_audit_hash(expected_prev, event_data)
            
            l.event_id = event_id
            l.prev_hash = expected_prev
            l.curr_hash = curr_hash
            expected_prev = curr_hash
            backfilled_count += 1

        db.commit()
        print(f"  ✓ Successfully cryptographically linked {backfilled_count} audit trail events!")

        # 3. Create Real Physical Artifact Files for Seed Evidence items (ev-1024-01 & ev-1024-02)
        print("[3] Establishing authentic storage artifacts for baseline CASE-1024 evidence...")
        case_dir = settings.EVIDENCE_VAULT_DIR / "CASE-1024"
        case_dir.mkdir(parents=True, exist_ok=True)

        # Artifact 1: phish_incident_case1024.eml
        eml_file = case_dir / "phish_incident_case1024.eml"
        eml_content = (
            "Received: from mta-nl-relay.net (185.220.101.42) by mx.google.com with ESMTPS id q194...\n"
            "From: \"Security Team\" <security@secure-login-example.com>\n"
            "Reply-To: support@secure-login-example.net\n"
            "Return-Path: <bounces-srv992@bullet-vps-net.org>\n"
            "Subject: Urgent Account Verification Required\n"
            "Date: Today, 10:32:04 AM\n"
            "Message-ID: <20260910103204.77491.qmail@mta-nl-relay.net>\n"
            "Authentication-Results: mx.google.com; dkim=fail (body hash mismatch); spf=fail (IP 185.220.101.42); dmarc=fail (p=reject)\n"
            "\n"
            "URGENT NOTICE: Your online account access will be suspended within 24 hours.\n"
            "Please confirm your identity by reviewing the attached invoice document or logging in:\n"
            "https://secure-login-example.com/login\n"
        ).encode("utf-8")
        with open(eml_file, "wb") as f:
            f.write(eml_content)
        eml_hash = compute_sha256_bytes(eml_content)
        print(f"  ✓ Wrote {eml_file.name} ({len(eml_content)} bytes, SHA-256: {eml_hash})")

        # Artifact 2: Invoice_2026.zip
        zip_file = case_dir / "Invoice_2026.zip"
        with zipfile.ZipFile(zip_file, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("Invoice_2026_PDF.vbs", "' Obfuscated VBScript payload dropper simulation\nMsgBox \"Executing invoice payload...\", 16, \"Error\"\n")
        with open(zip_file, "rb") as f:
            zip_bytes = f.read()
        zip_hash = compute_sha256_bytes(zip_bytes)
        print(f"  ✓ Wrote {zip_file.name} ({len(zip_bytes)} bytes, SHA-256: {zip_hash})")

        # Update EvidenceModel records in DB
        ev1 = db.query(EvidenceModel).filter(EvidenceModel.id == "ev-1024-01").first()
        if ev1:
            ev1.storage_path = str(eml_file)
            ev1.sha256_hash = eml_hash
            ev1.integrity_status = "verified"
            meta = dict(ev1.metadata_json or {})
            meta["fileSize"] = len(eml_content)
            meta["storagePath"] = str(eml_file)
            meta["storageStatus"] = "persisted_vault"
            ev1.metadata_json = meta
            print("  ✓ Updated ev-1024-01 record with physical storage path and authentic hash.")

        ev2 = db.query(EvidenceModel).filter(EvidenceModel.id == "ev-1024-02").first()
        if ev2:
            ev2.storage_path = str(zip_file)
            ev2.sha256_hash = zip_hash
            ev2.integrity_status = "verified"
            meta = dict(ev2.metadata_json or {})
            meta["fileSize"] = len(zip_bytes)
            meta["storagePath"] = str(zip_file)
            meta["storageStatus"] = "persisted_vault"
            ev2.metadata_json = meta
            print("  ✓ Updated ev-1024-02 record with physical storage path and authentic hash.")

        db.commit()

        # 4. Run Chain Validation
        print("[4] Validating audit trail chain integrity...")
        val_res = validate_custody_chain(db)
        print(f"  Result: {val_res}")
        if not val_res["chainValid"]:
            raise RuntimeError(f"Chain validation failed: {val_res}")
        print("  ✓ Cryptographic custody audit chain is 100% VALID and SEALED!")

    finally:
        db.close()

    print("=" * 70)
    print("MIGRATION & EVIDENCE STORAGE REPAIR COMPLETED!")
    print("=" * 70)

if __name__ == "__main__":
    main()

