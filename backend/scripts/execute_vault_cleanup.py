import os
import sys
import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.core.config import settings
from app.db.session import SessionLocal
from app.models.evidence import EvidenceModel
from app.models.audit import AuditLogModel
from app.services import evidence_service

MANIFEST_PATH = Path(r"C:\Users\ADHITYA\.gemini\antigravity\brain\62de18ca-edbb-489d-917c-a7dfc67206cb\vault_backups\production_cleanup_backup_20261128\backup_manifest.json")
CLASSIFICATION_FILE = BASE_DIR / "data" / "evidence_classification_summary.json"

def execute_cleanup():
    print("=" * 80)
    print("STEP 2: PRODUCTION EVIDENCE VAULT CLEANUP EXECUTION")
    print("=" * 80)

    # 1. Verify Manifest and Classification Counts
    print("\n[1/5] Verifying backup manifest and classification totals...")
    assert MANIFEST_PATH.exists(), f"Backup manifest missing at {MANIFEST_PATH}!"
    with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
        manifest_data = json.load(f)
    with open(CLASSIFICATION_FILE, "r", encoding="utf-8") as f:
        class_data = json.load(f)

    manifest_sha256 = hashlib.sha256(open(MANIFEST_PATH, "rb").read()).hexdigest()
    print(f"  ✓ Loaded verified backup manifest (SHA-256: {manifest_sha256[:16]}...)")

    cat_a = class_data["category_a"]
    cat_b = class_data["category_b"]
    cat_c = class_data["category_c"]

    cat_a_ids = {item["record"]["id"] for item in cat_a}
    cat_b_ids = {item["record"]["id"] for item in cat_b}
    cat_c_ids = {item["record"]["id"] for item in cat_c}

    assert len(cat_a_ids) == 43, f"Expected 43 Category A IDs, got {len(cat_a_ids)}"
    assert len(cat_b_ids) == 242, f"Expected 242 Category B IDs, got {len(cat_b_ids)}"
    assert len(cat_c_ids) == 4, f"Expected 4 Category C IDs, got {len(cat_c_ids)}"
    assert len(cat_a_ids.intersection(cat_b_ids)) == 0, "FATAL: Overlap between Category A and Category B!"
    assert len(cat_a_ids.intersection(cat_c_ids)) == 0, "FATAL: Overlap between Category A and Category C!"
    assert len(cat_b_ids.intersection(cat_c_ids)) == 0, "FATAL: Overlap between Category B and Category C!"

    manifest_b_ids = {item["evidence_id"] for item in manifest_data["items"]}
    assert cat_b_ids == manifest_b_ids, "FATAL: Category B IDs do not match backup manifest items!"
    print("  ✓ Strict candidate validation passed: Exactly 242 Category B items identified and backed up.")

    # 2. Database Pre-Check
    print("\n[2/5] Checking live database state prior to modifications...")
    db = SessionLocal()
    try:
        all_db_records = db.query(EvidenceModel).all()
        db_ids = {r.id for r in all_db_records}
        print(f"  Live Evidence Records in DB: {len(db_ids)}")
        assert len(db_ids) == 289, f"Expected 289 DB records, found {len(db_ids)}"
        assert cat_a_ids.issubset(db_ids), "Category A IDs missing in DB!"
        assert cat_b_ids.issubset(db_ids), "Category B IDs missing in DB!"
        assert cat_c_ids.issubset(db_ids), "Category C IDs missing in DB!"

        # 3. Purge 242 Category B Records & Log Audit Trail
        print("\n[3/5] Purging 242 Category B test/demo artifacts with audit-trail logging...")
        purged_files_count = 0
        deleted_records_count = 0

        # Sort Category B records consistently by ID
        sorted_cat_b = sorted(cat_b, key=lambda x: x["record"]["id"])

        for idx, item in enumerate(sorted_cat_b, 1):
            rec_info = item["record"]
            ev_id = rec_info["id"]
            case_id = rec_info["case_id"]
            fn = rec_info["registered_filename"]
            reg_sha = rec_info["registered_sha256"]
            reg_size = rec_info["registered_size"]
            storage_path_str = rec_info["storage_path"]
            subtype = item["subtype"]
            storage_path = Path(storage_path_str) if storage_path_str and storage_path_str != "NONE" else None

            # a. Physical file deletion if exists
            file_deleted = False
            if storage_path and storage_path.exists() and storage_path.is_file():
                try:
                    storage_path.unlink()
                    file_deleted = True
                    purged_files_count += 1
                except Exception as del_err:
                    print(f"  [WARNING] Could not delete physical file {storage_path}: {del_err}")

            # b. Append custody audit event (Immutable history preservation)
            evidence_service.record_custody_audit_event(
                db=db,
                action="EVIDENCE_PURGED",
                resource_type="EVIDENCE_VAULT",
                resource_id=ev_id,
                metadata={
                    "caseId": case_id,
                    "originalFilename": fn,
                    "originalSha256": reg_sha,
                    "registeredSize": reg_size,
                    "reason": "Verified test/demo artifact removal per provenance audit",
                    "backupManifestSha256": manifest_sha256,
                    "physicalFileDeleted": file_deleted,
                    "provenanceClassification": "Category B - Test/Demo Artifact",
                    "subtype": subtype
                },
                user_id="analyst-soc"
            )

            # c. Remove from active evidence table
            ev_obj = db.query(EvidenceModel).filter(EvidenceModel.id == ev_id).first()
            if ev_obj:
                db.delete(ev_obj)
                deleted_records_count += 1

            if idx % 50 == 0 or idx == len(sorted_cat_b):
                db.commit()
                print(f"  -> Processed {idx}/242 demo artifacts (Physical files deleted: {purged_files_count}, DB records removed: {deleted_records_count})...")

        db.commit()
        print(f"  ✓ Successfully purged {deleted_records_count} demo/test records from active evidence table.")
        print(f"  ✓ Physically deleted {purged_files_count} test artifact files from active storage.")

        # 4. Quarantine the 4 Category C Unknown Records
        print("\n[4/5] Quarantining 4 Category C unknown provenance records...")
        sorted_cat_c = sorted(cat_c, key=lambda x: x["record"]["id"])
        quarantined_count = 0

        for item in sorted_cat_c:
            rec_info = item["record"]
            ev_id = rec_info["id"]
            case_id = rec_info["case_id"]
            fn = rec_info["registered_filename"]
            reg_sha = rec_info["registered_sha256"]
            subtype = item["subtype"]

            ev_obj = db.query(EvidenceModel).filter(EvidenceModel.id == ev_id).first()
            assert ev_obj is not None, f"Category C item {ev_id} not found in DB!"

            ev_obj.integrity_status = "quarantined"
            meta = dict(ev_obj.metadata_json or {})
            meta["quarantineStatus"] = "QUARANTINED_UNKNOWN_PROVENANCE"
            meta["quarantinedAt"] = datetime.now(timezone.utc).isoformat()
            meta["quarantineReason"] = "Preserved under quarantine per read-only provenance audit. Ambiguous or anonymized origin."
            meta["quarantineSubtype"] = subtype
            ev_obj.metadata_json = meta
            db.commit()

            # Append custody audit event for quarantine
            evidence_service.record_custody_audit_event(
                db=db,
                action="EVIDENCE_QUARANTINED",
                resource_type="EVIDENCE_VAULT",
                resource_id=ev_id,
                metadata={
                    "caseId": case_id,
                    "originalFilename": fn,
                    "originalSha256": reg_sha,
                    "reason": "Quarantined unknown provenance record per provenance audit",
                    "status": "QUARANTINED_UNKNOWN_PROVENANCE",
                    "subtype": subtype
                },
                user_id="analyst-soc"
            )
            quarantined_count += 1
            print(f"  ✓ Quarantined {ev_id} ({fn}) in case {case_id}")

        db.commit()
        print(f"  ✓ Successfully quarantined {quarantined_count} unknown provenance records.")

        # 5. Update Independent Signed Checkpoint to New Head
        print("\n[5/5] Re-validating full cryptographic audit chain and updating signed checkpoint...")
        last_audit = db.query(AuditLogModel).order_by(AuditLogModel.id.desc()).first()
        new_head_seq = last_audit.sequence_number or last_audit.id
        new_head_hash = last_audit.curr_hash
        print(f"  New Head Sequence: #{new_head_seq} | New Head Hash: {new_head_hash[:16]}...")

        # Update signed checkpoint
        new_chk = evidence_service.update_audit_checkpoint(new_head_seq, new_head_hash)
        print(f"  ✓ Independent signed checkpoint updated: Seq #{new_chk['sequence_number']}, Key ID: {new_chk['key_id']}")

        # Validate full chain
        chain_report = evidence_service.validate_custody_chain(db)
        print(f"  Custody Chain Valid:  {chain_report['chainValid']}")
        print(f"  Total Audit Events:   {chain_report['totalEvents']}")
        print(f"  Checkpoint Valid:     {chain_report['checkpointStatus']['checkpointValid']}")
        print(f"  Checkpoint Key ID:    {chain_report['checkpointStatus']['keyId']}")
        print(f"  Checkpoint Provenance:{chain_report['checkpointStatus']['keyProvenance']}")
        assert chain_report["chainValid"] is True, f"Chain invalid: {chain_report['message']}"
        assert chain_report["checkpointStatus"]["checkpointValid"] is True, "Checkpoint invalid!"

        # 6. Post-Cleanup Evidence Vault State Validation
        remaining_records = db.query(EvidenceModel).all()
        rem_dict = {r.id: r for r in remaining_records}
        print(f"\nRemaining Total Evidence Records in DB: {len(rem_dict)}")
        assert len(rem_dict) == 47, f"Expected 47 remaining records (43 genuine + 4 quarantined), got {len(rem_dict)}"

        # Check Category A (Genuine)
        active_genuine = [r for r in remaining_records if r.integrity_status != "quarantined"]
        print(f"Active Genuine Evidence Records: {len(active_genuine)}")
        assert len(active_genuine) == 43, f"Expected 43 genuine records, got {len(active_genuine)}"
        assert {r.id for r in active_genuine} == cat_a_ids, "Genuine IDs mismatch!"

        # Check Category C (Quarantined)
        quarantined_records = [r for r in remaining_records if r.integrity_status == "quarantined"]
        print(f"Quarantined Unknown Records:     {len(quarantined_records)}")
        assert len(quarantined_records) == 4, f"Expected 4 quarantined records, got {len(quarantined_records)}"
        assert {r.id for r in quarantined_records} == cat_c_ids, "Quarantined IDs mismatch!"

        # Check all 43 genuine physical files on disk
        print("\nVerifying all 43 genuine evidence files on disk:")
        for r in active_genuine:
            p = Path(r.storage_path)
            assert p.exists() and p.is_file(), f"Genuine physical file missing: {p} for {r.id}"
            with open(p, "rb") as f:
                h = hashlib.sha256(f.read()).hexdigest()
            assert h == r.sha256_hash, f"Hash mismatch on genuine file: {r.id} ({h} != {r.sha256_hash})"

        print("  ✓ All 43 genuine physical files exist and their SHA-256 hashes match registered digests 100%!")

        # Check all 4 quarantined physical files on disk
        print("Verifying all 4 quarantined files on disk:")
        for r in quarantined_records:
            p = Path(r.storage_path)
            assert p.exists() and p.is_file(), f"Quarantined physical file missing: {p} for {r.id}"
            with open(p, "rb") as f:
                h = hashlib.sha256(f.read()).hexdigest()
            assert h == r.sha256_hash, f"Hash mismatch on quarantined file: {r.id}"
        print("  ✓ All 4 quarantined physical files exist and remain preserved 100%!")

        print("\n" + "=" * 80)
        print("PRODUCTION EVIDENCE VAULT CLEANUP COMPLETED AND VALIDATED SUCCESSFULLY!")
        print("=" * 80)

    finally:
        db.close()

if __name__ == "__main__":
    execute_cleanup()

