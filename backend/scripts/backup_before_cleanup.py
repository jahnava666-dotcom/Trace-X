import os
import sys
import json
import shutil
import sqlite3
import hashlib
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

PROD_DB_PATH = BASE_DIR / "data" / "tracex.db"
CHECKPOINT_PATH = BASE_DIR / "data" / "evidence_vault" / "custody_checkpoint.json"
CLASSIFICATION_FILE = BASE_DIR / "data" / "evidence_classification_summary.json"

# External backup directory strictly OUTSIDE Git repo, inside conversation brain directory
BACKUP_DIR = Path(r"C:\Users\ADHITYA\.gemini\antigravity\brain\62de18ca-edbb-489d-917c-a7dfc67206cb\vault_backups\production_cleanup_backup_20261128")
BACKUP_DB_PATH = BACKUP_DIR / "tracex_backup.db"
BACKUP_FILES_DIR = BACKUP_DIR / "purged_artifacts"
MANIFEST_PATH = BACKUP_DIR / "backup_manifest.json"

def perform_backup():
    print("=" * 80)
    print("STEP 1: MANDATORY BACKUP BEFORE DELETION")
    print(f"Target Backup Directory: {BACKUP_DIR}")
    print("=" * 80)

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    BACKUP_FILES_DIR.mkdir(parents=True, exist_ok=True)

    # 1. SQLite Online Backup API
    print("\n[1/4] Executing SQLite Online Backup API...")
    source_conn = sqlite3.connect(str(PROD_DB_PATH))
    target_conn = sqlite3.connect(str(BACKUP_DB_PATH))
    try:
        source_conn.backup(target_conn)
        print("  ✓ SQLite Online Backup API completed successfully.")
    finally:
        target_conn.close()
        source_conn.close()

    # Verify backup database
    test_conn = sqlite3.connect(str(BACKUP_DB_PATH))
    c = test_conn.cursor()
    c.execute("SELECT count(*) FROM evidence_vault")
    ev_count = c.fetchone()[0]
    c.execute("SELECT count(*) FROM audit_trail")
    audit_count = c.fetchone()[0]
    test_conn.close()
    print(f"  ✓ Verified backup database integrity: {ev_count} evidence records, {audit_count} audit events.")
    assert ev_count == 289, f"Backup evidence count mismatch: {ev_count} != 289"
    assert audit_count >= 879, f"Backup audit count mismatch: {audit_count} < 879"

    # Backup checkpoint
    if CHECKPOINT_PATH.exists():
        shutil.copy2(str(CHECKPOINT_PATH), str(BACKUP_DIR / "custody_checkpoint.backup.json"))
        print(f"  ✓ Custody checkpoint backed up to: custody_checkpoint.backup.json")

    # 2. Backup Category B artifact files
    print("\n[2/4] Backing up all 242 Category B demo/test artifact files...")
    with open(CLASSIFICATION_FILE, "r", encoding="utf-8") as f:
        class_data = json.load(f)

    cat_b = class_data["category_b"]
    assert len(cat_b) == 242, f"Expected 242 Category B items, found {len(cat_b)}"

    manifest_items = []
    files_backed_up = 0
    missing_files_recorded = 0

    for item in cat_b:
        rec = item["record"]
        ev_id = rec["id"]
        case_id = rec["case_id"]
        orig_fn = rec["registered_filename"]
        orig_path_str = rec["storage_path"]
        orig_path = Path(orig_path_str) if orig_path_str and orig_path_str != "NONE" else None
        reg_sha256 = rec["registered_sha256"]
        reg_size = rec["registered_size"]
        subtype = item["subtype"]
        reason = item["reason"]

        manifest_entry = {
            "evidence_id": ev_id,
            "case_id": case_id,
            "filename": orig_fn,
            "original_storage_path": orig_path_str,
            "registered_size": reg_size,
            "registered_sha256": reg_sha256,
            "subtype": subtype,
            "reason": reason,
            "physical_file_exists_prior_to_cleanup": False,
            "backup_file_path": None,
            "backup_sha256": None,
            "sha256_verified": False,
            "status": "pending"
        }

        if orig_path and orig_path.exists() and orig_path.is_file():
            # Create target case subfolder in backup
            target_case_dir = BACKUP_FILES_DIR / case_id
            target_case_dir.mkdir(parents=True, exist_ok=True)
            target_file_path = target_case_dir / orig_path.name
            
            shutil.copy2(str(orig_path), str(target_file_path))
            with open(target_file_path, "rb") as f:
                backup_bytes = f.read()
                backup_sha = hashlib.sha256(backup_bytes).hexdigest()

            manifest_entry["physical_file_exists_prior_to_cleanup"] = True
            manifest_entry["backup_file_path"] = str(target_file_path)
            manifest_entry["backup_sha256"] = backup_sha
            manifest_entry["sha256_verified"] = (backup_sha == reg_sha256)
            manifest_entry["status"] = "backed_up_and_verified"
            files_backed_up += 1

            if backup_sha != reg_sha256:
                # Some test items were intentionally tampered in storage during tests
                manifest_entry["status"] = "backed_up_tampered_test_artifact"
                print(f"  [NOTICE] Tampered test artifact backed up: {ev_id} ({orig_fn})")
        else:
            manifest_entry["physical_file_exists_prior_to_cleanup"] = False
            manifest_entry["status"] = "missing_on_disk_prior_to_cleanup"
            missing_files_recorded += 1

        manifest_items.append(manifest_entry)

    print(f"  ✓ Physical files backed up: {files_backed_up}")
    print(f"  ✓ Missing/seed records recorded: {missing_files_recorded}")
    print(f"  ✓ Total Category B entries processed: {len(manifest_items)}")
    assert len(manifest_items) == 242

    # 3. Write manifest
    print("\n[3/4] Generating cryptographic backup manifest...")
    manifest_doc = {
        "manifest_version": "1.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "backup_directory": str(BACKUP_DIR),
        "source_database": str(PROD_DB_PATH),
        "backup_database": str(BACKUP_DB_PATH),
        "total_category_b_records": len(manifest_items),
        "files_backed_up": files_backed_up,
        "missing_files_recorded": missing_files_recorded,
        "items": manifest_items
    }
    with open(MANIFEST_PATH, "w", encoding="utf-8") as f:
        json.dump(manifest_doc, f, indent=2)

    with open(MANIFEST_PATH, "rb") as f:
        manifest_sha256 = hashlib.sha256(f.read()).hexdigest()

    print(f"  ✓ Manifest written to: {MANIFEST_PATH}")
    print(f"  ✓ Manifest SHA-256:    {manifest_sha256}")

    # 4. Final verification
    print("\n[4/4] Verifying backup completeness...")
    with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
        loaded_manifest = json.load(f)
    assert len(loaded_manifest["items"]) == 242, "Manifest item count mismatch!"
    assert BACKUP_DB_PATH.exists() and BACKUP_DB_PATH.stat().st_size > 0, "Backup DB missing or empty!"

    print("\n" + "=" * 80)
    print("MANDATORY BACKUP AND VERIFICATION COMPLETED SUCCESSFULLY!")
    print("Safe to proceed to deletion.")
    print("=" * 80)
    return True

if __name__ == "__main__":
    perform_backup()
