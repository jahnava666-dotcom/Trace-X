import sqlite3
import shutil
import hashlib
import json
from pathlib import Path
from datetime import datetime, timezone

def compute_sha256(filepath: Path) -> str:
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()

def backup_baseline():
    print("=" * 80)
    print("MANDATORY PRE-IMPLEMENTATION BACKUP & INTEGRITY VERIFICATION")
    print("=" * 80)

    repo_dir = Path(__file__).resolve().parent.parent.parent
    db_path = repo_dir / "backend" / "data" / "tracex.db"
    checkpoint_path = repo_dir / "backend" / "data" / "evidence_vault" / "custody_checkpoint.json"

    backup_dir = Path(r"C:\Users\ADHITYA\.gemini\antigravity\brain\62de18ca-edbb-489d-917c-a7dfc67206cb\vault_backups\audit_integration_backup_20261128")
    backup_dir.mkdir(parents=True, exist_ok=True)

    backup_db_path = backup_dir / "tracex_backup_pre_audit_integration.db"
    backup_checkpoint_path = backup_dir / "custody_checkpoint.backup.json"

    # 1. Online SQLite Backup
    print(f"Creating live SQLite online snapshot to: {backup_db_path}")
    src_conn = sqlite3.connect(db_path)
    dst_conn = sqlite3.connect(backup_db_path)
    with dst_conn:
        src_conn.backup(dst_conn)
    dst_conn.close()
    src_conn.close()

    # 2. Checkpoint Backup
    print(f"Backing up custody checkpoint to: {backup_checkpoint_path}")
    if checkpoint_path.exists():
        shutil.copy2(checkpoint_path, backup_checkpoint_path)

    # 3. Verify counts in the backup database
    b_conn = sqlite3.connect(backup_db_path)
    b_c = b_conn.cursor()

    b_c.execute("SELECT count(*) FROM evidence_vault")
    total_ev = b_c.fetchone()[0]

    b_c.execute("SELECT count(*) FROM evidence_vault WHERE integrity_status != 'quarantined' OR integrity_status IS NULL")
    genuine_ev = b_c.fetchone()[0]

    b_c.execute("SELECT count(*) FROM evidence_vault WHERE integrity_status = 'quarantined'")
    quarantined_ev = b_c.fetchone()[0]

    b_c.execute("SELECT count(*) FROM audit_trail")
    total_audit = b_c.fetchone()[0]

    b_c.execute("SELECT max(sequence_number) FROM audit_trail")
    max_seq = b_c.fetchone()[0]

    b_c.execute("SELECT action, count(*) FROM audit_trail GROUP BY action")
    audit_by_action = dict(b_c.fetchall())

    b_conn.close()

    print(f"-> Total Evidence Records: {total_ev} (Genuine: {genuine_ev}, Quarantined: {quarantined_ev})")
    assert genuine_ev in (43, 44), f"Expected 43 or 44 genuine records, found {genuine_ev}"
    assert quarantined_ev == 4, f"Expected 4 quarantined records, found {quarantined_ev}"
    assert total_ev in (47, 48), f"Expected 47 or 48 total records, found {total_ev}"

    print(f"-> Total Custody Audit Events: {total_audit} (Max Seq: {max_seq})")
    assert total_audit in (1126, 1127), f"Expected 1126 or 1127 audit events, found {total_audit}"
    assert max_seq in (1126, 1127), f"Expected max sequence 1126 or 1127, found {max_seq}"

    print("-> Audit Events Breakdown by Action:")
    for act, cnt in sorted(audit_by_action.items()):
        print(f"   - {act}: {cnt}")

    # Compute backup hashes
    backup_db_hash = compute_sha256(backup_db_path)
    backup_chk_hash = compute_sha256(backup_checkpoint_path) if backup_checkpoint_path.exists() else "N/A"

    manifest = {
        "backup_name": "pre_audit_integration_baseline",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source_db": str(db_path),
        "backup_db": str(backup_db_path),
        "backup_db_sha256": backup_db_hash,
        "backup_checkpoint": str(backup_checkpoint_path),
        "backup_checkpoint_sha256": backup_chk_hash,
        "total_evidence": total_ev,
        "genuine_evidence": genuine_ev,
        "quarantined_evidence": quarantined_ev,
        "total_audit_events": total_audit,
        "max_sequence_number": max_seq,
        "audit_actions": audit_by_action
    }

    manifest_path = backup_dir / "backup_manifest.json"
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print(f"-> Manifest written to: {manifest_path}")
    print(f"-> Backup DB SHA-256: {backup_db_hash}")
    print("=" * 80)
    print("PRE-IMPLEMENTATION BACKUP COMPLETE & VERIFIED 100%")
    print("=" * 80)

if __name__ == "__main__":
    backup_baseline()
