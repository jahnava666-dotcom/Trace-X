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
    print("MANDATORY PRE-RECLASSIFICATION BACKUP & INTEGRITY VERIFICATION")
    print("=" * 80)

    repo_dir = Path(__file__).resolve().parent.parent.parent
    db_path = repo_dir / "backend" / "data" / "tracex.db"
    checkpoint_path = repo_dir / "backend" / "data" / "evidence_vault" / "custody_checkpoint.json"

    backup_dir = Path(r"C:\Users\ADHITYA\.gemini\antigravity\brain\62de18ca-edbb-489d-917c-a7dfc67206cb\vault_backups\threat_intel_audit_backup_20261129")
    backup_dir.mkdir(parents=True, exist_ok=True)

    backup_db_path = backup_dir / "tracex_backup_pre_threat_intel_audit.db"
    backup_checkpoint_path = backup_dir / "custody_checkpoint.backup.json"

    # 1. Online SQLite Snapshot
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

    b_c.execute("SELECT count(*) FROM threat_indicators")
    total_threat = b_c.fetchone()[0]

    b_c.execute("SELECT count(*) FROM threat_indicators WHERE id BETWEEN 751 AND 756")
    test_threat_count = b_c.fetchone()[0]

    b_c.execute("SELECT count(*) FROM threat_indicators WHERE case_id = 'CASE-1024'")
    demo_threat_count = b_c.fetchone()[0]

    b_c.execute("SELECT count(*) FROM evidence_vault")
    total_ev = b_c.fetchone()[0]

    b_c.execute("SELECT count(*) FROM evidence_vault WHERE integrity_status != 'quarantined' OR integrity_status IS NULL")
    genuine_ev = b_c.fetchone()[0]

    b_c.execute("SELECT count(*) FROM evidence_vault WHERE integrity_status = 'quarantined'")
    quarantined_ev = b_c.fetchone()[0]

    b_c.execute("SELECT count(*) FROM audit_trail")
    total_audit_rows = b_c.fetchone()[0]

    b_c.execute("SELECT count(*) FROM audit_trail WHERE sequence_number IS NOT NULL")
    sequenced_audit = b_c.fetchone()[0]

    b_c.execute("SELECT max(sequence_number) FROM audit_trail")
    max_seq = b_c.fetchone()[0]

    b_conn.close()

    print(f"-> Threat Indicators: {total_threat} (Target Test: {test_threat_count}, Historical Demo CASE-1024: {demo_threat_count})")
    print(f"-> Evidence Records: {total_ev} (Genuine: {genuine_ev}, Quarantined: {quarantined_ev})")
    print(f"-> Custody Audit Trail: {total_audit_rows} total rows (Sequenced: {sequenced_audit}, Max Seq: {max_seq})")

    assert total_threat == 756, f"Expected 756 threat indicators, found {total_threat}"
    assert test_threat_count == 6, f"Expected 6 test indicators, found {test_threat_count}"
    assert genuine_ev in (43, 44), f"Expected 43 or 44 genuine records, found {genuine_ev}"
    assert quarantined_ev == 4, f"Expected 4 quarantined records, found {quarantined_ev}"
    assert sequenced_audit in (1126, 1127), f"Expected 1126 or 1127 sequenced custody events, found {sequenced_audit}"
    assert max_seq in (1126, 1127), f"Expected max sequence 1126 or 1127, found {max_seq}"

    # Compute backup hashes
    backup_db_hash = compute_sha256(backup_db_path)
    backup_chk_hash = compute_sha256(backup_checkpoint_path) if backup_checkpoint_path.exists() else "N/A"

    manifest = {
        "backup_name": "threat_intel_audit_backup_20261129",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source_db": str(db_path),
        "backup_db": str(backup_db_path),
        "backup_db_sha256": backup_db_hash,
        "backup_checkpoint": str(backup_checkpoint_path),
        "backup_checkpoint_sha256": backup_chk_hash,
        "total_threat_indicators": total_threat,
        "test_threat_indicators": test_threat_count,
        "demo_threat_indicators": demo_threat_count,
        "total_evidence": total_ev,
        "genuine_evidence": genuine_ev,
        "quarantined_evidence": quarantined_ev,
        "total_audit_rows": total_audit_rows,
        "sequenced_custody_events": sequenced_audit,
        "max_sequence_number": max_seq
    }

    manifest_path = backup_dir / "backup_manifest.json"
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print(f"\nBackup successfully created and verified!")
    print(f"Database SHA-256: {backup_db_hash}")
    print(f"Manifest written to: {manifest_path}")

if __name__ == "__main__":
    backup_baseline()
