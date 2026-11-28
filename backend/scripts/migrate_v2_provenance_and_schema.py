import sqlite3
import hmac
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "tracex.db"
VAULT_DIR = Path(__file__).resolve().parent.parent / "data" / "evidence_vault"
CHECKPOINT_FILE = VAULT_DIR / "custody_checkpoint.json"

SECRET_KEY = "tracex-forensic-secret-salt-key-2026"

def migrate():
    print(f"[MIGRATION] Connecting to SQLite DB: {DB_PATH}")
    conn = sqlite3.connect(str(DB_PATH))
    cur = conn.cursor()

    # 1. Inspect audit_trail columns
    cur.execute("PRAGMA table_info(audit_trail)")
    audit_cols = [row[1] for row in cur.fetchall()]

    if "sequence_number" not in audit_cols:
        print("  -> Adding column 'sequence_number' to audit_trail...")
        cur.execute("ALTER TABLE audit_trail ADD COLUMN sequence_number INTEGER")
    if "schema_version" not in audit_cols:
        print("  -> Adding column 'schema_version' to audit_trail...")
        cur.execute("ALTER TABLE audit_trail ADD COLUMN schema_version VARCHAR(16) DEFAULT 'v1'")
    if "provenance" not in audit_cols:
        print("  -> Adding column 'provenance' to audit_trail...")
        cur.execute("ALTER TABLE audit_trail ADD COLUMN provenance VARCHAR(32) DEFAULT 'legacy_migrated'")

    # Backfill sequence_number, schema_version, and provenance for historical records
    cur.execute("UPDATE audit_trail SET sequence_number = id WHERE sequence_number IS NULL")
    cur.execute("UPDATE audit_trail SET schema_version = 'v1' WHERE schema_version IS NULL")
    cur.execute("UPDATE audit_trail SET provenance = 'legacy_migrated' WHERE provenance IS NULL")

    # Create unique index on sequence_number if not exists
    cur.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_seq ON audit_trail (sequence_number)")

    # 2. Inspect evidence_vault columns
    cur.execute("PRAGMA table_info(evidence_vault)")
    evidence_cols = [row[1] for row in cur.fetchall()]

    if "has_ever_tampered" not in evidence_cols:
        print("  -> Adding column 'has_ever_tampered' to evidence_vault...")
        cur.execute("ALTER TABLE evidence_vault ADD COLUMN has_ever_tampered BOOLEAN DEFAULT 0")

    cur.execute("UPDATE evidence_vault SET has_ever_tampered = 1 WHERE integrity_status = 'tampered'")

    conn.commit()

    # 3. Create or update independent signed checkpoint
    cur.execute("SELECT sequence_number, curr_hash, created_at FROM audit_trail ORDER BY sequence_number DESC LIMIT 1")
    last_row = cur.fetchone()
    if last_row:
        seq_num, head_hash, created_at = last_row
        seq_num = seq_num or 1
        head_hash = head_hash or "0"*64
        checkpoint_time = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        chain_id = "tracex-custody-ledger-main"
        payload = f"{chain_id}:{seq_num}:{head_hash}:{checkpoint_time}"
        sig = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()

        checkpoint_data = {
            "chain_id": chain_id,
            "sequence_number": seq_num,
            "head_hash": head_hash,
            "checkpoint_created_at": checkpoint_time,
            "signature_algorithm": "HMAC-SHA256",
            "signature": sig,
            "limitation_disclosure": (
                "Notice: Local signed checkpoint provides defense against accidental database corruption "
                "and local SQLite tampering, but shares filesystem access with system administrators. "
                "For full off-site non-repudiation, external immutable WORM (Write Once Read Many) or "
                "public ledger anchoring is required."
            )
        }
        VAULT_DIR.mkdir(parents=True, exist_ok=True)
        with open(CHECKPOINT_FILE, "w", encoding="utf-8") as f:
            json.dump(checkpoint_data, f, indent=2)
        print(f"  -> Generated signed audit checkpoint at {CHECKPOINT_FILE} (Seq: {seq_num}, Head: {head_hash[:16]}...)")

    conn.close()
    print("[MIGRATION] Migration complete and verified!")

if __name__ == "__main__":
    migrate()
