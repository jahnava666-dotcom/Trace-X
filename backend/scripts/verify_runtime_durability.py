import os
import sys
import hashlib
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from sqlalchemy import text
from app.core.config import settings
from app.db.session import SessionLocal, engine
from app.models.audit import AuditLogModel, GENESIS_HASH
from app.services.evidence_service import validate_custody_chain, verify_audit_checkpoint

def run_verification():
    print("=" * 70)
    print("TRACE-X SQLITE RUNTIME CONFIGURATION & DURABILITY VERIFICATION")
    print("=" * 70)

    # 1. Inspect loaded configuration
    print("\n[CHECK 1] Environment Variable & Configuration Loading:")
    env_file = BASE_DIR / ".env"
    with open(env_file, "r", encoding="utf-8") as f:
        env_content = f.read()
    has_env_sync = "SQLITE_SYNCHRONOUS=FULL" in env_content
    print(f"  .env file contains SQLITE_SYNCHRONOUS=FULL: {has_env_sync}")
    print(f"  settings.SQLITE_SYNCHRONOUS value:         {repr(settings.SQLITE_SYNCHRONOUS)}")
    assert settings.SQLITE_SYNCHRONOUS == "FULL", "settings.SQLITE_SYNCHRONOUS must be FULL!"

    # 2. Test multiple fresh connections
    print("\n[CHECK 2] Runtime PRAGMAs Across 5 Fresh Database Connections:")
    for conn_idx in range(1, 6):
        with engine.connect() as conn:
            sync_val = conn.execute(text("PRAGMA synchronous")).scalar()
            wal_val = conn.execute(text("PRAGMA journal_mode")).scalar()
            busy_val = conn.execute(text("PRAGMA busy_timeout")).scalar()
            print(f"  Connection #{conn_idx}:")
            print(f"    - PRAGMA synchronous:  {sync_val} (2 = FULL)")
            print(f"    - PRAGMA journal_mode: {wal_val}")
            print(f"    - PRAGMA busy_timeout: {busy_val} ms")
            assert sync_val == 2, f"Connection #{conn_idx} PRAGMA synchronous was {sync_val}, expected 2 (FULL)"
            assert str(wal_val).lower() == "wal", f"Connection #{conn_idx} PRAGMA journal_mode was {wal_val}, expected wal"
            assert busy_val == 60000, f"Connection #{conn_idx} PRAGMA busy_timeout was {busy_val}, expected 60000"

    # 3. Test SQLAlchemy SessionLocal instances
    print("\n[CHECK 3] Runtime PRAGMAs Across 3 Independent SessionLocal Instances:")
    for s_idx in range(1, 4):
        session = SessionLocal()
        try:
            sync_val = session.execute(text("PRAGMA synchronous")).scalar()
            wal_val = session.execute(text("PRAGMA journal_mode")).scalar()
            print(f"  SessionLocal #{s_idx}: synchronous={sync_val} (FULL), journal_mode={wal_val}")
            assert sync_val == 2, f"SessionLocal #{s_idx} PRAGMA synchronous was {sync_val}, expected 2"
        finally:
            session.close()

    # 4. Production Database Records and Integrity Check
    print("\n[CHECK 4] Production Database Records Integrity Check:")
    db = SessionLocal()
    try:
        total_events = db.query(AuditLogModel).count()
        first_evt = db.query(AuditLogModel).order_by(AuditLogModel.id.asc()).first()
        last_evt = db.query(AuditLogModel).order_by(AuditLogModel.id.desc()).first()

        print(f"  Total Audit Events in DB: {total_events}")
        assert total_events == 879, f"Expected exactly 879 events, found {total_events}"

        first_seq = first_evt.sequence_number or first_evt.id
        last_seq = last_evt.sequence_number or last_evt.id
        print(f"  First Event: Sequence #{first_seq} | ID: {first_evt.event_id}")
        print(f"               Prev Hash: {first_evt.prev_hash}")
        print(f"  Last Event:  Sequence #{last_seq} | ID: {last_evt.event_id}")
        print(f"               Curr Hash: {last_evt.curr_hash}")

        assert first_seq == 1, f"First sequence must be 1, found {first_seq}"
        assert first_evt.prev_hash == GENESIS_HASH, f"Genesis hash mismatch: {first_evt.prev_hash}"
        assert last_seq == 879, f"Last sequence must be 879, found {last_seq}"

        # 5. Custody Chain Validation
        print("\n[CHECK 5] Cryptographic Custody Chain & Checkpoint Validation:")
        chain_res = validate_custody_chain(db)
        print(f"  Custody Chain Valid:  {chain_res['chainValid']}")
        print(f"  Chain Total Events:   {chain_res['totalEvents']}")
        print(f"  Legacy v1 Events:     {chain_res['historicalEventsCount']}")
        print(f"  Native v2 Events:     {chain_res['nativeEventsCount']}")
        print(f"  Genesis Hash:         {chain_res['genesisHash']}")
        print(f"  Latest Hash:          {chain_res['latestHash']}")
        assert chain_res["chainValid"] is True, f"Custody chain broken: {chain_res['message']}"

        chk_res = verify_audit_checkpoint(db)
        print(f"\n  Checkpoint Status:")
        print(f"    - Checkpoint Valid: {chk_res['checkpointValid']}")
        print(f"    - Checkpoint Exists:{chk_res['exists']}")
        print(f"    - Sequence Number:  #{chk_res.get('sequenceNumber')}")
        print(f"    - Head Hash:        {chk_res.get('headHash')}")
        print(f"    - Key ID:           {chk_res.get('keyId')}")
        print(f"    - Key Provenance:   {chk_res.get('keyProvenance')}")
        print(f"    - Algorithm:        {chk_res.get('signatureAlgorithm')}")
        print(f"    - Message:          {chk_res.get('message')}")
        assert chk_res["checkpointValid"] is True, f"Checkpoint invalid: {chk_res['message']}"
        assert chk_res.get("sequenceNumber") == 879, f"Expected checkpoint seq 879, got {chk_res.get('sequenceNumber')}"

    finally:
        db.close()

    # 6. Physical Database File State
    prod_db_file = BASE_DIR / "data" / "tracex.db"
    db_size = prod_db_file.stat().st_size
    with open(prod_db_file, "rb") as f:
        db_sha256 = hashlib.sha256(f.read()).hexdigest()

    print("\n[CHECK 6] Physical Database File State:")
    print(f"  File Path: {prod_db_file}")
    print(f"  File Size: {db_size} bytes")
    print(f"  SHA-256:   {db_sha256}")

    print("\n" + "=" * 70)
    print("ALL RUNTIME SQLITE DURABILITY & PRAGMA CHECKS VERIFIED SUCCESSFULLY!")
    print("=" * 70)

if __name__ == "__main__":
    run_verification()
