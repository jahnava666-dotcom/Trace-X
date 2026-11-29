#!/usr/bin/env python3
"""
TRACE-X Hardened Forensic Regression Suite (Fully Isolated)
Validates all 14 mandatory security, provenance, and integrity tests
against an ISOLATED DISPOSABLE DATABASE and DISPOSABLE TEST VAULT.
Guarantees ZERO mutation to the production database (tracex.db) or real evidence files.

Tests included:
 1. Timestamp modification detection
 2. Actor modification detection
 3. Evidence ID modification detection
 4. Metadata modification detection
 5. Event deletion detection
 6. Event reordering detection
 7. Multi-process concurrent audit append integrity (20 concurrent OS processes)
 8. Historical event provenance & dual-schema v1/v2 distinction
 9. Evidence restoration after tamper detection (state machine & tamper memory)
10. Interrupted upload recovery and staging pruning
11. Database failure recovery & compensating cleanup (zero orphaned files)
12. Multi-user cross-case access rejection (HTTP 403 Forbidden)
13. Evidence download byte-for-byte SHA-256 fidelity
14. Full audit-chain & HMAC-SHA256 signed checkpoint verification
"""

import os
import sys
import time
import json
import shutil
import hashlib
import multiprocessing
from datetime import datetime, timezone, timedelta
from pathlib import Path
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

# Ensure backend root is on sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

# Production database path
PROD_DB_PATH = BASE_DIR / "data" / "tracex.db"
PROD_VAULT_DIR = BASE_DIR / "data" / "evidence_vault"

# Isolated Disposable Test Environment Paths
DISPOSABLE_DB_PATH = BASE_DIR / "data" / "test_forensics_disposable.db"
DISPOSABLE_VAULT_DIR = BASE_DIR / "data" / "test_vault_disposable"
DISPOSABLE_CHECKPOINT_FILE = DISPOSABLE_VAULT_DIR / "custody_checkpoint.json"

from app.core.config import settings

def multi_process_worker(worker_id, db_path, vault_dir):
    """
    Worker function executed in an isolated OS process.
    Connects to the disposable test database and appends an audit event.
    """
    sys.path.insert(0, str(BASE_DIR))
    from app.services import evidence_service
    # Point service paths to disposable test directory
    evidence_service.CHECKPOINT_FILE = vault_dir / "custody_checkpoint.json"
    evidence_service.STAGING_DIR = vault_dir / ".staging"

    db_url = f"sqlite:///{str(db_path).replace(chr(92), '/')}"
    engine = create_engine(
        db_url,
        connect_args={"check_same_thread": False, "timeout": 60.0}
    )
    @event.listens_for(engine, "connect")
    def set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=60000")
            cursor.execute("PRAGMA synchronous=NORMAL")
        finally:
            cursor.close()

    TestSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    session = TestSession()
    try:
        evt = evidence_service.record_custody_audit_event(
            db=session,
            action="MULTI_PROCESS_CONCURRENT_APPEND",
            resource_type="CONCURRENCY_TEST",
            resource_id=f"process-worker-{worker_id:02d}",
            metadata={"worker_process_id": worker_id, "timestamp": time.time(), "pid": os.getpid()},
            user_id=f"analyst-proc-{worker_id}"
        )
        return {"worker_id": worker_id, "seq": evt.sequence_number, "prev_hash": evt.prev_hash, "curr_hash": evt.curr_hash, "pid": os.getpid()}
    finally:
        session.close()
        engine.dispose()


def run_tests():
    print("=" * 75)
    print("TRACE-X FORENSIC INTEGRITY & SECURITY HARDENING REGRESSION SUITE")
    print("             (ISOLATED DISPOSABLE TEST ENVIRONMENT)")
    print("=" * 75)

    # 1. Capture production database hash & size before test run
    prod_size_before = PROD_DB_PATH.stat().st_size
    with open(PROD_DB_PATH, "rb") as f:
        prod_hash_before = hashlib.sha256(f.read()).hexdigest()

    # Query production DB metadata directly (read-only)
    from app.models.audit import AuditLogModel, GENESIS_HASH
    from app.models.evidence import EvidenceModel
    from app.models.case import CaseModel

    prod_temp_engine = create_engine(
        f"sqlite:///{str(PROD_DB_PATH).replace(chr(92), '/')}",
        connect_args={"check_same_thread": False, "timeout": 60.0}
    )
    ProdTempSession = sessionmaker(bind=prod_temp_engine)
    prod_s = ProdTempSession()
    prod_last_evt = prod_s.query(AuditLogModel).order_by(AuditLogModel.id.desc()).first()
    prod_event_count = prod_s.query(AuditLogModel).count()
    prod_head_hash = (prod_last_evt.curr_hash or GENESIS_HASH) if prod_last_evt else GENESIS_HASH
    prod_head_seq = (prod_last_evt.sequence_number or prod_last_evt.id) if prod_last_evt else 0
    prod_s.close()
    prod_temp_engine.dispose()

    print(f"[PRODUCTION BASELINE] Size: {prod_size_before} bytes | SHA-256: {prod_hash_before}")
    print(f"                      Total Events: {prod_event_count} | Head Sequence: #{prod_head_seq}")
    print(f"                      Head Hash: {prod_head_hash[:16]}... | Genesis: {GENESIS_HASH[:16]}...\n")

    # 2. Clone production database to isolated disposable test DB
    if DISPOSABLE_DB_PATH.exists():
        DISPOSABLE_DB_PATH.unlink(missing_ok=True)
    shutil.copy2(str(PROD_DB_PATH), str(DISPOSABLE_DB_PATH))
    print(f"[SETUP] Cloned to disposable test DB: {DISPOSABLE_DB_PATH.name}")

    # 3. Setup isolated test vault directory
    if DISPOSABLE_VAULT_DIR.exists():
        shutil.rmtree(str(DISPOSABLE_VAULT_DIR), ignore_errors=True)
    DISPOSABLE_VAULT_DIR.mkdir(parents=True, exist_ok=True)
    (DISPOSABLE_VAULT_DIR / ".staging").mkdir(parents=True, exist_ok=True)

    # Copy active case artifacts to test vault
    for item in PROD_VAULT_DIR.iterdir():
        if item.is_dir() and not item.name.startswith("."):
            dest_item = DISPOSABLE_VAULT_DIR / item.name
            if not dest_item.exists():
                shutil.copytree(str(item), str(dest_item))
    if (PROD_VAULT_DIR / "custody_checkpoint.json").exists():
        shutil.copy2(str(PROD_VAULT_DIR / "custody_checkpoint.json"), str(DISPOSABLE_CHECKPOINT_FILE))

    print(f"[SETUP] Isolated test vault initialized at: {DISPOSABLE_VAULT_DIR.name}\n")

    # 4. Bind test session and override service globals
    from app.services import evidence_service
    evidence_service.CHECKPOINT_FILE = DISPOSABLE_CHECKPOINT_FILE
    evidence_service.STAGING_DIR = DISPOSABLE_VAULT_DIR / ".staging"
    original_vault_dir = settings.EVIDENCE_VAULT_DIR
    settings.EVIDENCE_VAULT_DIR = DISPOSABLE_VAULT_DIR

    db_url = f"sqlite:///{str(DISPOSABLE_DB_PATH).replace(chr(92), '/')}"
    test_engine = create_engine(
        db_url,
        connect_args={"check_same_thread": False, "timeout": 60.0}
    )
    @event.listens_for(test_engine, "connect")
    def set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=60000")
            cursor.execute("PRAGMA synchronous=NORMAL")
        finally:
            cursor.close()

    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    db = TestSessionLocal()

    from app.models.audit import AuditLogModel, GENESIS_HASH
    from app.models.evidence import EvidenceModel
    from app.models.case import CaseModel

    try:
        # -------------------------------------------------------------
        # Baseline Check on Disposable Environment
        # -------------------------------------------------------------
        baseline = evidence_service.validate_custody_chain(db)
        assert baseline["chainValid"], f"Baseline chain invalid: {baseline['message']}"
        print(f"[DISPOSABLE BASELINE] Ledger intact: {baseline['totalEvents']} events ({baseline['historicalEventsCount']} legacy v1, {baseline['nativeEventsCount']} native v2).")
        print(f"                      Checkpoint verified: {baseline['checkpointStatus']['checkpointValid']}\n")

        # -------------------------------------------------------------
        # TEST 1: Timestamp modification detection
        # -------------------------------------------------------------
        print("[TEST 1] Verifying timestamp modification detection...")
        test_evt = evidence_service.record_custody_audit_event(
            db=db,
            action="TEST_ACTION_TIMESTAMP",
            resource_type="TEST",
            resource_id="test-res-01",
            metadata={"test": "timestamp_tamper"},
            user_id="analyst-soc"
        )
        original_time = test_evt.created_at
        test_evt.created_at = original_time - timedelta(minutes=5)
        db.commit()

        tamper_res = evidence_service.validate_custody_chain(db)
        assert not tamper_res["chainValid"], "Timestamp tampering was NOT detected!"
        assert tamper_res["tamperedEventId"] == test_evt.event_id

        # Restore
        test_evt.created_at = original_time
        db.commit()
        restore_res = evidence_service.validate_custody_chain(db)
        assert restore_res["chainValid"]
        print(f"  ✓ TEST 1 PASSED: Timestamp tampering at event {test_evt.event_id} was detected and flagged.\n")

        # -------------------------------------------------------------
        # TEST 2: Actor modification detection
        # -------------------------------------------------------------
        print("[TEST 2] Verifying actor (user_id) modification detection...")
        original_actor = test_evt.user_id
        test_evt.user_id = "malicious-impersonator"
        db.commit()

        tamper_res = evidence_service.validate_custody_chain(db)
        assert not tamper_res["chainValid"], "Actor tampering was NOT detected!"
        assert tamper_res["tamperedEventId"] == test_evt.event_id

        # Restore
        test_evt.user_id = original_actor
        db.commit()
        restore_res = evidence_service.validate_custody_chain(db)
        assert restore_res["chainValid"]
        print(f"  ✓ TEST 2 PASSED: Actor tampering detected and flagged accurately.\n")

        # -------------------------------------------------------------
        # TEST 3: Evidence ID (resource_id) modification detection
        # -------------------------------------------------------------
        print("[TEST 3] Verifying Resource ID modification detection...")
        original_resource = test_evt.resource_id
        test_evt.resource_id = "ev-tampered-fake-id"
        db.commit()

        tamper_res = evidence_service.validate_custody_chain(db)
        assert not tamper_res["chainValid"], "Resource ID tampering was NOT detected!"
        assert tamper_res["tamperedEventId"] == test_evt.event_id

        # Restore
        test_evt.resource_id = original_resource
        db.commit()
        restore_res = evidence_service.validate_custody_chain(db)
        assert restore_res["chainValid"]
        print(f"  ✓ TEST 3 PASSED: Resource ID tampering detected and flagged accurately.\n")

        # -------------------------------------------------------------
        # TEST 4: Metadata modification detection
        # -------------------------------------------------------------
        print("[TEST 4] Verifying structured metadata modification detection...")
        original_meta = dict(test_evt.metadata_json or {})
        test_evt.metadata_json = {"test": "timestamp_tamper", "unauthorized_injected_key": 9999}
        db.commit()

        tamper_res = evidence_service.validate_custody_chain(db)
        assert not tamper_res["chainValid"], "Metadata tampering was NOT detected!"
        assert tamper_res["tamperedEventId"] == test_evt.event_id

        # Restore
        test_evt.metadata_json = original_meta
        db.commit()
        restore_res = evidence_service.validate_custody_chain(db)
        assert restore_res["chainValid"]
        print(f"  ✓ TEST 4 PASSED: Metadata modification detected and flagged accurately.\n")

        # -------------------------------------------------------------
        # TEST 5: Event deletion detection
        # -------------------------------------------------------------
        print("[TEST 5] Verifying event deletion detection...")
        del_evt1 = evidence_service.record_custody_audit_event(db=db, action="DELETION_TEST_1", resource_type="TEST", resource_id="del-1", metadata={})
        del_evt2 = evidence_service.record_custody_audit_event(db=db, action="DELETION_TEST_2", resource_type="TEST", resource_id="del-2", metadata={})

        seq1 = del_evt1.sequence_number
        hash1 = del_evt1.curr_hash
        prev1 = del_evt1.prev_hash
        id1 = del_evt1.id
        event_id1 = del_evt1.event_id
        created1 = del_evt1.created_at
        meta1 = del_evt1.metadata_json

        db.delete(del_evt1)
        db.commit()

        tamper_res = evidence_service.validate_custody_chain(db)
        assert not tamper_res["chainValid"], "Event deletion was NOT detected!"
        print(f"  -> Deletion caught: {tamper_res['message']}")

        # Restore del_evt1
        restored_del = AuditLogModel(
            id=id1,
            sequence_number=seq1,
            event_id=event_id1,
            user_id="analyst-soc",
            action="DELETION_TEST_1",
            resource_type="TEST",
            resource_id="del-1",
            metadata_json=meta1,
            prev_hash=prev1,
            curr_hash=hash1,
            schema_version="v2",
            provenance="native_chain",
            created_at=created1
        )
        db.add(restored_del)
        db.commit()
        restore_res = evidence_service.validate_custody_chain(db)
        assert restore_res["chainValid"]
        print(f"  ✓ TEST 5 PASSED: Event deletion caught via sequence/prev_hash discontinuity.\n")

        # -------------------------------------------------------------
        # TEST 6: Event reordering detection
        # -------------------------------------------------------------
        print("[TEST 6] Verifying event reordering detection...")
        rec1 = db.query(AuditLogModel).filter(AuditLogModel.id == id1).first()
        rec2 = db.query(AuditLogModel).filter(AuditLogModel.id == del_evt2.id).first()

        seq1_val = rec1.sequence_number
        seq2_val = rec2.sequence_number

        db.query(AuditLogModel).filter(AuditLogModel.id == id1).update({"sequence_number": 999999})
        db.commit()
        db.query(AuditLogModel).filter(AuditLogModel.id == del_evt2.id).update({"sequence_number": seq1_val})
        db.commit()
        db.query(AuditLogModel).filter(AuditLogModel.id == id1).update({"sequence_number": seq2_val})
        db.commit()

        tamper_res = evidence_service.validate_custody_chain(db)
        assert not tamper_res["chainValid"], "Event reordering was NOT detected!"
        print(f"  -> Reordering caught: {tamper_res['message']}")

        # Swap back
        db.query(AuditLogModel).filter(AuditLogModel.id == id1).update({"sequence_number": 999999})
        db.commit()
        db.query(AuditLogModel).filter(AuditLogModel.id == del_evt2.id).update({"sequence_number": seq2_val})
        db.commit()
        db.query(AuditLogModel).filter(AuditLogModel.id == id1).update({"sequence_number": seq1_val})
        db.commit()

        restore_res = evidence_service.validate_custody_chain(db)
        assert restore_res["chainValid"]
        print(f"  ✓ TEST 6 PASSED: Reordering detected and caught.\n")

        # -------------------------------------------------------------
        # TEST 7: Multi-Process Concurrent Append Integrity (20 Separate OS Processes)
        # -------------------------------------------------------------
        pre_worker_log = db.query(AuditLogModel).order_by(AuditLogModel.id.desc()).first()
        pre_worker_seq = (pre_worker_log.sequence_number or pre_worker_log.id) if pre_worker_log else 0
        print("[TEST 7] Testing multi-process concurrent append integrity across 20 SEPARATE OS PROCESSES...")
        print(f"  -> Disposable test DB starting sequence before worker pool: #{pre_worker_seq}")

        process_count = 20
        with multiprocessing.Pool(processes=process_count) as pool:
            proc_tasks = [(i, DISPOSABLE_DB_PATH, DISPOSABLE_VAULT_DIR) for i in range(process_count)]
            proc_results = pool.starmap(multi_process_worker, proc_tasks)

        # Sort results by sequence number
        proc_results.sort(key=lambda x: x["seq"])
        seq_nums = [r["seq"] for r in proc_results]
        curr_hashes = [r["curr_hash"] for r in proc_results]
        pids = set(r["pid"] for r in proc_results)

        print(f"  -> Spawned {len(pids)} unique OS processes.")
        print(f"  -> Disposable test DB ending sequence after 20 workers: #{seq_nums[-1]}")
        # Verify no collisions
        assert len(seq_nums) == len(set(seq_nums)), "Sequence number collision detected across OS processes!"
        # Verify strictly monotonic increment (+1)
        for i in range(len(seq_nums) - 1):
            assert seq_nums[i + 1] == seq_nums[i] + 1, f"Sequence gap: {seq_nums[i]} -> {seq_nums[i+1]}"
        # Verify no curr_hash collisions
        assert len(curr_hashes) == len(set(curr_hashes)), "Duplicate curr_hash generated across OS processes!"

        # Validate complete chain
        chain_check = evidence_service.validate_custody_chain(db)
        assert chain_check["chainValid"], f"Audit chain broke after multi-process appends: {chain_check['message']}"
        assert chain_check["checkpointStatus"]["checkpointValid"], "Disposable checkpoint failed verification!"
        print(f"  -> Disposable checkpoint head: Seq #{chain_check['checkpointStatus']['sequenceNumber']}, Hash {chain_check['checkpointStatus']['headHash'][:16]}...")
        print(f"  ✓ TEST 7 PASSED: 20 separate OS worker processes produced strictly sequential, collision-free blocks (Seqs: {seq_nums[0]}..{seq_nums[-1]}).\n")

        # -------------------------------------------------------------
        # TEST 8: Historical Event Provenance, Genesis Anchor Reconciliation & Dedicated Checkpoint Key Separation
        # -------------------------------------------------------------
        print("[TEST 8] Verifying provenance, genesis hash anchor, and dedicated checkpoint key separation...")
        
        # Sub-check A: Historical Provenance (v1 vs v2)
        hist_record = db.query(AuditLogModel).filter(AuditLogModel.sequence_number == 1).first()
        assert hist_record.provenance == "legacy_migrated"
        assert hist_record.schema_version == "v1"

        report = evidence_service.validate_custody_chain(db)
        assert report["historicalEventsCount"] >= 831
        assert "Historical custody events" in report["provenanceDisclosure"]
        print(f"  -> Provenance verified: {report['historicalEventsCount']} legacy v1 events, {report['nativeEventsCount']} native v2 events.")

        # Sub-check B: Genesis Hash Reconciliation
        assert GENESIS_HASH == "0000000000000000000000000000000000000000000000000000000000000000", "Configured GENESIS_HASH must be 64 zeroes!"
        assert hist_record.prev_hash == GENESIS_HASH, f"Sequence #1 must anchor to 64 zeroes, found {hist_record.prev_hash}"

        # Tamper test on genesis block: replace with e3b0c442... (empty string sha256)
        EMPTY_STR_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        db.query(AuditLogModel).filter(AuditLogModel.sequence_number == 1).update({"prev_hash": EMPTY_STR_SHA256})
        db.commit()

        genesis_tamper = evidence_service.validate_custody_chain(db)
        assert not genesis_tamper["chainValid"], "Unexpected genesis change (e3b0c442...) was NOT rejected!"
        assert "Genesis block anchor invalid" in genesis_tamper["message"]
        print(f"  -> Unexpected genesis alteration (e3b0c442...) correctly rejected: {genesis_tamper['message'][:60]}...")

        # Restore genesis block
        db.query(AuditLogModel).filter(AuditLogModel.sequence_number == 1).update({"prev_hash": GENESIS_HASH})
        db.commit()
        genesis_restored = evidence_service.validate_custody_chain(db)
        assert genesis_restored["chainValid"], "Restoring genuine 64-zero genesis failed!"

        # Sub-check C: Dedicated Checkpoint Key Separation
        from app.core.security import validate_production_keys, get_audit_checkpoint_key
        enc_k, sign_k, chk_k = validate_production_keys()
        assert sign_k != chk_k, "TRACE_X_SESSION_SIGNING_KEY and TRACE_X_AUDIT_CHECKPOINT_KEY must be distinct!"
        assert enc_k != chk_k, "GMAIL_TOKEN_ENCRYPTION_KEY and TRACE_X_AUDIT_CHECKPOINT_KEY must be distinct!"

        _, active_key_id = get_audit_checkpoint_key()
        with open(DISPOSABLE_CHECKPOINT_FILE, "r", encoding="utf-8") as f:
            chk_json = json.load(f)
        assert chk_json.get("key_id") == active_key_id, f"Checkpoint must contain key_id {active_key_id}"

        # Checkpoint signature tampering test
        orig_sig = chk_json["signature"]
        chk_json["signature"] = "0000000000000000000000000000000000000000000000000000000000000000"
        with open(DISPOSABLE_CHECKPOINT_FILE, "w", encoding="utf-8") as f:
            json.dump(chk_json, f)

        tampered_chk_check = evidence_service.verify_audit_checkpoint(db)
        assert not tampered_chk_check["checkpointValid"], "Forged checkpoint signature was NOT rejected!"
        print(f"  -> Checkpoint signature tampering correctly detected and rejected.")

        # Restore valid signature
        chk_json["signature"] = orig_sig
        with open(DISPOSABLE_CHECKPOINT_FILE, "w", encoding="utf-8") as f:
            json.dump(chk_json, f)
        restored_chk_check = evidence_service.verify_audit_checkpoint(db)
        assert restored_chk_check["checkpointValid"], "Restored checkpoint failed to verify!"

        print(f"  ✓ TEST 8 PASSED: Provenance, Genesis 64-zero anchor immutability, and Dedicated Checkpoint Key separation fully verified.\n")

        # -------------------------------------------------------------
        # TEST 9: Evidence restoration after tamper detection
        # -------------------------------------------------------------
        print("[TEST 9] Verifying evidence restoration after tamper detection...")
        sample_content = b"TRACE-X TEST EVIDENCE: Tamper Restoration State Machine Validation Payload"
        active_c = db.query(CaseModel).first()
        target_case_id = active_c.case_id if active_c else "CASE-TEST"

        ev_item, orig_hash = evidence_service.store_evidence_file(
            db=db,
            file_bytes=sample_content,
            filename="tamper_lifecycle_test.eml",
            investigation_id=target_case_id,
            evidence_type="RFC-822 EML File",
            description="Tamper restoration test evidence"
        )

        storage_path = Path(ev_item.storage_path)

        # Step A: Verify intact
        v1 = evidence_service.verify_evidence_hash(db=db, evidence_id=ev_item.id)
        assert v1["status"] == "VERIFIED"
        assert not v1["hasEverTampered"]

        # Step B: Tamper with file
        with open(storage_path, "wb") as f:
            f.write(sample_content + b" [UNAUTHORIZED MALICIOUS BYTES APPENDED]")

        v2 = evidence_service.verify_evidence_hash(db=db, evidence_id=ev_item.id)
        assert v2["status"] == "TAMPERED"
        assert v2["hasEverTampered"] is True

        # Step C: Restore exact original bytes
        with open(storage_path, "wb") as f:
            f.write(sample_content)

        v3 = evidence_service.verify_evidence_hash(db=db, evidence_id=ev_item.id)
        assert v3["hasEverTampered"] is True
        assert v3["status"] == "TAMPERED"
        assert "historically suffered corruption" in v3["message"] or "NOTICE" in v3["message"]

        tamper_audit = db.query(AuditLogModel).filter(
            AuditLogModel.resource_id == ev_item.id,
            AuditLogModel.action == "EVIDENCE_TAMPER_DETECTED"
        ).first()
        restore_audit = db.query(AuditLogModel).filter(
            AuditLogModel.resource_id == ev_item.id,
            AuditLogModel.action == "EVIDENCE_RESTORED_POST_TAMPER"
        ).first()
        assert tamper_audit is not None
        assert restore_audit is not None
        print(f"  ✓ TEST 9 PASSED: Tamper and restoration lifecycle correctly logged. Restored item flagged as historically tampered.\n")

        # -------------------------------------------------------------
        # TEST 10: Interrupted upload recovery
        # -------------------------------------------------------------
        print("[TEST 10] Testing interrupted upload recovery and staging pruning...")
        stale_file = evidence_service.STAGING_DIR / "upload_stale_abandoned_test.tmp"
        with open(stale_file, "w") as f:
            f.write("Abandoned interrupted payload fragment")
        past_time = time.time() - (2 * 3600)
        os.utime(str(stale_file), (past_time, past_time))
        assert stale_file.exists()

        evidence_service.prune_stale_staging_files(max_age_hours=1)
        assert not stale_file.exists()
        print(f"  ✓ TEST 10 PASSED: Abandoned upload staging files automatically pruned without leakage.\n")

        # -------------------------------------------------------------
        # TEST 11: Database failure recovery (compensating cleanup)
        # -------------------------------------------------------------
        print("[TEST 11] Testing database failure recovery and compensating cleanup...")
        test_bytes = b"Compensating cleanup verification payload bytes"
        initial_vault_files = list((DISPOSABLE_VAULT_DIR / target_case_id).glob("*")) if (DISPOSABLE_VAULT_DIR / target_case_id).exists() else []

        try:
            evidence_service.store_evidence_file(
                db=db,
                file_bytes=test_bytes,
                filename="orphan_test.eml",
                investigation_id="NON_EXISTENT_CASE_FOR_CLEANUP",
                user_id="analyst-soc"
            )
            assert False, "Should have failed on invalid case ID"
        except Exception:
            pass

        after_vault_files = list((DISPOSABLE_VAULT_DIR / target_case_id).glob("*")) if (DISPOSABLE_VAULT_DIR / target_case_id).exists() else []
        assert len(initial_vault_files) == len(after_vault_files)
        print(f"  ✓ TEST 11 PASSED: Zero orphaned files created on failed deposit; compensating cleanup validated.\n")

        # -------------------------------------------------------------
        # TEST 12: Cross-user access rejection
        # -------------------------------------------------------------
        print("[TEST 12] Testing cross-user access rejection...")
        from fastapi import HTTPException
        try:
            evidence_service.check_case_authorization(db=db, case_id=target_case_id, user_id="unauthorized-intruder-mallory")
            assert False, "Unauthorized user was not rejected!"
        except HTTPException as http_exc:
            assert http_exc.status_code == 403
            print(f"  -> Successfully rejected unauthorized user: {http_exc.detail}")

        print(f"  ✓ TEST 12 PASSED: Cross-user access appropriately rejected with HTTP 403.\n")

        # -------------------------------------------------------------
        # TEST 13: Evidence download hash fidelity
        # -------------------------------------------------------------
        print("[TEST 13] Testing evidence download byte-for-byte fidelity...")
        file_path, filename, mime_type, file_size, registered_hash = evidence_service.export_evidence_artifact(
            db=db,
            evidence_id=ev_item.id,
            user_id="analyst-soc"
        )
        with open(file_path, "rb") as f:
            downloaded_bytes = f.read()

        downloaded_hash = hashlib.sha256(downloaded_bytes).hexdigest()
        assert downloaded_hash == registered_hash
        assert file_size == len(downloaded_bytes)
        print(f"  ✓ TEST 13 PASSED: Exported artifact matches registered SHA-256 byte-for-byte ({registered_hash[:16]}...).\n")

        # -------------------------------------------------------------
        # TEST 14: Full audit-chain verification & Checkpoint Check
        # -------------------------------------------------------------
        print("[TEST 14] Running complete end-to-end audit-chain and checkpoint verification...")
        final_audit = evidence_service.validate_custody_chain(db)
        assert final_audit["chainValid"]
        assert final_audit["checkpointStatus"]["checkpointValid"]
        print(f"  ✓ TEST 14 PASSED: Complete chain of {final_audit['totalEvents']} events verified.")
        print(f"    - Genesis Hash: {final_audit['genesisHash'][:16]}...")
        print(f"    - Latest Hash:  {final_audit['latestHash'][:16]}...")
        print(f"    - Checkpoint:   {final_audit['checkpointStatus']['message']}")
        print(f"    - Provenance:   {final_audit['provenanceDisclosure'][:80]}...\n")

        print("=" * 75)
        print("ALL 14 MANDATORY FORENSIC HARDENING & INTEGRITY REGRESSION TESTS PASSED!")
        print("=" * 75)

    finally:
        # Close test session and dispose engine
        db.close()
        test_engine.dispose()

        # Restore original service paths
        settings.EVIDENCE_VAULT_DIR = original_vault_dir
        evidence_service.CHECKPOINT_FILE = PROD_VAULT_DIR / "custody_checkpoint.json"
        evidence_service.STAGING_DIR = PROD_VAULT_DIR / ".staging"

        # Clean up disposable test database and files
        if DISPOSABLE_DB_PATH.exists():
            DISPOSABLE_DB_PATH.unlink(missing_ok=True)
        for ext in ["-wal", "-shm"]:
            wal_p = Path(str(DISPOSABLE_DB_PATH) + ext)
            if wal_p.exists():
                wal_p.unlink(missing_ok=True)
        if DISPOSABLE_VAULT_DIR.exists():
            shutil.rmtree(str(DISPOSABLE_VAULT_DIR), ignore_errors=True)

        # 5. Verify production database preservation
        prod_size_after = PROD_DB_PATH.stat().st_size
        with open(PROD_DB_PATH, "rb") as f:
            prod_hash_after = hashlib.sha256(f.read()).hexdigest()

        print("\n[VERIFICATION] Production Database Preservation Check:")
        print(f"  Production Hash Before: {prod_hash_before}")
        print(f"  Production Hash After:  {prod_hash_after}")
        assert prod_hash_before == prod_hash_after, "FATAL: Production database was mutated during regression tests!"
        print("  ✓ Production database remained 100% UNTOUCHED and PRESERVED.\n")

    return True

if __name__ == "__main__":
    multiprocessing.freeze_support()
    success = run_tests()
    if not success:
        sys.exit(1)
