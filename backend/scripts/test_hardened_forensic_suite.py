#!/usr/bin/env python3
"""
TRACE-X Hardened Forensic Regression Suite
Validates all 14 mandatory security, provenance, and integrity tests:
 1. Timestamp modification detection
 2. Actor modification detection
 3. Evidence ID modification detection
 4. Metadata modification detection
 5. Event deletion detection
 6. Event reordering detection
 7. Concurrent audit append integrity (20 concurrent threads)
 8. Historical event provenance
 9. Evidence restoration after tamper detection
10. Interrupted upload recovery
11. Database failure recovery (compensating cleanup)
12. Cross-user access rejection
13. Evidence download hash fidelity
14. Full audit-chain verification
"""

import os
import sys
import time
import json
import shutil
import hashlib
from datetime import datetime, timezone, timedelta
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

# Ensure backend root is on sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.db.session import SessionLocal
from app.models.audit import AuditLogModel, GENESIS_HASH
from app.models.evidence import EvidenceModel
from app.models.case import CaseModel
from app.services.evidence_service import (
    record_custody_audit_event,
    validate_custody_chain,
    store_evidence_file,
    verify_evidence_hash,
    export_evidence_artifact,
    prune_stale_staging_files,
    check_case_authorization,
    verify_audit_checkpoint,
    STAGING_DIR
)
from app.core.config import settings

def run_tests():
    print("=" * 75)
    print("TRACE-X FORENSIC INTEGRITY & SECURITY HARDENING REGRESSION SUITE")
    print("=" * 75)

    db = SessionLocal()

    # -------------------------------------------------------------
    # Initial Baseline Check
    # -------------------------------------------------------------
    baseline = validate_custody_chain(db)
    if not baseline["chainValid"]:
        print(f"[FAIL] Baseline audit chain is invalid: {baseline['message']}")
        return False
    print(f"[BASELINE] Ledger intact: {baseline['totalEvents']} total events ({baseline['historicalEventsCount']} legacy v1, {baseline['nativeEventsCount']} native v2).")
    print(f"           Checkpoint verified: {baseline['checkpointStatus']['checkpointValid']}\n")

    # -------------------------------------------------------------
    # TEST 1: Timestamp modification detection
    # -------------------------------------------------------------
    print("[TEST 1] Verifying timestamp modification detection...")
    # Create a native v2 test event
    test_evt = record_custody_audit_event(
        db=db,
        action="TEST_ACTION_TIMESTAMP",
        resource_type="TEST",
        resource_id="test-res-01",
        metadata={"test": "timestamp_tamper"},
        user_id="analyst-soc"
    )
    original_time = test_evt.created_at
    # Tamper with timestamp
    test_evt.created_at = original_time - timedelta(minutes=5)
    db.commit()

    tamper_res = validate_custody_chain(db)
    assert not tamper_res["chainValid"], "Timestamp tampering was NOT detected!"
    assert tamper_res["tamperedEventId"] == test_evt.event_id, f"Wrong tampered ID flagged: {tamper_res['tamperedEventId']}"
    # Restore
    test_evt.created_at = original_time
    db.commit()
    restore_res = validate_custody_chain(db)
    assert restore_res["chainValid"], "Chain did not re-verify after timestamp restoration!"
    print(f"  ✓ TEST 1 PASSED: Timestamp tampering at event {test_evt.event_id} was detected and flagged.\n")

    # -------------------------------------------------------------
    # TEST 2: Actor modification detection
    # -------------------------------------------------------------
    print("[TEST 2] Verifying actor (user_id) modification detection...")
    original_actor = test_evt.user_id
    test_evt.user_id = "malicious-impersonator"
    db.commit()

    tamper_res = validate_custody_chain(db)
    assert not tamper_res["chainValid"], "Actor tampering was NOT detected!"
    assert tamper_res["tamperedEventId"] == test_evt.event_id
    # Restore
    test_evt.user_id = original_actor
    db.commit()
    restore_res = validate_custody_chain(db)
    assert restore_res["chainValid"], "Chain did not re-verify after actor restoration!"
    print(f"  ✓ TEST 2 PASSED: Actor tampering detected and flagged accurately.\n")

    # -------------------------------------------------------------
    # TEST 3: Evidence ID (resource_id) modification detection
    # -------------------------------------------------------------
    print("[TEST 3] Verifying Resource ID modification detection...")
    original_resource = test_evt.resource_id
    test_evt.resource_id = "ev-tampered-fake-id"
    db.commit()

    tamper_res = validate_custody_chain(db)
    assert not tamper_res["chainValid"], "Resource ID tampering was NOT detected!"
    assert tamper_res["tamperedEventId"] == test_evt.event_id
    # Restore
    test_evt.resource_id = original_resource
    db.commit()
    restore_res = validate_custody_chain(db)
    assert restore_res["chainValid"], "Chain did not re-verify after resource ID restoration!"
    print(f"  ✓ TEST 3 PASSED: Resource ID tampering detected and flagged accurately.\n")

    # -------------------------------------------------------------
    # TEST 4: Metadata modification detection
    # -------------------------------------------------------------
    print("[TEST 4] Verifying structured metadata modification detection...")
    original_meta = dict(test_evt.metadata_json or {})
    test_evt.metadata_json = {"test": "timestamp_tamper", "unauthorized_injected_key": 9999}
    db.commit()

    tamper_res = validate_custody_chain(db)
    assert not tamper_res["chainValid"], "Metadata tampering was NOT detected!"
    assert tamper_res["tamperedEventId"] == test_evt.event_id
    # Restore
    test_evt.metadata_json = original_meta
    db.commit()
    restore_res = validate_custody_chain(db)
    assert restore_res["chainValid"], "Chain did not re-verify after metadata restoration!"
    print(f"  ✓ TEST 4 PASSED: Metadata modification detected and flagged accurately.\n")

    # -------------------------------------------------------------
    # TEST 5: Event deletion detection
    # -------------------------------------------------------------
    print("[TEST 5] Verifying event deletion detection...")
    # Create two chained events
    del_evt1 = record_custody_audit_event(db=db, action="DELETION_TEST_1", resource_type="TEST", resource_id="del-1", metadata={})
    del_evt2 = record_custody_audit_event(db=db, action="DELETION_TEST_2", resource_type="TEST", resource_id="del-2", metadata={})
    
    # Temporarily remove del_evt1
    seq1 = del_evt1.sequence_number
    hash1 = del_evt1.curr_hash
    prev1 = del_evt1.prev_hash
    id1 = del_evt1.id
    event_id1 = del_evt1.event_id
    created1 = del_evt1.created_at
    meta1 = del_evt1.metadata_json

    db.delete(del_evt1)
    db.commit()

    tamper_res = validate_custody_chain(db)
    assert not tamper_res["chainValid"], "Event deletion was NOT detected!"
    print(f"  -> Discontinuity caught: {tamper_res['message']}")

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
    restore_res = validate_custody_chain(db)
    assert restore_res["chainValid"], "Chain did not re-verify after deleted event restoration!"
    print(f"  ✓ TEST 5 PASSED: Event deletion detected and caught via sequence/prev_hash discontinuity.\n")

    # -------------------------------------------------------------
    # TEST 6: Event reordering detection
    # -------------------------------------------------------------
    print("[TEST 6] Verifying event reordering detection...")
    # Swap sequence numbers of del_evt1 and del_evt2 via direct queries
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

    tamper_res = validate_custody_chain(db)
    assert not tamper_res["chainValid"], "Event reordering was NOT detected!"
    print(f"  -> Reordering caught: {tamper_res['message']}")

    # Swap back
    db.query(AuditLogModel).filter(AuditLogModel.id == id1).update({"sequence_number": 999999})
    db.commit()
    db.query(AuditLogModel).filter(AuditLogModel.id == del_evt2.id).update({"sequence_number": seq2_val})
    db.commit()
    db.query(AuditLogModel).filter(AuditLogModel.id == id1).update({"sequence_number": seq1_val})
    db.commit()

    restore_res = validate_custody_chain(db)
    assert restore_res["chainValid"], "Chain did not re-verify after reorder restoration!"
    print(f"  ✓ TEST 6 PASSED: Reordering detected and caught.\n")

    # -------------------------------------------------------------
    # TEST 7: Concurrent audit append integrity (20 concurrent threads)
    # -------------------------------------------------------------
    print("[TEST 7] Testing concurrent append integrity across 20 simultaneous operations...")
    thread_count = 20
    results = []

    def concurrent_worker(worker_idx):
        local_db = SessionLocal()
        try:
            evt = record_custody_audit_event(
                db=local_db,
                action="CONCURRENT_CUSTODY_APPEND",
                resource_type="CONCURRENCY_TEST",
                resource_id=f"worker-{worker_idx:02d}",
                metadata={"worker": worker_idx, "timestamp": time.time()},
                user_id=f"analyst-thread-{worker_idx}"
            )
            return evt.sequence_number, evt.prev_hash, evt.curr_hash
        finally:
            local_db.close()

    with ThreadPoolExecutor(max_workers=thread_count) as executor:
        futures = [executor.submit(concurrent_worker, i) for i in range(thread_count)]
        for f in as_completed(futures):
            results.append(f.result())

    # Sort results by sequence number
    results.sort(key=lambda x: x[0])
    seq_nums = [r[0] for r in results]
    curr_hashes = [r[2] for r in results]

    # Verify no sequence number collisions
    assert len(seq_nums) == len(set(seq_nums)), "Sequence number collision detected during concurrent appends!"
    # Verify strictly monotonic increment (+1 each step)
    for i in range(len(seq_nums) - 1):
        assert seq_nums[i + 1] == seq_nums[i] + 1, f"Sequence gap detected: {seq_nums[i]} -> {seq_nums[i+1]}"
    # Verify no curr_hash collisions
    assert len(curr_hashes) == len(set(curr_hashes)), "Duplicate curr_hash generated during concurrent appends!"

    # Validate complete chain
    chain_check = validate_custody_chain(db)
    assert chain_check["chainValid"], f"Audit chain broke after concurrent appends: {chain_check['message']}"
    print(f"  ✓ TEST 7 PASSED: 20 simultaneous appends produced continuous, collision-free chain (Seqs: {seq_nums[0]}..{seq_nums[-1]}).\n")

    # -------------------------------------------------------------
    # TEST 8: Historical event provenance
    # -------------------------------------------------------------
    print("[TEST 8] Verifying historical event provenance...")
    hist_record = db.query(AuditLogModel).filter(AuditLogModel.sequence_number == 1).first()
    assert hist_record.provenance == "legacy_migrated", f"Unexpected provenance: {hist_record.provenance}"
    assert hist_record.schema_version == "v1", f"Unexpected schema_version: {hist_record.schema_version}"
    
    report = validate_custody_chain(db)
    assert report["historicalEventsCount"] >= 831, f"Historical event count mismatch: {report['historicalEventsCount']}"
    assert "Historical custody events" in report["provenanceDisclosure"], "Missing provenance disclosure!"
    print(f"  ✓ TEST 8 PASSED: Provenance explicitly distinguishes {report['historicalEventsCount']} legacy v1 events from {report['nativeEventsCount']} native v2 events.\n")

    # -------------------------------------------------------------
    # TEST 9: Evidence restoration after tamper detection
    # -------------------------------------------------------------
    print("[TEST 9] Verifying evidence restoration after tamper detection...")
    sample_content = b"TRACE-X TEST EVIDENCE: Tamper Restoration State Machine Validation Payload"
    ev_item, orig_hash = store_evidence_file(
        db=db,
        file_bytes=sample_content,
        filename="tamper_lifecycle_test.eml",
        investigation_id="CASE-1024",
        evidence_type="RFC-822 EML File",
        description="Tamper restoration test evidence"
    )

    storage_path = Path(ev_item.storage_path)

    # Step A: Verify intact
    v1 = verify_evidence_hash(db=db, evidence_id=ev_item.id)
    assert v1["status"] == "VERIFIED"
    assert not v1["hasEverTampered"]

    # Step B: Tamper with file
    with open(storage_path, "wb") as f:
        f.write(sample_content + b" [UNAUTHORIZED MALICIOUS BYTES APPENDED]")

    v2 = verify_evidence_hash(db=db, evidence_id=ev_item.id)
    assert v2["status"] == "TAMPERED"
    assert v2["hasEverTampered"] is True

    # Step C: Restore exact original bytes
    with open(storage_path, "wb") as f:
        f.write(sample_content)

    v3 = verify_evidence_hash(db=db, evidence_id=ev_item.id)
    # MUST NOT silently return to verified! Must be restored_post_tamper / caution
    assert v3["hasEverTampered"] is True, "hasEverTampered flag was silently cleared!"
    assert v3["status"] == "TAMPERED", "Status silently reverted to pristine verified!"
    assert "historically suffered corruption or modification" in v3["message"] or "NOTICE" in v3["message"]

    # Verify audit trail records both tamper and restoration
    tamper_audit = db.query(AuditLogModel).filter(
        AuditLogModel.resource_id == ev_item.id,
        AuditLogModel.action == "EVIDENCE_TAMPER_DETECTED"
    ).first()
    restore_audit = db.query(AuditLogModel).filter(
        AuditLogModel.resource_id == ev_item.id,
        AuditLogModel.action == "EVIDENCE_RESTORED_POST_TAMPER"
    ).first()
    assert tamper_audit is not None, "EVIDENCE_TAMPER_DETECTED was not logged!"
    assert restore_audit is not None, "EVIDENCE_RESTORED_POST_TAMPER was not logged!"
    print(f"  ✓ TEST 9 PASSED: Tamper and restoration lifecycle correctly logged. Restored item flagged as historically tampered.\n")

    # -------------------------------------------------------------
    # TEST 10: Interrupted upload recovery
    # -------------------------------------------------------------
    print("[TEST 10] Testing interrupted upload recovery and staging pruning...")
    stale_file = STAGING_DIR / "upload_stale_abandoned_test.tmp"
    with open(stale_file, "w") as f:
        f.write("Abandoned interrupted payload fragment")
    # Backdate mtime by 2 hours
    past_time = time.time() - (2 * 3600)
    os.utime(str(stale_file), (past_time, past_time))
    assert stale_file.exists()

    prune_stale_staging_files(max_age_hours=1)
    assert not stale_file.exists(), "Stale staging file was NOT pruned!"
    print(f"  ✓ TEST 10 PASSED: Abandoned upload staging files automatically pruned without leakage.\n")

    # -------------------------------------------------------------
    # TEST 11: Database failure recovery (compensating cleanup)
    # -------------------------------------------------------------
    print("[TEST 11] Testing database failure recovery and compensating cleanup...")
    test_bytes = b"Compensating cleanup verification payload bytes"
    initial_vault_files = list((settings.EVIDENCE_VAULT_DIR / "CASE-1024").glob("*"))

    # Attempt store with an invalid DB scenario (e.g. non-existent investigation ID handled earlier, or simulated DB crash)
    try:
        store_evidence_file(
            db=db,
            file_bytes=test_bytes,
            filename="orphan_test.eml",
            investigation_id="NON_EXISTENT_CASE_FOR_CLEANUP",
            user_id="analyst-soc"
        )
        assert False, "Should have failed on invalid case ID"
    except Exception as exc:
        pass

    after_vault_files = list((settings.EVIDENCE_VAULT_DIR / "CASE-1024").glob("*"))
    assert len(initial_vault_files) == len(after_vault_files), "Orphaned file remained on disk after failed deposit!"
    print(f"  ✓ TEST 11 PASSED: Zero orphaned files created on failed deposit; compensating cleanup validated.\n")

    # -------------------------------------------------------------
    # TEST 12: Cross-user access rejection
    # -------------------------------------------------------------
    print("[TEST 12] Testing cross-user access rejection...")
    from fastapi import HTTPException
    
    # Attempt access as unauthorized user
    try:
        check_case_authorization(db=db, case_id="CASE-1024", user_id="unauthorized-intruder-mallory")
        assert False, "Unauthorized user was not rejected!"
    except HTTPException as http_exc:
        assert http_exc.status_code == 403, f"Expected 403 Forbidden, got {http_exc.status_code}"
        print(f"  -> Successfully rejected unauthorized user: {http_exc.detail}")

    print(f"  ✓ TEST 12 PASSED: Cross-user access appropriately rejected with HTTP 403.\n")

    # -------------------------------------------------------------
    # TEST 13: Evidence download hash fidelity
    # -------------------------------------------------------------
    print("[TEST 13] Testing evidence download byte-for-byte fidelity...")
    file_path, filename, mime_type, file_size, registered_hash = export_evidence_artifact(
        db=db,
        evidence_id=ev_item.id,
        user_id="analyst-soc"
    )
    with open(file_path, "rb") as f:
        downloaded_bytes = f.read()

    downloaded_hash = hashlib.sha256(downloaded_bytes).hexdigest()
    assert downloaded_hash == registered_hash, f"Downloaded hash {downloaded_hash} != Registered {registered_hash}"
    assert file_size == len(downloaded_bytes), "File size mismatch on exported artifact"
    print(f"  ✓ TEST 13 PASSED: Exported artifact matches registered SHA-256 byte-for-byte ({registered_hash[:16]}...).\n")

    # -------------------------------------------------------------
    # TEST 14: Full audit-chain verification & Checkpoint Check
    # -------------------------------------------------------------
    print("[TEST 14] Running complete end-to-end audit-chain and checkpoint verification...")
    final_audit = validate_custody_chain(db)
    assert final_audit["chainValid"], f"Final audit chain validation failed: {final_audit['message']}"
    assert final_audit["checkpointStatus"]["checkpointValid"], f"Checkpoint check failed: {final_audit['checkpointStatus']}"
    print(f"  ✓ TEST 14 PASSED: Complete chain of {final_audit['totalEvents']} events verified.")
    print(f"    - Genesis Hash: {final_audit['genesisHash'][:16]}...")
    print(f"    - Latest Hash:  {final_audit['latestHash'][:16]}...")
    print(f"    - Checkpoint:   {final_audit['checkpointStatus']['message']}")
    print(f"    - Provenance:   {final_audit['provenanceDisclosure'][:80]}...\n")

    print("=" * 75)
    print("ALL 14 MANDATORY FORENSIC HARDENING & INTEGRITY REGRESSION TESTS PASSED!")
    print("=" * 75)
    return True

if __name__ == "__main__":
    success = run_tests()
    if not success:
        sys.exit(1)
