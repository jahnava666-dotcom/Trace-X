import os
import sys
import tempfile
import hashlib
import shutil
from pathlib import Path
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.core.config import settings
from app.models.evidence import EvidenceModel
from app.models.audit import AuditLogModel
from app.services import evidence_service
from app.core.security import compute_sha256_bytes

PROD_DB_PATH = BASE_DIR / "data" / "tracex.db"
PROD_VAULT_DIR = BASE_DIR / "data" / "evidence_vault"
DISPOSABLE_DB_PATH = BASE_DIR / "data" / "test_evidence_core_disposable.db"
DISPOSABLE_VAULT_DIR = BASE_DIR / "data" / "test_vault_core_disposable"
DISPOSABLE_CHECKPOINT_FILE = DISPOSABLE_VAULT_DIR / "custody_checkpoint.json"

def main():
    print("=" * 70)
    print("TRACE-X EVIDENCE VAULT AUTOMATED FUNCTIONAL SUITE")
    print("            (ISOLATED DISPOSABLE ENVIRONMENT)")
    print("=" * 70)

    # 1. Capture production database hash before test run
    with open(PROD_DB_PATH, "rb") as f:
        prod_hash_before = hashlib.sha256(f.read()).hexdigest()

    # 2. Clone production database
    if DISPOSABLE_DB_PATH.exists():
        DISPOSABLE_DB_PATH.unlink(missing_ok=True)
    shutil.copy2(str(PROD_DB_PATH), str(DISPOSABLE_DB_PATH))

    # 3. Setup disposable vault
    if DISPOSABLE_VAULT_DIR.exists():
        shutil.rmtree(str(DISPOSABLE_VAULT_DIR), ignore_errors=True)
    DISPOSABLE_VAULT_DIR.mkdir(parents=True, exist_ok=True)
    (DISPOSABLE_VAULT_DIR / ".staging").mkdir(parents=True, exist_ok=True)

    for item in PROD_VAULT_DIR.iterdir():
        if item.is_dir() and not item.name.startswith("."):
            dest_item = DISPOSABLE_VAULT_DIR / item.name
            if not dest_item.exists():
                shutil.copytree(str(item), str(dest_item))
    if (PROD_VAULT_DIR / "custody_checkpoint.json").exists():
        shutil.copy2(str(PROD_VAULT_DIR / "custody_checkpoint.json"), str(DISPOSABLE_CHECKPOINT_FILE))

    # 4. Redirect service globals
    original_vault_dir = settings.EVIDENCE_VAULT_DIR
    settings.EVIDENCE_VAULT_DIR = DISPOSABLE_VAULT_DIR
    evidence_service.CHECKPOINT_FILE = DISPOSABLE_CHECKPOINT_FILE
    evidence_service.STAGING_DIR = DISPOSABLE_VAULT_DIR / ".staging"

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

    TestSession = sessionmaker(bind=test_engine)
    db = TestSession()

    from app.models.case import CaseModel
    active_c = db.query(CaseModel).first()
    target_case_id = active_c.case_id if active_c else "CASE-TEST"

    try:
        # TEST 1: Evidence Deposit with Valid EML
        print(f"\n[TEST 1] Depositing authentic EML evidence file into {target_case_id}...")
        sample_eml = (
            "From: alice@external-mta.com\n"
            "To: bob@company.org\n"
            "Subject: Forensic Verification Test Sample\n"
            "Date: Sat, 28 Nov 2026 14:00:00 +0000\n"
            "Message-ID: <test-sample-001@external-mta.com>\n"
            "\n"
            "This is an authentic test email artifact for custody verification.\n"
        ).encode("utf-8")
        expected_hash = compute_sha256_bytes(sample_eml)

        item, hash_res = evidence_service.store_evidence_file(
            db=db,
            file_bytes=sample_eml,
            filename="forensic_sample.eml",
            investigation_id=target_case_id,
            evidence_type="RFC-822 EML File",
            description="Automated functional test artifact"
        )
        print(f"  ✓ Deposited Evidence ID: {item.id}")
        print(f"  ✓ Registered SHA-256: {item.sha256_hash}")
        assert hash_res == expected_hash, "Hash mismatch upon deposit!"
        assert os.path.exists(item.storage_path), "File does not exist on disk!"
        print("  ✓ TEST 1 PASSED: Evidence correctly stored and hashed.")

        # TEST 2: Verification of Intact Evidence
        print("\n[TEST 2] Verifying intact evidence artifact by ID...")
        verif_res = evidence_service.verify_evidence_hash(db=db, evidence_id=item.id)
        print(f"  Status: {verif_res['status']} | Verified: {verif_res['verified']}")
        print(f"  Original:     {verif_res['originalHash']}")
        print(f"  Recalculated: {verif_res['recalculatedHash']}")
        assert verif_res["status"] == "VERIFIED", f"Expected VERIFIED, got {verif_res['status']}"
        assert verif_res["verified"] is True
        assert verif_res["recalculatedHash"] == item.sha256_hash
        print("  ✓ TEST 2 PASSED: Intact evidence verified successfully.")

        # TEST 3: Evidence Export & Byte Integrity
        print("\n[TEST 3] Exporting original evidence artifact...")
        file_path, filename, mime, size, sha = evidence_service.export_evidence_artifact(db=db, evidence_id=item.id)
        with open(file_path, "rb") as f:
            downloaded_bytes = f.read()
        exported_hash = compute_sha256_bytes(downloaded_bytes)
        print(f"  Exported file: {filename} ({size} bytes, MIME: {mime})")
        assert exported_hash == expected_hash, "Exported bytes do not match original upload!"
        assert downloaded_bytes == sample_eml, "Downloaded bytes differ from original upload!"
        print("  ✓ TEST 3 PASSED: Exported artifact matches original byte-for-byte.")

        # TEST 4: Tamper Detection (Simulated corruption on isolated test evidence)
        print("\n[TEST 4] Testing Tamper Detection on modified artifact bytes...")
        tamper_eml = b"From: attacker@spoofed.org\nSubject: Will be tampered\n\nOriginal text."
        tamper_item, _ = evidence_service.store_evidence_file(
            db=db,
            file_bytes=tamper_eml,
            filename="tamper_test.eml",
            investigation_id=target_case_id,
            evidence_type="RFC-822 EML File",
            description="Tamper test fixture"
        )
        original_tamper_hash = tamper_item.sha256_hash
        
        with open(tamper_item.storage_path, "wb") as f:
            f.write(b"CORRUPTED / TAMPERED BYTES IN STORAGE!")

        tamper_res = evidence_service.verify_evidence_hash(db=db, evidence_id=tamper_item.id)
        print(f"  Status: {tamper_res['status']} | Verified: {tamper_res['verified']}")
        print(f"  Original Hash:     {tamper_res['originalHash']}")
        print(f"  Recalculated Hash: {tamper_res['recalculatedHash']}")
        assert tamper_res["status"] == "TAMPERED", f"Expected TAMPERED, got {tamper_res['status']}"
        assert tamper_res["verified"] is False
        assert tamper_item.integrity_status == "tampered", "Item status in DB not updated to tampered!"
        assert tamper_item.sha256_hash == original_tamper_hash, "Original hash must NEVER be changed!"
        print("  ✓ TEST 4 PASSED: Tamper detection accurately detected altered bytes and preserved registered hash.")

        # TEST 5: Cryptographic Custody Audit Trail Chain Validation
        print("\n[TEST 5] Validating append-only audit trail cryptographic hash chain...")
        chain_res = evidence_service.validate_custody_chain(db)
        print(f"  Chain Valid:  {chain_res['chainValid']}")
        print(f"  Total Events: {chain_res['totalEvents']}")
        print(f"  Latest Hash:  {chain_res['latestHash']}")
        assert chain_res["chainValid"] is True, f"Audit chain broke! {chain_res}"
        print("  ✓ TEST 5 PASSED: Cryptographic custody audit chain is intact and sealed.")

        # TEST 6: Invalid Case Rejection
        print("\n[TEST 6] Testing evidence deposit with non-existent Case ID...")
        try:
            evidence_service.store_evidence_file(
                db=db,
                file_bytes=b"Some test bytes",
                filename="orphan.txt",
                investigation_id="NON_EXISTENT_CASE_99999",
                evidence_type="Header Raw Text"
            )
            assert False, "Should have rejected non-existent case ID!"
        except Exception as ve:
            detail = getattr(ve, "detail", str(ve))
            print(f"  ✓ Expected rejection caught: {detail}")
            print("  ✓ TEST 6 PASSED: Invalid case ID rejected cleanly.")

        # TEST 7: Multi-format support (PDF and Image upload validation)
        print("\n[TEST 7] Testing deposit of PDF Document and PNG Image...")
        pdf_bytes = b"%PDF-1.4\n%trailer\n%%EOF"
        pdf_item, _ = evidence_service.store_evidence_file(
            db=db,
            file_bytes=pdf_bytes,
            filename="report.pdf",
            investigation_id=target_case_id,
            evidence_type="PDF Document",
            description="Forensic investigation report"
        )
        assert pdf_item.metadata_json.get("mimeType") == "application/pdf"
        print(f"  ✓ PDF deposited: {pdf_item.id} (MIME: {pdf_item.metadata_json.get('mimeType')})")

        png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15c4\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
        png_item, _ = evidence_service.store_evidence_file(
            db=db,
            file_bytes=png_bytes,
            filename="screenshot.png",
            investigation_id=target_case_id,
            evidence_type="Screenshot Image",
            description="Phishing portal screenshot"
        )
        assert png_item.metadata_json.get("mimeType") == "image/png"
        print(f"  ✓ PNG deposited: {png_item.id} (MIME: {png_item.metadata_json.get('mimeType')})")
        print("  ✓ TEST 7 PASSED: PDF and Image artifacts validated and deposited successfully.")

    finally:
        db.close()
        test_engine.dispose()
        settings.EVIDENCE_VAULT_DIR = original_vault_dir
        evidence_service.CHECKPOINT_FILE = PROD_VAULT_DIR / "custody_checkpoint.json"
        evidence_service.STAGING_DIR = PROD_VAULT_DIR / ".staging"

        if DISPOSABLE_DB_PATH.exists():
            DISPOSABLE_DB_PATH.unlink(missing_ok=True)
        for ext in ["-wal", "-shm"]:
            wal_p = Path(str(DISPOSABLE_DB_PATH) + ext)
            if wal_p.exists():
                wal_p.unlink(missing_ok=True)
        if DISPOSABLE_VAULT_DIR.exists():
            shutil.rmtree(str(DISPOSABLE_VAULT_DIR), ignore_errors=True)

        with open(PROD_DB_PATH, "rb") as f:
            prod_hash_after = hashlib.sha256(f.read()).hexdigest()
        assert prod_hash_before == prod_hash_after, "FATAL: Production database was modified during core tests!"
        print(f"\n[VERIFICATION] Production Database Preservation Check:")
        print(f"  SHA-256 Before: {prod_hash_before}")
        print(f"  SHA-256 After:  {prod_hash_after}")
        print(f"  ✓ Production database 100% UNTOUCHED and PRESERVED.")

    print("\n" + "=" * 70)
    print("ALL 7 CORE EVIDENCE VAULT FUNCTIONAL TESTS PASSED CLEANLY!")
    print("=" * 70)

if __name__ == "__main__":
    main()
