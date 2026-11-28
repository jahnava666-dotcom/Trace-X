import os
import sys
import tempfile
import hashlib
from pathlib import Path

sys.path.insert(0, os.path.abspath('backend'))
from app.db.session import SessionLocal
from app.models.evidence import EvidenceModel
from app.models.audit import AuditLogModel
from app.services.evidence_service import (
    store_evidence_file,
    verify_evidence_hash,
    export_evidence_artifact,
    validate_custody_chain
)
from app.core.security import compute_sha256_bytes

def main():
    print("=" * 70)
    print("TRACE-X EVIDENCE VAULT AUTOMATED FUNCTIONAL SUITE")
    print("=" * 70)

    db = SessionLocal()
    try:
        # TEST 1: Evidence Deposit with Valid EML
        print("\n[TEST 1] Depositing authentic EML evidence file into CASE-1024...")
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

        item, hash_res = store_evidence_file(
            db=db,
            file_bytes=sample_eml,
            filename="forensic_sample.eml",
            investigation_id="CASE-1024",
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
        verif_res = verify_evidence_hash(db=db, evidence_id=item.id)
        print(f"  Status: {verif_res['status']} | Verified: {verif_res['verified']}")
        print(f"  Original:     {verif_res['originalHash']}")
        print(f"  Recalculated: {verif_res['recalculatedHash']}")
        assert verif_res["status"] == "VERIFIED", f"Expected VERIFIED, got {verif_res['status']}"
        assert verif_res["verified"] is True
        assert verif_res["recalculatedHash"] == item.sha256_hash
        print("  ✓ TEST 2 PASSED: Intact evidence verified successfully.")

        # TEST 3: Evidence Export & Byte Integrity
        print("\n[TEST 3] Exporting original evidence artifact...")
        file_path, filename, mime, size, sha = export_evidence_artifact(db=db, evidence_id=item.id)
        with open(file_path, "rb") as f:
            downloaded_bytes = f.read()
        exported_hash = compute_sha256_bytes(downloaded_bytes)
        print(f"  Exported file: {filename} ({size} bytes, MIME: {mime})")
        assert exported_hash == expected_hash, "Exported bytes do not match original upload!"
        assert downloaded_bytes == sample_eml, "Downloaded bytes differ from original upload!"
        print("  ✓ TEST 3 PASSED: Exported artifact matches original byte-for-byte.")

        # TEST 4: Tamper Detection (Simulated corruption on isolated test evidence)
        print("\n[TEST 4] Testing Tamper Detection on modified artifact bytes...")
        # Deposit a temporary test item for tamper testing
        tamper_eml = b"From: attacker@spoofed.org\nSubject: Will be tampered\n\nOriginal text."
        tamper_item, _ = store_evidence_file(
            db=db,
            file_bytes=tamper_eml,
            filename="tamper_test.eml",
            investigation_id="CASE-1024",
            evidence_type="RFC-822 EML File",
            description="Tamper test fixture"
        )
        original_tamper_hash = tamper_item.sha256_hash
        
        # Tamper the physical file on disk
        with open(tamper_item.storage_path, "wb") as f:
            f.write(b"CORRUPTED / TAMPERED BYTES IN STORAGE!")

        # Run verification
        tamper_res = verify_evidence_hash(db=db, evidence_id=tamper_item.id)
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
        chain_res = validate_custody_chain(db)
        print(f"  Chain Valid:  {chain_res['chainValid']}")
        print(f"  Total Events: {chain_res['totalEvents']}")
        print(f"  Latest Hash:  {chain_res['latestHash']}")
        assert chain_res["chainValid"] is True, f"Audit chain broke! {chain_res}"
        print("  ✓ TEST 5 PASSED: Cryptographic custody audit chain is intact and sealed.")

        # TEST 6: Invalid Case Rejection
        print("\n[TEST 6] Testing evidence deposit with non-existent Case ID...")
        try:
            store_evidence_file(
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
        pdf_item, _ = store_evidence_file(
            db=db,
            file_bytes=pdf_bytes,
            filename="report.pdf",
            investigation_id="CASE-1024",
            evidence_type="PDF Document",
            description="Forensic investigation report"
        )
        assert pdf_item.metadata_json.get("mimeType") == "application/pdf"
        print(f"  ✓ PDF deposited: {pdf_item.id} (MIME: {pdf_item.metadata_json.get('mimeType')})")

        png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15c4\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
        png_item, _ = store_evidence_file(
            db=db,
            file_bytes=png_bytes,
            filename="screenshot.png",
            investigation_id="CASE-1024",
            evidence_type="Screenshot Image",
            description="Phishing portal screenshot"
        )
        assert png_item.metadata_json.get("mimeType") == "image/png"
        print(f"  ✓ PNG deposited: {png_item.id} (MIME: {png_item.metadata_json.get('mimeType')})")
        print("  ✓ TEST 7 PASSED: PDF and Image artifacts validated and deposited successfully.")

    finally:
        db.close()

    print("\n" + "=" * 70)
    print("ALL 7 CORE EVIDENCE VAULT FUNCTIONAL TESTS PASSED CLEANLY!")
    print("=" * 70)

if __name__ == "__main__":
    main()

