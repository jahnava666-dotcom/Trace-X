import os
import sys
import unittest
import asyncio
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.main import app
from app.db.session import SessionLocal
from app.models.case import CaseModel
from app.models.evidence import EvidenceModel
from app.models.report import ReportModel
from app.models.threat_intel import ThreatIndicatorModel
from app.core.security import validate_file_payload

SAMPLE_EML = b"""Delivered-To: recipient@corp.local
Received: from mta-nl-relay.net (185.220.101.42) by mx.google.com with ESMTPS id q194;
    Fri, 27 Nov 2026 10:32:04 +0000
Authentication-Results: mx.google.com; dkim=fail; spf=fail (IP 185.220.101.42); dmarc=fail
From: "Security Team" <security@secure-login-example.com>
To: recipient@corp.local
Subject: Urgent Security Notice Regarding Account Access
Date: Fri, 27 Nov 2026 10:32:04 +0000
Message-ID: <20261127.alert1024@mta-nl-relay.net>
Content-Type: text/plain; charset="utf-8"

Immediate action required within 24 hours to prevent permanent account suspension.
Please verify your credentials at https://secure-login-example.com/login
"""

SAMPLE_RAW_HEADERS = """Delivered-To: victim@enterprise.com
Received: from mail-sender.net (194.26.29.112) by mx.google.com with ESMTPS id v883;
    Fri, 27 Nov 2026 10:30:00 +0000
Received: from internal-node (10.0.0.5) by mail-sender.net with SMTP id n12;
    Fri, 27 Nov 2026 10:29:58 +0000
Authentication-Results: mx.google.com; spf=pass (google.com: domain of sender@mail-sender.net designates 194.26.29.112 as permitted sender); dkim=pass header.i=@mail-sender.net; dmarc=pass
From: Alice Analyst <sender@mail-sender.net>
To: victim@enterprise.com
Subject: Quarterly Department Performance Review
Date: Fri, 27 Nov 2026 10:30:00 +0000
Message-ID: <perf-review-2026@mail-sender.net>
Content-Type: text/plain
"""

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.pool import StaticPool
from app.db.session import get_db, Base

class TestAnalyzeEmailModule(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.test_engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(bind=cls.test_engine)
        cls.TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=cls.test_engine)

    def setUp(self):
        def override_get_db():
            db = self.TestingSessionLocal()
            try:
                yield db
            finally:
                db.close()
        app.dependency_overrides[get_db] = override_get_db
        self.client = TestClient(app)
        self.db: Session = self.TestingSessionLocal()

    def tearDown(self):
        self.db.close()
        app.dependency_overrides.clear()

    def test_file_validation_rules(self):
        """Test validate_file_payload across valid, corrupt, empty, oversized, and spoofed files."""
        # Empty
        valid, msg = validate_file_payload("test.eml", b"")
        self.assertFalse(valid)
        self.assertIn("empty", msg.lower())

        # Oversized (>25MB)
        valid, msg = validate_file_payload("huge.eml", b"A" * (26 * 1024 * 1024))
        self.assertFalse(valid)
        self.assertIn("exceeds", msg.lower())

        # Unsupported extension
        valid, msg = validate_file_payload("malware.exe", b"MZ\x90\x00")
        self.assertFalse(valid)
        self.assertIn("unsupported", msg.lower())

        # Renamed EXE as .eml
        valid, msg = validate_file_payload("fake.eml", b"MZ\x90\x00\x03\x00\x00\x00")
        self.assertFalse(valid)
        self.assertIn("executable", msg.lower())

        # Renamed ZIP as .eml
        valid, msg = validate_file_payload("archive.eml", b"PK\x03\x04\x14\x00\x00\x00")
        self.assertFalse(valid)
        self.assertIn("zip", msg.lower())

        # Corrupted MSG file without OLE magic header
        valid, msg = validate_file_payload("broken.msg", b"This is just plain text")
        self.assertFalse(valid)
        self.assertIn("invalid or corrupted msg", msg.lower())

        # Valid EML
        valid, msg = validate_file_payload("valid.eml", SAMPLE_EML)
        self.assertTrue(valid)

        # Valid MSG fixture
        fixture_path = Path(__file__).parent / "test_fixture.msg"
        if fixture_path.exists():
            msg_bytes = fixture_path.read_bytes()
            valid, msg = validate_file_payload("real.msg", msg_bytes)
            self.assertTrue(valid)

    def test_analyze_valid_eml_upload(self):
        """Test uploading a valid .eml file to POST /api/analyze-email."""
        res = self.client.post(
            "/api/analyze-email",
            files={"file": ("urgent_alert.eml", SAMPLE_EML, "message/rfc822")}
        )
        self.assertEqual(res.status_code, 200, res.text)
        data = res.json()
        case_id = data["caseId"]
        self.assertTrue(case_id.startswith("CASE-"))
        self.assertIn("security@secure-login-example.com", data["from"])
        self.assertIn("Urgent", data["subject"])
        self.assertIn(data["verdict"], ["Critical Threat", "High Risk", "Threat", "Suspicious"])
        self.assertGreaterEqual(data["riskScore"], 70)
        self.assertEqual(data["auth"]["spf"]["status"], "FAIL")
        self.assertEqual(data["auth"]["dkim"]["status"], "FAIL")
        self.assertEqual(data["auth"]["dmarc"]["status"], "FAIL")

        # Verify DB case creation
        db_case = self.db.query(CaseModel).filter(CaseModel.case_id == case_id).first()
        self.assertIsNotNone(db_case)
        self.assertEqual(db_case.subject, data["subject"])

        # Verify Evidence Vault persistence
        evidence = self.db.query(EvidenceModel).filter(EvidenceModel.investigation_id == case_id).first()
        self.assertIsNotNone(evidence)
        self.assertEqual(evidence.evidence_type, "RFC-822 EML File")
        self.assertIsNotNone(evidence.sha256_hash)
        self.assertEqual(evidence.integrity_status, "verified")

        # Verify initial report generation
        report = self.db.query(ReportModel).filter(ReportModel.case_id == case_id).first()
        self.assertIsNotNone(report)

    def test_analyze_valid_msg_upload(self):
        """Test uploading an Outlook .msg file to POST /api/analyze-email."""
        fixture_path = Path(__file__).parent / "test_fixture.msg"
        if not fixture_path.exists():
            self.skipTest("test_fixture.msg not present")

        msg_bytes = fixture_path.read_bytes()
        res = self.client.post(
            "/api/analyze-email",
            files={"file": ("outlook_sample.msg", msg_bytes, "application/vnd.ms-outlook")}
        )
        self.assertEqual(res.status_code, 200, res.text)
        data = res.json()
        case_id = data["caseId"]
        self.assertTrue(case_id.startswith("CASE-"))
        self.assertEqual(data["subject"], "asdf")
        self.assertEqual(data["from"], "christoph@freiraum.xyz")
        self.assertIsInstance(data["infrastructureHops"], list)

        # Verify DB case and evidence vault entry
        db_case = self.db.query(CaseModel).filter(CaseModel.case_id == case_id).first()
        self.assertIsNotNone(db_case)
        evidence = self.db.query(EvidenceModel).filter(EvidenceModel.investigation_id == case_id).first()
        self.assertIsNotNone(evidence)
        self.assertEqual(evidence.evidence_type, "Outlook MSG Artifact")

    def test_analyze_raw_headers_endpoint(self):
        """Test submitting pasted RFC 5322 raw headers to POST /api/analyze-email."""
        res = self.client.post(
            "/api/analyze-email",
            data={"rawText": SAMPLE_RAW_HEADERS}
        )
        self.assertEqual(res.status_code, 200, res.text)
        data = res.json()
        case_id = data["caseId"]
        self.assertTrue(case_id.startswith("CASE-"))
        self.assertEqual(data["from"], "Alice Analyst <sender@mail-sender.net>")
        self.assertEqual(data["subject"], "Quarterly Department Performance Review")
        self.assertEqual(data["auth"]["spf"]["status"], "PASS")
        self.assertEqual(data["auth"]["dkim"]["status"], "PASS")
        self.assertEqual(data["auth"]["dmarc"]["status"], "PASS")

        # Check hops
        self.assertGreaterEqual(len(data["infrastructureHops"]), 1)
        self.assertTrue(any("194.26.29.112" in h["ip"] for h in data["infrastructureHops"]))

        # Verify DB case and evidence vault entry
        db_case = self.db.query(CaseModel).filter(CaseModel.case_id == case_id).first()
        self.assertIsNotNone(db_case)

    def test_use_demo_email_endpoint(self):
        """Test POST /api/analyze-email without file/content is rejected (Zero synthetic demo fallback)."""
        res = self.client.post(
            "/api/analyze-email",
            data={"isDemo": "true"}
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Synthetic demo cases are disabled", res.json().get("detail", ""))

    def test_forged_authentication_results_protection(self):
        """
        SECURITY REQUIREMENT B:
        Ensure arbitrary forged Authentication-Results headers pasted in raw text are not treated
        as cryptographically verified when the source is untrusted or unverified.
        """
        forged_headers = """From: attacker@malicious-phish.ru
To: victim@company.com
Subject: You Won Lottery!
Authentication-Results: fake-mta.evil; dkim=pass (fake claim); spf=pass (fake claim); dmarc=pass
Date: Fri, 27 Nov 2026 12:00:00 +0000

Click here to claim money!
"""
        res = self.client.post(
            "/api/analyze-email",
            data={"rawText": forged_headers}
        )
        self.assertEqual(res.status_code, 200, res.text)
        data = res.json()
        auth = data["auth"]
        
        # DKIM must NOT claim to be cryptographically verified because there is no cryptographic signature!
        self.assertNotEqual(auth["dkim"].get("trustStatus"), "cryptographically_verified")
        # DMARC or SPF should not be marked as authoritative pass
        self.assertNotEqual(auth["dmarc"].get("trustStatus"), "cryptographically_verified")
        # Missing or unverified indicators are cleanly flagged (e.g. status NONE or UNVERIFIED)
        self.assertIn(auth["dkim"]["status"].upper(), ["NONE", "UNVERIFIED", "SUSPICIOUS"])

    def test_attachment_decompression_path_traversal_protection(self):
        """
        SECURITY REQUIREMENT C:
        Verify attachments with directory traversal characters (e.g. ../../../etc/passwd)
        are sanitized and not written outside vault.
        """
        traversal_eml = b"""From: attacker@evil.org
To: victim@victim.corp
Subject: Malicious Attachment Traversal
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUNDARY"

--BOUNDARY
Content-Type: text/plain

See attached file.

--BOUNDARY
Content-Type: text/plain; name="../../../../../evil_payload.sh"
Content-Disposition: attachment; filename="../../../../../evil_payload.sh"

echo "payload"
--BOUNDARY--
"""
        res = self.client.post(
            "/api/analyze-email",
            files={"file": ("traversal.eml", traversal_eml, "message/rfc822")}
        )
        self.assertEqual(res.status_code, 200, res.text)
        data = res.json()
        case_id = data["caseId"]
        
        # Check vault item storage path
        evidence = self.db.query(EvidenceModel).filter(EvidenceModel.investigation_id == case_id).first()
        self.assertIsNotNone(evidence)
        self.assertNotIn("..", evidence.source)
        self.assertNotIn("..", evidence.storage_path.replace("\\", "/").split("/")[-1])

if __name__ == "__main__":
    unittest.main()
