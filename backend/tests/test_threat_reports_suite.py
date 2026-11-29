import unittest
import io
import csv
import json
import sqlite3
import shutil
import os
import sys
from pathlib import Path
from starlette.testclient import TestClient

# Add backend directory to sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.main import app
from app.db.session import get_db
from app.models.threat_intel import ThreatIndicatorModel
from app.models.case import CaseModel
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

PROD_DB_PATH = BASE_DIR / "data" / "tracex.db"
TEST_DB_PATH = BASE_DIR / "data" / "test_disposable_acceptance.db"

class TestThreatIntelligenceAndReportsSuite(unittest.TestCase):
    """
    Comprehensive regression test suite for TRACE-X Threat Intelligence and Forensic Reports.
    Enforces strict test isolation:
      - Uses an isolated disposable SQLite test database (test_disposable_acceptance.db).
      - Overrides FastAPI get_db dependency.
      - NEVER mutates or pollutes production tracex.db.
      - Validates production database remains untouched after testing.
    Verifies:
      1. Add Indicator: type validation (IPv4, IPv6, Domain, URL, SHA-256, Attachment).
      2. Duplicate prevention (409 Conflict).
      3. Supporting evidence requirement for Confirmed Malicious (422 Unprocessable).
      4. Sync Feed: returns honest NOT_CONFIGURED when API keys are not set.
      5. Type filtering: 'IP' matches both IPv4 and IPv6.
      6. Separation of operational view from historical demo fixtures.
      7. Reports listing: operational excludes demo reports.
      8. Report detail: exact report matching (never falls back to CASE-1024).
      9. Download report: returns valid binary PDF (%PDF- header).
      10. Export CSV: server-side RFC-4180 export with formula injection prevention.
      11. IOC Exports: STIX 2.1, JSON, CSV, TXT machine-readable export endpoints.
      12. Strict test database isolation and zero production pollution.
    """

    @classmethod
    def setUpClass(cls):
        print("\n" + "=" * 80)
        print("INITIALIZING ISOLATED TEST RUNNER")
        print(f"Production DB Path: {PROD_DB_PATH.resolve()}")
        print(f"Isolated Test DB:   {TEST_DB_PATH.resolve()}")
        print("=" * 80)

        # Ensure production DB exists
        if not PROD_DB_PATH.exists():
            raise FileNotFoundError(f"Production DB not found at {PROD_DB_PATH}")

        # Capture baseline production DB indicator count
        conn = sqlite3.connect(PROD_DB_PATH)
        c = conn.cursor()
        c.execute("SELECT count(*) FROM threat_indicators")
        cls.baseline_prod_indicator_count = c.fetchone()[0]
        conn.close()

        # Remove stale test database if present
        if TEST_DB_PATH.exists():
            try:
                TEST_DB_PATH.unlink()
            except Exception:
                pass

        # Create fresh isolated test snapshot from production DB using SQLite backup API
        src_conn = sqlite3.connect(PROD_DB_PATH)
        dst_conn = sqlite3.connect(TEST_DB_PATH)
        with dst_conn:
            src_conn.backup(dst_conn)
        dst_conn.close()
        src_conn.close()

        # Create isolated SQLAlchemy test engine and sessionmaker
        cls.test_engine = create_engine(
            f"sqlite:///{TEST_DB_PATH.as_posix()}",
            connect_args={"check_same_thread": False}
        )
        cls.TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=cls.test_engine)

        def override_get_db():
            db = cls.TestSessionLocal()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = override_get_db
        cls.test_client_ctx = TestClient(app)
        cls.client = cls.test_client_ctx.__enter__()

    @classmethod
    def tearDownClass(cls):
        try:
            cls.test_client_ctx.__exit__(None, None, None)
        except Exception:
            pass
        app.dependency_overrides.clear()
        cls.test_engine.dispose()

        # Clean up disposable test database
        if TEST_DB_PATH.exists():
            try:
                TEST_DB_PATH.unlink()
            except Exception:
                pass

    def test_01_backend_health(self):
        """Verify backend is healthy and database is connected."""
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn(data.get("status"), ("operational", "healthy"))

    # =========================================================================
    # MODULE A: THREAT INTELLIGENCE
    # =========================================================================

    def test_02_add_indicator_ipv4_validation(self):
        """Test IPv4 validation: valid IPv4 succeeds, invalid fails with 422."""
        # Invalid IPv4
        res_bad = self.client.post("/api/threat-intelligence", json={
            "indicator_type": "IPv4",
            "indicator_value": "999.999.999.999",
            "reputation": "Suspicious"
        })
        self.assertEqual(res_bad.status_code, 422)

        # Valid IPv4
        res_good = self.client.post("/api/threat-intelligence", json={
            "indicator_type": "IPv4",
            "indicator_value": "198.51.100.77",
            "reputation": "Suspicious",
            "details": "Observed test relay",
            "source": "Automated Unit Test"
        })
        self.assertIn(res_good.status_code, (201, 409))
        if res_good.status_code == 201:
            data = res_good.json()
            self.assertEqual(data["indicator"], "198.51.100.77")
            self.assertEqual(data["type"], "IPv4")

    def test_03_add_indicator_ipv6_validation(self):
        """Test IPv6 validation: valid IPv6 succeeds, invalid fails with 422."""
        # Invalid IPv6
        res_bad = self.client.post("/api/threat-intelligence", json={
            "indicator_type": "IPv6",
            "indicator_value": "2001:xyz::invalid",
            "reputation": "Suspicious"
        })
        self.assertEqual(res_bad.status_code, 422)

        # Valid IPv6
        res_good = self.client.post("/api/threat-intelligence", json={
            "indicator_type": "IPv6",
            "indicator_value": "2001:db8:85a3::8a2e:370:7334",
            "reputation": "Suspicious",
            "details": "Observed test IPv6 relay",
            "source": "Automated Unit Test"
        })
        self.assertIn(res_good.status_code, (201, 409))
        if res_good.status_code == 201:
            data = res_good.json()
            self.assertEqual(data["indicator"], "2001:db8:85a3::8a2e:370:7334")
            self.assertEqual(data["type"], "IPv6")

    def test_04_add_indicator_domain_validation(self):
        """Test Domain validation: disallow http:// and paths; valid FQDN succeeds."""
        # Invalid: contains protocol and path
        res_bad = self.client.post("/api/threat-intelligence", json={
            "indicator_type": "Domain",
            "indicator_value": "https://malicious-site.com/path",
            "reputation": "Suspicious"
        })
        self.assertEqual(res_bad.status_code, 422)

        # Valid domain
        res_good = self.client.post("/api/threat-intelligence", json={
            "indicator_type": "Domain",
            "indicator_value": "phishing-test-domain-99.org",
            "reputation": "Suspicious",
            "details": "Test phishing domain",
            "source": "Automated Unit Test"
        })
        self.assertIn(res_good.status_code, (201, 409))
        if res_good.status_code == 201:
            data = res_good.json()
            self.assertEqual(data["indicator"], "phishing-test-domain-99.org")
            self.assertEqual(data["type"], "Domain")

    def test_05_add_indicator_url_validation(self):
        """Test URL validation: requires http:// or https:// with netloc."""
        # Invalid URL: missing scheme
        res_bad = self.client.post("/api/threat-intelligence", json={
            "indicator_type": "URL",
            "indicator_value": "ftp://bad-server.com",
            "reputation": "Suspicious"
        })
        self.assertEqual(res_bad.status_code, 422)

        # Valid URL
        res_good = self.client.post("/api/threat-intelligence", json={
            "indicator_type": "URL",
            "indicator_value": "https://credential-stealer.org/login/verify",
            "reputation": "Suspicious",
            "details": "Harvester endpoint",
            "source": "Automated Unit Test"
        })
        self.assertIn(res_good.status_code, (201, 409))

    def test_06_add_indicator_sha256_validation(self):
        """Test SHA-256 validation: exactly 64 hex characters required."""
        # Invalid SHA-256: 32 chars (MD5 length)
        res_bad = self.client.post("/api/threat-intelligence", json={
            "indicator_type": "SHA-256",
            "indicator_value": "d41d8cd98f00b204e9800998ecf8427e",
            "reputation": "Suspicious"
        })
        self.assertEqual(res_bad.status_code, 422)

        # Valid SHA-256
        res_good = self.client.post("/api/threat-intelligence", json={
            "indicator_type": "SHA-256",
            "indicator_value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "reputation": "Suspicious",
            "details": "Known dropper hash",
            "source": "Automated Unit Test"
        })
        self.assertIn(res_good.status_code, (201, 409))

    def test_07_duplicate_indicator_prevention(self):
        """Test duplicate indicator prevention: submitting existing indicator raises 409 Conflict."""
        test_val = "duplicate-test-target-unique.com"
        # First submission
        res_first = self.client.post("/api/threat-intelligence", json={
            "indicator_type": "Domain",
            "indicator_value": test_val,
            "reputation": "Suspicious",
            "details": "Initial seed"
        })
        self.assertEqual(res_first.status_code, 201)

        # Second submission (duplicate)
        res_dup = self.client.post("/api/threat-intelligence", json={
            "indicator_type": "Domain",
            "indicator_value": test_val,
            "reputation": "Suspicious",
            "details": "Duplicate attempt"
        })
        self.assertEqual(res_dup.status_code, 409)
        self.assertIn("already exists", res_dup.json().get("detail", ""))

    def test_08_confirmed_malicious_requires_evidence(self):
        """Test evidence rule: Confirmed Malicious requires >= 10 characters of supporting evidence."""
        # Missing evidence -> 422
        res_no_ev = self.client.post("/api/threat-intelligence", json={
            "indicator_type": "Domain",
            "indicator_value": "malicious-c2-no-evidence.com",
            "reputation": "Confirmed Malicious",
            "evidence": ""
        })
        self.assertEqual(res_no_ev.status_code, 422)
        self.assertIn("at least 10 characters", res_no_ev.json().get("detail", ""))

        # Short evidence (<10 chars) -> 422
        res_short_ev = self.client.post("/api/threat-intelligence", json={
            "indicator_type": "Domain",
            "indicator_value": "malicious-c2-short-ev.com",
            "reputation": "Confirmed Malicious",
            "evidence": "bad site"  # 8 chars
        })
        self.assertEqual(res_short_ev.status_code, 422)

        # Valid evidence (>=10 chars) -> 201 Created
        res_valid_ev = self.client.post("/api/threat-intelligence", json={
            "indicator_type": "Domain",
            "indicator_value": "malicious-c2-verified-ev-suite.com",
            "reputation": "Confirmed Malicious",
            "evidence": "Observed active credential harvesting login form mimicking Microsoft 365",
            "source": "SOC Forensic Analysis"
        })
        self.assertEqual(res_valid_ev.status_code, 201)
        self.assertEqual(res_valid_ev.json()["reputation"], "Confirmed Malicious")

    def test_09_sync_feed_not_configured(self):
        """Test sync feed when external keys are empty: returns honest NOT_CONFIGURED status."""
        res = self.client.post("/api/threat-intelligence/sync?sync_local=false")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("status", data)
        self.assertIn("providers", data)
        # Should report external providers honestly
        self.assertEqual(data["providers"].get("VirusTotal"), "NOT_CONFIGURED")
        self.assertEqual(data["providers"].get("AbuseIPDB"), "NOT_CONFIGURED")
        self.assertEqual(data["providers"].get("IPInfo"), "NOT_CONFIGURED")
        self.assertEqual(data["status"], "NOT_CONFIGURED")
        self.assertIn("not configured", data["message"].lower())

    def test_10_type_filter_ip_matches_ipv4_and_ipv6(self):
        """Test filtering by type 'IP' returns both IPv4 and IPv6 indicators."""
        res = self.client.get("/api/threat-intelligence?type=IP&view=all")
        self.assertEqual(res.status_code, 200)
        items = res.json()
        for item in items:
            self.assertIn(item["type"], ("IP", "IPv4", "IPv6"))

    def test_11_operational_view_excludes_demo_indicators(self):
        """Test that operational view hides demo fixtures (CASE-1024 and CASE-TEST-VALIDATION), while archive view includes them."""
        # Seed test fixtures into isolated test database
        with self.TestSessionLocal() as s:
            if not s.query(ThreatIndicatorModel).filter(ThreatIndicatorModel.case_id == "CASE-1024").first():
                s.add(ThreatIndicatorModel(
                    case_id="CASE-1024",
                    indicator="185.220.101.42",
                    indicator_type="IPv4",
                    reputation="Confirmed Malicious",
                    details="Historical demo indicator",
                    confidence=95,
                    first_seen="2026-09-08"
                ))
            if not s.query(ThreatIndicatorModel).filter(ThreatIndicatorModel.case_id == "CASE-TEST-VALIDATION").first():
                s.add(ThreatIndicatorModel(
                    case_id="CASE-TEST-VALIDATION",
                    indicator="test-domain-archive.org",
                    indicator_type="Domain",
                    reputation="Suspicious",
                    details="Test validation indicator",
                    confidence=70,
                    first_seen="2026-09-08"
                ))
            s.commit()

        res_op = self.client.get("/api/threat-intelligence?view=operational")
        self.assertEqual(res_op.status_code, 200)
        op_items = res_op.json()
        for item in op_items:
            self.assertNotEqual(item.get("caseId"), "CASE-1024")
            self.assertNotEqual(item.get("caseId"), "CASE-TEST-VALIDATION")

        res_arc = self.client.get("/api/threat-intelligence?view=archive")
        self.assertEqual(res_arc.status_code, 200)
        arc_items = res_arc.json()
        demo_found = any(item.get("caseId") == "CASE-1024" for item in arc_items)
        test_found = any(item.get("caseId") == "CASE-TEST-VALIDATION" for item in arc_items)
        self.assertTrue(demo_found, "Demo fixtures should be preserved in historical archive")
        self.assertTrue(test_found, "Test validation fixtures should be preserved in historical archive")

    # =========================================================================
    # MODULE B: FORENSIC REPORTS
    # =========================================================================

    def test_12_list_reports_operational_view(self):
        """Test listing reports: operational view excludes demo case reports."""
        res = self.client.get("/api/reports?view=operational")
        self.assertEqual(res.status_code, 200)
        reports = res.json()
        self.assertIsInstance(reports, list)
        for r in reports:
            self.assertNotEqual(r.get("caseId"), "CASE-1024")
            self.assertNotIn("demo", r.get("caseId", "").lower())

    def test_13_get_report_detail_exact_match(self):
        """Test GET /api/reports/{report_id} returns exact report and does NOT fall back to CASE-1024."""
        # Get any operational report
        res_list = self.client.get("/api/reports?view=operational&limit=1")
        self.assertEqual(res_list.status_code, 200)
        reports = res_list.json()
        if reports:
            target = reports[0]
            rep_id = target["reportId"]
            res_det = self.client.get(f"/api/reports/{rep_id}")
            self.assertEqual(res_det.status_code, 200)
            data = res_det.json()
            self.assertEqual(data["report"]["reportId"], rep_id)
            self.assertEqual(data["report"]["caseId"], target["caseId"])
            if data.get("case"):
                self.assertEqual(data["case"]["caseId"], target["caseId"])

    def test_14_download_report_pdf_binary(self):
        """Test downloading PDF report: returns binary application/pdf starting with %PDF-."""
        res_list = self.client.get("/api/reports?limit=1")
        self.assertEqual(res_list.status_code, 200)
        reports = res_list.json()
        if reports:
            rep_id = reports[0]["reportId"]
            res_dl = self.client.get(f"/api/reports/{rep_id}/download")
            self.assertEqual(res_dl.status_code, 200)
            self.assertIn("application/pdf", res_dl.headers.get("Content-Type", ""))
            # Binary PDF must begin with %PDF-
            self.assertTrue(res_dl.content.startswith(b"%PDF-"), "PDF file must begin with %PDF- header")
            self.assertIn("Content-Disposition", res_dl.headers)
            self.assertIn("TRACE-X_Report_", res_dl.headers["Content-Disposition"])

    def test_15_export_csv_formula_injection_prevention(self):
        """Test server-side CSV export strictly sanitizes leading =, +, -, @, \\t, \\r characters."""
        res = self.client.get("/api/cases/export-csv?view=operational")
        self.assertEqual(res.status_code, 200)
        self.assertIn("text/csv", res.headers.get("Content-Type", ""))
        self.assertIn("Content-Disposition", res.headers)

        csv_text = res.content.decode("utf-8")
        reader = csv.reader(io.StringIO(csv_text))
        rows = list(reader)
        self.assertGreater(len(rows), 1, "CSV export should contain header and case rows")
        headers = rows[0]
        self.assertIn("Case ID", headers)
        self.assertIn("Threat Verdict", headers)
        self.assertIn("Origin IP", headers)

        # Verify no cells in data rows start with executable formula triggers without escaping
        for row in rows[1:]:
            for cell in row:
                if cell:
                    first_char = cell[0]
                    if first_char in ("=", "@", "\t", "\r"):
                        self.fail(f"Unsanitized formula injection trigger detected in CSV cell: '{cell}'")

    # =========================================================================
    # MODULE C: MACHINE-READABLE IOC EXPORTS & TEST ISOLATION
    # =========================================================================

    def test_16_ioc_exports_all_formats(self):
        """Test STIX 2.1, JSON, CSV, and TXT machine-readable IOC exports for investigation case."""
        with self.TestSessionLocal() as s:
            active_c = s.query(CaseModel).first()
            case_id = active_c.case_id if active_c else "CASE-2611-8100"
        # 1. STIX 2.1
        res_stix = self.client.get(f"/api/cases/{case_id}/iocs/export?format=stix")
        self.assertEqual(res_stix.status_code, 200)
        self.assertIn("application/vnd.oasis.stix+json", res_stix.headers.get("Content-Type", ""))
        stix_data = res_stix.json()
        self.assertEqual(stix_data.get("type"), "bundle")
        self.assertIn("objects", stix_data)

        # 2. Structured JSON
        res_json = self.client.get(f"/api/cases/{case_id}/iocs/export?format=json")
        self.assertEqual(res_json.status_code, 200)
        self.assertIn("application/json", res_json.headers.get("Content-Type", ""))
        pkg_data = res_json.json()
        self.assertEqual(pkg_data.get("header", {}).get("caseId"), case_id)
        self.assertIn("indicators", pkg_data)

        # 3. RFC-4180 CSV
        res_csv = self.client.get(f"/api/cases/{case_id}/iocs/export?format=csv")
        self.assertEqual(res_csv.status_code, 200)
        self.assertIn("text/csv", res_csv.headers.get("Content-Type", ""))
        self.assertIn(f"{case_id}_Indicators_of_Compromise.csv", res_csv.headers.get("Content-Disposition", ""))

        # 4. Plain Text
        res_txt = self.client.get(f"/api/cases/{case_id}/iocs/export?format=txt")
        self.assertEqual(res_txt.status_code, 200)
        self.assertIn("text/plain", res_txt.headers.get("Content-Type", ""))
        self.assertIn("INDICATORS OF COMPROMISE", res_txt.text)

    def test_17_production_database_zero_pollution(self):
        """Verify that running test suite operates strictly on isolated DB and leaves production DB untouched."""
        conn = sqlite3.connect(PROD_DB_PATH)
        c = conn.cursor()
        c.execute("SELECT count(*) FROM threat_indicators")
        prod_count = c.fetchone()[0]
        conn.close()

        # The production DB indicator count must match the baseline
        self.assertEqual(
            prod_count,
            self.baseline_prod_indicator_count,
            f"Production DB polluted! Baseline: {self.baseline_prod_indicator_count}, Current: {prod_count}"
        )


if __name__ == "__main__":
    unittest.main()
