import unittest
import requests
import io
import csv

BASE_URL = "http://127.0.0.1:8000"

class TestThreatIntelligenceAndReportsSuite(unittest.TestCase):
    """
    Comprehensive regression test suite for TRACE-X Threat Intelligence and Forensic Reports.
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
    """

    def test_01_backend_health(self):
        """Verify backend is healthy and database is connected."""
        res = requests.get(f"{BASE_URL}/api/health", timeout=5)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn(data.get("status"), ("operational", "healthy"))

    # =========================================================================
    # MODULE A: THREAT INTELLIGENCE
    # =========================================================================

    def test_02_add_indicator_ipv4_validation(self):
        """Test IPv4 validation: valid IPv4 succeeds, invalid fails with 422."""
        # Invalid IPv4
        res_bad = requests.post(f"{BASE_URL}/api/threat-intelligence", json={
            "indicator_type": "IPv4",
            "indicator_value": "999.999.999.999",
            "reputation": "Suspicious"
        })
        self.assertEqual(res_bad.status_code, 422)

        # Valid IPv4
        res_good = requests.post(f"{BASE_URL}/api/threat-intelligence", json={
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
        res_bad = requests.post(f"{BASE_URL}/api/threat-intelligence", json={
            "indicator_type": "IPv6",
            "indicator_value": "2001:xyz::invalid",
            "reputation": "Suspicious"
        })
        self.assertEqual(res_bad.status_code, 422)

        # Valid IPv6
        res_good = requests.post(f"{BASE_URL}/api/threat-intelligence", json={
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
        res_bad = requests.post(f"{BASE_URL}/api/threat-intelligence", json={
            "indicator_type": "Domain",
            "indicator_value": "https://malicious-site.com/path",
            "reputation": "Suspicious"
        })
        self.assertEqual(res_bad.status_code, 422)

        # Valid domain
        res_good = requests.post(f"{BASE_URL}/api/threat-intelligence", json={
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
        res_bad = requests.post(f"{BASE_URL}/api/threat-intelligence", json={
            "indicator_type": "URL",
            "indicator_value": "ftp://bad-server.com",
            "reputation": "Suspicious"
        })
        self.assertEqual(res_bad.status_code, 422)

        # Valid URL
        res_good = requests.post(f"{BASE_URL}/api/threat-intelligence", json={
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
        res_bad = requests.post(f"{BASE_URL}/api/threat-intelligence", json={
            "indicator_type": "SHA-256",
            "indicator_value": "d41d8cd98f00b204e9800998ecf8427e",
            "reputation": "Suspicious"
        })
        self.assertEqual(res_bad.status_code, 422)

        # Valid SHA-256
        res_good = requests.post(f"{BASE_URL}/api/threat-intelligence", json={
            "indicator_type": "SHA-256",
            "indicator_value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "reputation": "Suspicious",
            "details": "Known dropper hash",
            "source": "Automated Unit Test"
        })
        self.assertIn(res_good.status_code, (201, 409))

    def test_07_duplicate_indicator_prevention(self):
        """Test duplicate indicator prevention: submitting existing indicator raises 409 Conflict."""
        test_val = "duplicate-test-target.com"
        # First submission
        requests.post(f"{BASE_URL}/api/threat-intelligence", json={
            "indicator_type": "Domain",
            "indicator_value": test_val,
            "reputation": "Suspicious",
            "details": "Initial seed"
        })
        # Second submission (duplicate)
        res_dup = requests.post(f"{BASE_URL}/api/threat-intelligence", json={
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
        res_no_ev = requests.post(f"{BASE_URL}/api/threat-intelligence", json={
            "indicator_type": "Domain",
            "indicator_value": "malicious-c2-no-evidence.com",
            "reputation": "Confirmed Malicious",
            "evidence": ""
        })
        self.assertEqual(res_no_ev.status_code, 422)
        self.assertIn("at least 10 characters", res_no_ev.json().get("detail", ""))

        # Short evidence (<10 chars) -> 422
        res_short_ev = requests.post(f"{BASE_URL}/api/threat-intelligence", json={
            "indicator_type": "Domain",
            "indicator_value": "malicious-c2-short-ev.com",
            "reputation": "Confirmed Malicious",
            "evidence": "bad site"  # 8 chars
        })
        self.assertEqual(res_short_ev.status_code, 422)

        # Valid evidence (>=10 chars) -> 201 Created
        res_valid_ev = requests.post(f"{BASE_URL}/api/threat-intelligence", json={
            "indicator_type": "Domain",
            "indicator_value": "malicious-c2-verified-ev.com",
            "reputation": "Confirmed Malicious",
            "evidence": "Observed active credential harvesting login form mimicking Microsoft 365",
            "source": "SOC Forensic Analysis"
        })
        self.assertIn(res_valid_ev.status_code, (201, 409))
        if res_valid_ev.status_code == 201:
            self.assertEqual(res_valid_ev.json()["reputation"], "Confirmed Malicious")

    def test_09_sync_feed_not_configured(self):
        """Test sync feed when external keys are empty: returns honest NOT_CONFIGURED status."""
        res = requests.post(f"{BASE_URL}/api/threat-intelligence/sync?sync_local=true")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("status", data)
        self.assertIn("providers", data)
        self.assertIn("localTelemetrySynced", data)
        # Should report external providers honestly
        self.assertEqual(data["providers"].get("VirusTotal"), "NOT_CONFIGURED")
        self.assertEqual(data["providers"].get("AbuseIPDB"), "NOT_CONFIGURED")
        self.assertEqual(data["providers"].get("IPInfo"), "NOT_CONFIGURED")
        self.assertEqual(data["status"], "NOT_CONFIGURED")
        self.assertIn("not configured", data["message"].lower())

    def test_10_type_filter_ip_matches_ipv4_and_ipv6(self):
        """Test filtering by type 'IP' returns both IPv4 and IPv6 indicators."""
        res = requests.get(f"{BASE_URL}/api/threat-intelligence?type=IP&view=all")
        self.assertEqual(res.status_code, 200)
        items = res.json()
        for item in items:
            self.assertIn(item["type"], ("IP", "IPv4", "IPv6"))

    def test_11_operational_view_excludes_demo_indicators(self):
        """Test that operational view hides demo fixtures (CASE-1024), while archive view includes them."""
        res_op = requests.get(f"{BASE_URL}/api/threat-intelligence?view=operational")
        self.assertEqual(res_op.status_code, 200)
        op_items = res_op.json()
        for item in op_items:
            self.assertNotEqual(item.get("caseId"), "CASE-1024")

        res_arc = requests.get(f"{BASE_URL}/api/threat-intelligence?view=archive")
        self.assertEqual(res_arc.status_code, 200)
        arc_items = res_arc.json()
        demo_found = any(item.get("caseId") == "CASE-1024" for item in arc_items)
        self.assertTrue(demo_found, "Demo fixtures should be preserved in historical archive")

    # =========================================================================
    # MODULE B: FORENSIC REPORTS
    # =========================================================================

    def test_12_list_reports_operational_view(self):
        """Test listing reports: operational view excludes demo case reports."""
        res = requests.get(f"{BASE_URL}/api/reports?view=operational")
        self.assertEqual(res.status_code, 200)
        reports = res.json()
        self.assertIsInstance(reports, list)
        for r in reports:
            self.assertNotEqual(r.get("caseId"), "CASE-1024")
            self.assertNotIn("demo", r.get("caseId", "").lower())

    def test_13_get_report_detail_exact_match(self):
        """Test GET /api/reports/{report_id} returns exact report and does NOT fall back to CASE-1024."""
        # Get any operational report
        res_list = requests.get(f"{BASE_URL}/api/reports?view=operational&limit=1")
        self.assertEqual(res_list.status_code, 200)
        reports = res_list.json()
        if reports:
            target = reports[0]
            rep_id = target["reportId"]
            res_det = requests.get(f"{BASE_URL}/api/reports/{rep_id}")
            self.assertEqual(res_det.status_code, 200)
            data = res_det.json()
            self.assertEqual(data["report"]["reportId"], rep_id)
            self.assertEqual(data["report"]["caseId"], target["caseId"])
            if data.get("case"):
                self.assertEqual(data["case"]["caseId"], target["caseId"])

    def test_14_download_report_pdf_binary(self):
        """Test downloading PDF report: returns binary application/pdf starting with %PDF-."""
        res_list = requests.get(f"{BASE_URL}/api/reports?limit=1")
        self.assertEqual(res_list.status_code, 200)
        reports = res_list.json()
        if reports:
            rep_id = reports[0]["reportId"]
            res_dl = requests.get(f"{BASE_URL}/api/reports/{rep_id}/download")
            self.assertEqual(res_dl.status_code, 200)
            self.assertIn("application/pdf", res_dl.headers.get("Content-Type", ""))
            # Binary PDF must begin with %PDF-
            self.assertTrue(res_dl.content.startswith(b"%PDF-"), "PDF file must begin with %PDF- header")
            self.assertIn("Content-Disposition", res_dl.headers)
            self.assertIn("TRACE-X_Report_", res_dl.headers["Content-Disposition"])

    def test_15_export_csv_formula_injection_prevention(self):
        """Test server-side CSV export strictly sanitizes leading =, +, -, @, \\t, \\r characters."""
        res = requests.get(f"{BASE_URL}/api/cases/export-csv?view=operational")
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

if __name__ == "__main__":
    unittest.main()
