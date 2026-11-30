import sys
import unittest
import asyncio
from unittest.mock import patch
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.db.session import get_db, Base
from app.models.case import CaseModel
from app.models.report import ReportModel
from app.models.gmail import GmailSyncedMessageModel
from app.services.assistant_tools import (
    TOOL_REGISTRY,
    execute_assistant_tool,
    get_application_context,
    get_dashboard_statistics,
    filter_gmail_messages,
    get_investigation_details,
    get_sync_status,
    get_evidence_records,
    list_forensic_reports
)
from app.services.report_generator import generate_case_pdf, generate_case_report
from app.services.ai_chat_service import process_chat_message


class TestAssistantToolsAndReports(unittest.TestCase):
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
        self.db = self.TestingSessionLocal()

    def tearDown(self):
        self.db.close()
        app.dependency_overrides.clear()

    def test_all_seventeen_tools_registered(self):
        """Verify all 17 specified assistant tools exist in TOOL_REGISTRY."""
        expected_tools = [
            "get_application_context",
            "get_dashboard_statistics",
            "search_gmail_messages",
            "filter_gmail_messages",
            "get_email_details",
            "summarize_email_collection",
            "get_investigation_details",
            "get_case_timeline",
            "get_ip_candidates",
            "get_geolocation_details",
            "get_evidence_records",
            "verify_evidence_hash",
            "list_forensic_reports",
            "generate_forensic_report",
            "get_sync_status",
            "get_recommended_actions",
            "get_application_health"
        ]
        self.assertGreaterEqual(len(TOOL_REGISTRY), 17)
        for t in expected_tools:
            self.assertIn(t, TOOL_REGISTRY, f"Tool '{t}' must be present in TOOL_REGISTRY")

    def test_get_application_context_tool(self):
        """Test get_application_context tool returns platform and inventory telemetry."""
        ctx = get_application_context(self.db, user_id="analyst-default")
        self.assertEqual(ctx["status"], "operational")
        self.assertIn("inventory", ctx)
        self.assertGreaterEqual(ctx["inventory"]["investigationCases"], 0)

    def test_get_dashboard_statistics_tool(self):
        """Test get_dashboard_statistics tool aggregates accurate metrics."""
        stats = get_dashboard_statistics(self.db, user_id="analyst-default")
        self.assertIn("criticalCount", stats)
        self.assertIn("suspiciousCount", stats)
        self.assertIn("likelySafeCount", stats)
        self.assertIn("totalInvestigations", stats)
        self.assertTrue(stats.get("isRealtimeLive"))

    def test_filter_gmail_messages_genuine(self):
        """Test filter_gmail_messages for folder='genuine' returns genuine messages."""
        genuine = filter_gmail_messages(self.db, folder="genuine")
        self.assertIsInstance(genuine, list)
        if genuine:
            for g in genuine:
                self.assertEqual(g.get("folder"), "genuine")
                self.assertLessEqual(g.get("riskScore", 100), 50)

    def test_pdf_report_binary_generation(self):
        """Test generate_case_pdf produces authentic binary PDF (%PDF-1.4)."""
        sample_case = {
            "caseId": "CASE-TEST-PDF",
            "verdict": "Critical Threat",
            "riskScore": 95,
            "subject": "Wire Transfer Phish",
            "from": "bad@attacker.com",
            "replyTo": "bad@attacker.com",
            "returnPath": "bad@attacker.com",
            "messageId": "<test@attacker.com>",
            "receivedTime": "Sun, 22 Nov 2026 12:45:10 +0000",
            "summary": "High confidence credential harvesting attempt.",
            "auth": {
                "spf": {"status": "fail", "summary": "IP not authorized"},
                "dkim": {"status": "fail", "summary": "No signature"},
                "dmarc": {"status": "fail", "summary": "Reject policy"}
            },
            "primaryInfrastructure": {
                "ip": "185.220.101.5",
                "city": "Berlin",
                "country": "Germany",
                "asn": "AS200000",
                "isp": "Bulletproof Hosting",
                "reverseDns": "tor-exit.net",
                "hosting": "Tor Exit Node"
            },
            "iocs": {
                "domains": ["attacker.com"],
                "ips": ["185.220.101.5"],
                "urls": ["http://attacker.com/login"]
            },
            "recommendedActions": [
                {"id": 1, "priority": "High", "action": "Block 185.220.101.5 on border firewall."}
            ]
        }
        pdf_bytes = generate_case_pdf(sample_case, "REP-2026-TEST", "SOC Analyst")
        self.assertTrue(pdf_bytes.startswith(b"%PDF-1."))
        self.assertGreater(len(pdf_bytes), 1000)

    def test_report_download_endpoint_returns_pdf(self):
        """Test GET /api/reports/{id}/download returns application/pdf for PDF reports."""
        # Generate a test report in DB
        sample_case = {
            "caseId": "CASE-DOWNLOAD-TEST",
            "verdict": "Likely Safe",
            "riskScore": 10,
            "subject": "Benign Newsletter",
            "summary": "Clean communication."
        }
        rep = generate_case_report(self.db, sample_case, report_format="PDF")
        rep_id = rep["reportId"]

        res = self.client.get(f"/api/reports/{rep_id}/download")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("content-type"), "application/pdf")
        self.assertTrue(res.content.startswith(b"%PDF-1."))
        self.assertIn("attachment", res.headers.get("content-disposition", ""))

    def test_assistant_genuine_emails_scenario(self):
        """Test chat assistant mandatory scenario: 'Give me only the genuine emails'."""
        res = asyncio.run(process_chat_message("Give me only the genuine emails", user_id="jahnava666@gmail.com"))
        self.assertEqual(res.get("mode"), "assistant_tool")
        self.assertEqual(res.get("tool_used"), "filter_gmail_messages")
        ans = res.get("answer") or res.get("response")
        self.assertIn("Genuine Emails", ans)
        # Should identify genuine emails passing RFC authentication
        self.assertIn("verified genuine email", ans)
        self.assertIn("Case Reference:", ans)
        # Verify action buttons
        actions = res.get("actions", [])
        self.assertTrue(any(a.get("action") == "navigate_case" for a in actions))

    def test_assistant_dashboard_stats_scenario(self):
        """Test chat assistant query: 'Show me dashboard statistics'."""
        res = asyncio.run(process_chat_message("Show me dashboard statistics"))
        self.assertEqual(res.get("mode"), "assistant_tool")
        self.assertEqual(res.get("tool_used"), "get_dashboard_statistics")
        ans = res.get("answer") or res.get("response")
        self.assertIn("Total Investigations", ans)
        self.assertIn("Critical Threats", ans)


if __name__ == "__main__":
    unittest.main()
