import unittest
from datetime import datetime
from fastapi.testclient import TestClient

from app.main import app
from app.db.session import SessionLocal
from app.core.encryption import encrypt_token, decrypt_token
from app.services.gmail_service import GmailService
from app.models.gmail import GmailAccountModel, GmailSyncedMessageModel, GmailSyncLogModel
from app.models.audit import AuditLogModel

class TestGmailIntegration(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        self.db = SessionLocal()

    def tearDown(self):
        self.db.close()

    def test_token_encryption_and_decryption(self):
        """Test that Fernet token encryption correctly encrypts and restores OAuth tokens."""
        raw_token = "ya29.a0AfH6SMD_mock_google_oauth_access_token_trace_x_secret_123456"
        encrypted = encrypt_token(raw_token)

        self.assertNotEqual(raw_token, encrypted)
        self.assertIsInstance(encrypted, str)
        self.assertTrue(len(encrypted) > 20)

        decrypted = decrypt_token(encrypted)
        self.assertEqual(raw_token, decrypted)

        # Empty token handles cleanly
        self.assertEqual(encrypt_token(""), "")
        self.assertEqual(decrypt_token(""), "")

    def test_html_sanitizer_removes_dangerous_tags(self):
        """Test that HTML sanitizer strips scripts, iframes, and javascript: exploits."""
        dirty_html = (
            "<div>"
            "<h1>Phishing Alert</h1>"
            "<script>evil_payload();</script>"
            "<iframe src='http://malicious.site/exploit'></iframe>"
            "<a href='javascript:stealCookies()' onclick='attack()'>Click here</a>"
            "<p>Normal message body text</p>"
            "<object data='malware.swf'></object>"
            "</div>"
        )

        sanitized = GmailService.sanitize_email_html(dirty_html)

        self.assertNotIn("<script", sanitized.lower())
        self.assertNotIn("evil_payload", sanitized)
        self.assertNotIn("<iframe", sanitized.lower())
        self.assertNotIn("malicious.site", sanitized)
        self.assertNotIn("javascript:", sanitized.lower())
        self.assertNotIn("onclick", sanitized.lower())
        self.assertNotIn("<object", sanitized.lower())
        self.assertIn("Normal message body text", sanitized)
        self.assertIn("Phishing Alert", sanitized)

    def test_email_classification_logic(self):
        """Test the 3-state classification: spam, genuine, and review required."""
        # 1. High risk/critical threat -> spam
        folder, display_verdict, reason = GmailService.classify_email_verdict(
            risk_score=85,
            verdict="Critical Threat",
            auth_summary={"spf": {"status": "FAIL"}, "dkim": {"status": "FAIL"}, "dmarc": {"status": "FAIL"}},
            signals=[{"id": "sig-1"}] * 5
        )
        self.assertEqual(folder, "spam")
        self.assertIn("spam", reason.lower())

        # 2. Safe email with valid authentication -> genuine
        folder, display_verdict, reason = GmailService.classify_email_verdict(
            risk_score=15,
            verdict="Likely Safe",
            auth_summary={"spf": {"status": "PASS"}, "dkim": {"status": "PASS"}, "dmarc": {"status": "PASS"}},
            signals=[]
        )
        self.assertEqual(folder, "genuine")
        self.assertIn("genuine", reason.lower())

        # 3. Inconclusive/suspicious email -> review required
        folder, display_verdict, reason = GmailService.classify_email_verdict(
            risk_score=45,
            verdict="Suspicious",
            auth_summary={"spf": {"status": "PASS"}, "dkim": {"status": "FAIL"}, "dmarc": {"status": "NEUTRAL"}},
            signals=[{"id": "sig-1"}, {"id": "sig-2"}]
        )
        self.assertEqual(folder, "review")
        self.assertIn("review", reason.lower())

        # 4. Low risk score but failed authentication -> routes to review, never genuine
        folder, display_verdict, reason = GmailService.classify_email_verdict(
            risk_score=20,
            verdict="Likely Safe",
            auth_summary={"spf": {"status": "FAIL"}, "dkim": {"status": "FAIL"}, "dmarc": {"status": "FAIL"}},
            signals=[]
        )
        self.assertEqual(folder, "review")
        self.assertIn("authentication", reason.lower())

    def test_gmail_connect_endpoint(self):
        """Test GET /api/gmail/connect returns valid OAuth URL and copy-only declarations."""
        response = self.client.get("/api/gmail/connect")
        self.assertEqual(response.status_code, 200)
        data = response.json()

        self.assertIn("authUrl", data)
        self.assertIn("accounts.google.com/o/oauth2/v2/auth", data["authUrl"])
        self.assertIn("scope", data)
        self.assertEqual(data["scope"], "https://www.googleapis.com/auth/gmail.readonly")
        self.assertTrue(data["copyOnlyMode"])
        self.assertIn("COPY-ONLY mode", data["privacyNotice"])

    def test_gmail_status_endpoint(self):
        """Test GET /api/gmail/status returns accurate connection telemetry."""
        response = self.client.get("/api/gmail/status")
        self.assertEqual(response.status_code, 200)
        data = response.json()

        self.assertIn("connected", data)
        self.assertIn("totalSynced", data)
        self.assertIn("spamCount", data)
        self.assertIn("genuineCount", data)
        self.assertIn("reviewCount", data)
        self.assertIn("copyOnlyMode", data)
        self.assertTrue(data["copyOnlyMode"])

    def test_synced_message_creation_and_reclassification(self):
        """Test creating a mock synced message in database, fetching it, and reclassifying folder."""
        # Ensure test account
        test_account = self.db.query(GmailAccountModel).filter(GmailAccountModel.email == "test.analyst@example.com").first()
        if not test_account:
            test_account = GmailAccountModel(
                user_id="test-analyst-1",
                email="test.analyst@example.com",
                encrypted_access_token=encrypt_token("mock-token"),
                is_active=True,
                sync_status="idle"
            )
            self.db.add(test_account)
            self.db.commit()
            self.db.refresh(test_account)

        # Create a test synced message in review folder
        test_msg_id = f"test-gmail-msg-{int(datetime.now().timestamp())}"
        test_msg = GmailSyncedMessageModel(
            id=f"synced-{test_msg_id}",
            gmail_message_id=test_msg_id,
            account_id=test_account.id,
            sender="billing@suspicious-bank-verify.com",
            subject="Urgent: Invoice #98421 Past Due",
            snippet="Please verify your banking credentials to settle account.",
            date="Today, 18:00 UTC",
            folder="review",
            risk_score=55,
            verdict="Suspicious",
            body_plain="Please verify your banking credentials immediately.",
            body_html="<p>Please verify your banking credentials immediately.</p>",
            attachments_json=[]
        )
        self.db.add(test_msg)
        self.db.commit()
        self.db.refresh(test_msg)

        # 1. Fetch via GET /api/gmail/messages?folder=review
        res_list = self.client.get("/api/gmail/messages?folder=review")
        self.assertEqual(res_list.status_code, 200)
        msg_ids = [m["gmailMessageId"] for m in res_list.json()["messages"]]
        self.assertIn(test_msg_id, msg_ids)

        # 2. Fetch via GET /api/gmail/messages/{id}
        res_detail = self.client.get(f"/api/gmail/messages/{test_msg.id}")
        self.assertEqual(res_detail.status_code, 200)
        detail_data = res_detail.json()
        self.assertEqual(detail_data["subject"], "Urgent: Invoice #98421 Past Due")
        self.assertEqual(detail_data["folder"], "review")

        # 3. Reclassify to 'spam' via POST /api/gmail/messages/{id}/reclassify
        res_reclass = self.client.post(
            f"/api/gmail/messages/{test_msg.id}/reclassify",
            json={"newFolder": "spam", "notes": "Confirmed phishing credential harvester by SOC analyst."}
        )
        self.assertEqual(res_reclass.status_code, 200)
        reclass_data = res_reclass.json()
        self.assertTrue(reclass_data["success"])
        self.assertEqual(reclass_data["folder"], "spam")
        self.assertTrue(reclass_data["userOverride"])

        # 4. Confirm message updated in database
        self.db.refresh(test_msg)
        self.assertEqual(test_msg.folder, "spam")
        self.assertTrue(test_msg.user_override)
        self.assertEqual(test_msg.user_corrected_folder, "spam")

        # 5. Clean up test record
        self.db.delete(test_msg)
        self.db.commit()

    def test_sync_history_endpoint(self):
        """Test GET /api/gmail/sync-history returns sync audit logs."""
        response = self.client.get("/api/gmail/sync-history?limit=10")
        self.assertEqual(response.status_code, 200)
        self.assertIsInstance(response.json(), list)

if __name__ == "__main__":
    unittest.main()
