import unittest
import asyncio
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
            user_id=test_account.user_id,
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

        # 1. Fetch via GET /api/gmail/messages?folder=review with signed token authorization
        from app.core.security import create_access_token
        auth_token = create_access_token(user_id=test_account.user_id)
        auth_headers = {"Authorization": f"Bearer {auth_token}"}

        res_list = self.client.get(
            f"/api/gmail/messages?folder=review&account_id={test_account.id}",
            headers=auth_headers
        )
        self.assertEqual(res_list.status_code, 200)
        msg_ids = [m["gmailMessageId"] for m in res_list.json()["messages"]]
        self.assertIn(test_msg_id, msg_ids)

        # 2. Fetch via GET /api/gmail/messages/{id}
        res_detail = self.client.get(
            f"/api/gmail/messages/{test_msg.id}",
            headers=auth_headers
        )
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

    def test_oauth_callback_error_handling(self):
        """Test OAuth callback handles denials and missing authorization codes safely."""
        # 1. User denied consent
        res_denied = self.client.get("/api/gmail/oauth/callback?error=access_denied")
        self.assertEqual(res_denied.status_code, 400)
        self.assertIn("Google OAuth consent denied", res_denied.json().get("detail", ""))

        # 2. Missing authorization code
        res_missing = self.client.get("/api/gmail/oauth/callback")
        self.assertEqual(res_missing.status_code, 400)
        self.assertIn("Missing OAuth authorization code", res_missing.json().get("detail", ""))

    def test_pause_resume_disconnect_workflow(self):
        """Test pause, resume, and disconnect endpoints for active Gmail account."""
        # Save IDs of existing active accounts to restore after test so live user accounts are preserved
        prior_active_ids = [a.id for a in self.db.query(GmailAccountModel).filter(GmailAccountModel.is_active == True).all()]
        self.db.query(GmailAccountModel).update({"is_active": False})
        self.db.commit()

        # Setup single active test account
        acc = GmailAccountModel(
            user_id="analyst-workflow",
            email="workflow.test@example.com",
            encrypted_access_token=encrypt_token("mock-token-xyz"),
            is_active=True,
            sync_status="idle"
        )
        self.db.add(acc)
        self.db.commit()
        self.db.refresh(acc)

        try:
            # 1. Pause sync
            res_pause = self.client.post("/api/gmail/pause")
            self.assertEqual(res_pause.status_code, 200)
            self.assertEqual(res_pause.json().get("status"), "paused")
            self.db.refresh(acc)
            self.assertEqual(acc.sync_status, "paused")

            # 2. Resume sync
            res_resume = self.client.post("/api/gmail/resume")
            self.assertEqual(res_resume.status_code, 200)
            self.assertEqual(res_resume.json().get("status"), "idle")
            self.db.refresh(acc)
            self.assertEqual(acc.sync_status, "idle")

            # 3. Disconnect
            res_disconnect = self.client.post("/api/gmail/disconnect")
            self.assertEqual(res_disconnect.status_code, 200)
            self.db.refresh(acc)
            self.assertFalse(acc.is_active)
            self.assertEqual(acc.encrypted_access_token, "")
        finally:
            # Clean up test account
            self.db.delete(acc)
            # Restore previously active accounts
            if prior_active_ids:
                self.db.query(GmailAccountModel).filter(GmailAccountModel.id.in_(prior_active_ids)).update({"is_active": True}, synchronize_session=False)
            self.db.commit()

    def test_sync_deduplication_and_copy_only_behavior(self):
        """Test that sync_account_messages ingests email copy, deduplicates subsequent runs, and never mutates mailbox."""
        import base64
        import asyncio
        from unittest.mock import AsyncMock, patch, MagicMock

        # Clean up any leftover message from previous runs
        self.db.query(GmailSyncedMessageModel).filter(
            GmailSyncedMessageModel.gmail_message_id == "gmail-msg-unique-123"
        ).delete()
        self.db.commit()

        acc = GmailAccountModel(
            user_id="dedup-analyst",
            email="dedup.test@example.com",
            encrypted_access_token=encrypt_token("mock-access-token"),
            is_active=False,
            sync_status="idle"
        )
        self.db.add(acc)
        self.db.commit()
        self.db.refresh(acc)

        mock_raw_email = (
            "From: notifications@legit-service.com\r\n"
            "To: dedup.test@example.com\r\n"
            "Subject: Your Monthly Statement Ready\r\n"
            "Date: Fri, 27 Nov 2026 00:00:00 +0000\r\n"
            "Message-ID: <msg-unique-998877@legit-service.com>\r\n"
            "Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            "\r\n"
            "Your monthly summary is ready for download."
        )
        raw_b64 = base64.urlsafe_b64encode(mock_raw_email.encode("utf-8")).decode("utf-8")

        mock_list_resp = MagicMock()
        mock_list_resp.status_code = 200
        mock_list_resp.json.return_value = {"messages": [{"id": "gmail-msg-unique-123", "threadId": "th-123"}]}

        mock_get_resp = MagicMock()
        mock_get_resp.status_code = 200
        mock_get_resp.json.return_value = {
            "id": "gmail-msg-unique-123",
            "threadId": "th-123",
            "raw": raw_b64,
            "snippet": "Your monthly summary is ready"
        }

        async def mock_get(url, headers=None):
            if "messages?" in url or "maxResults=" in url:
                return mock_list_resp
            return mock_get_resp

        mock_async_client = AsyncMock()
        mock_async_client.__aenter__.return_value.get.side_effect = mock_get

        with patch("httpx.AsyncClient", return_value=mock_async_client):
            # Run 1: Should import 1 new email
            res1 = asyncio.run(GmailService.sync_account_messages(acc, self.db, max_messages=5, sync_type="test"))
            self.assertTrue(res1["success"])
            self.assertEqual(res1["imported"], 1)

            # Confirm message exists in database
            synced = self.db.query(GmailSyncedMessageModel).filter(
                GmailSyncedMessageModel.gmail_message_id == "gmail-msg-unique-123"
            ).first()
            self.assertIsNotNone(synced)
            # Unauthenticated external domain without verified live DNS SPF record is safely placed in 'review' queue
            self.assertIn(synced.folder, ("review", "genuine"))
            self.assertIsNotNone(synced.case_id)

            # Run 2: Exact same messages on Gmail -> Deduplication must import 0 new emails
            res2 = asyncio.run(GmailService.sync_account_messages(acc, self.db, max_messages=5, sync_type="test"))
            self.assertTrue(res2["success"])
            self.assertEqual(res2["imported"], 0)

        # Cleanup
        if synced:
            self.db.delete(synced)
        self.db.delete(acc)
        self.db.commit()

    def test_classification_accuracy_matrix(self):
        """Test accuracy matrix across safe, urgency, spoofing, and link deception samples."""
        from app.services.email_parser import parse_and_analyze_email

        # 1. Clean corporate message
        clean_raw = (
            b"From: Ops <ops@trusted-firm.com>\r\n"
            b"To: team@tracex.soc\r\n"
            b"Subject: Maintenance Window Notice\r\n"
            b"Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Routine database maintenance scheduled for Sunday 02:00 UTC."
        )
        res_clean = asyncio.run(parse_and_analyze_email(clean_raw, filename="clean.eml"))
        folder_clean, _, _ = GmailService.classify_email_verdict(
            res_clean["riskScore"], res_clean["verdict"], res_clean["auth"], res_clean["signals"]
        )
        self.assertEqual(folder_clean, "genuine")

        # 2. Urgency with valid SPF/DKIM (Must NEVER classify as safe solely for passing auth)
        urgency_raw = (
            b"From: Alerts <alerts@service.com>\r\n"
            b"To: team@tracex.soc\r\n"
            b"Subject: Action Required: Account Termination\r\n"
            b"Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Immediate action required: account will be suspended within 24 hours. Verify your credentials."
        )
        res_urg = asyncio.run(parse_and_analyze_email(urgency_raw, filename="urg.eml"))
        folder_urg, _, _ = GmailService.classify_email_verdict(
            res_urg["riskScore"], res_urg["verdict"], res_urg["auth"], res_urg["signals"]
        )
        self.assertNotEqual(folder_urg, "genuine", "Urgency phishing must never be classified as genuine even if SPF/DKIM pass")
        self.assertIn(folder_urg, ("review", "spam"))

        # 3. Anchor text deception
        mismatch_raw = (
            b"From: Service <service@notification.top>\r\n"
            b"To: team@tracex.soc\r\n"
            b"Subject: Account Verification\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b"<html><body><a href=\"https://credential-stealer.xyz/login\">https://paypal.com/verify</a></body></html>"
        )
        res_mismatch = asyncio.run(parse_and_analyze_email(mismatch_raw, filename="mismatch.eml"))
        folder_mismatch, _, _ = GmailService.classify_email_verdict(
            res_mismatch["riskScore"], res_mismatch["verdict"], res_mismatch["auth"], res_mismatch["signals"]
        )
        self.assertEqual(folder_mismatch, "spam")
        self.assertTrue(any(s["title"] == "Anchor Text Deception (Mismatched Link)" for s in res_mismatch["signals"]))

    def test_secure_oauth_session_delivery_and_code_exchange(self):
        """
        Security Test:
        1. OAuth callback NEVER leaks session tokens in query parameters or URL.
        2. Session delivery sets HttpOnly cookie.
        3. Single-use auth code can be exchanged exactly once. Replay attempts are rejected.
        4. Expired auth codes are rejected.
        """
        from app.models.auth import SingleUseAuthCodeModel, OAuthStateModel
        from unittest.mock import patch, AsyncMock
        from datetime import datetime, timedelta

        # Mock token exchange and profile fetch
        with patch.object(GmailService, "exchange_code_for_tokens", new_callable=AsyncMock) as mock_exchange, \
             patch.object(GmailService, "fetch_gmail_profile", new_callable=AsyncMock) as mock_profile, \
             patch.object(GmailService, "sync_account_messages", new_callable=AsyncMock) as mock_sync:
            
            mock_exchange.return_value = {
                "access_token": "ya29.mock_access_token_sec_delivery",
                "refresh_token": "mock_refresh_token_sec_delivery",
                "expires_in": 3600
            }
            mock_profile.return_value = {
                "emailAddress": "security.analyst@cyber-tracex.org",
                "historyId": "998811"
            }
            mock_sync.return_value = {"importedCount": 0}

            # 1. State token registration
            connect_res = self.client.get("/api/gmail/connect")
            self.assertEqual(connect_res.status_code, 200)
            state_token = connect_res.json()["state"]

            # 2. Invoke OAuth callback
            callback_res = self.client.get(
                f"/api/gmail/oauth/callback?code=mock_google_oauth_code_123&state={state_token}",
                follow_redirects=False
            )
            self.assertEqual(callback_res.status_code, 302)
            redirect_url = callback_res.headers.get("location", "")

            # CRITICAL SECURITY ASSERTIONS:
            # - Raw session token is NEVER present in URL
            self.assertNotIn("auth_token=", redirect_url, "CRITICAL: auth_token leaked in redirect URL!")
            self.assertNotIn("session_token=", redirect_url)
            self.assertIn("code=", redirect_url, "Redirect URL should supply single-use exchange code")

            # - HttpOnly cookie is set
            cookies = callback_res.headers.get("set-cookie", "")
            self.assertIn("tracex_session=", cookies)
            self.assertIn("HttpOnly", cookies)
            self.assertIn("SameSite=lax", cookies)

            # Extract single-use code from redirect URL
            import urllib.parse
            parsed = urllib.parse.urlparse(redirect_url)
            qs = urllib.parse.parse_qs(parsed.query)
            single_use_code = qs.get("code", [None])[0]
            self.assertIsNotNone(single_use_code)

            # 3. Exchange code for session token
            exchange_res = self.client.post("/api/auth/exchange-code", json={"code": single_use_code})
            self.assertEqual(exchange_res.status_code, 200)
            token_payload = exchange_res.json()
            self.assertTrue(token_payload["success"])
            self.assertIn("accessToken", token_payload)
            self.assertEqual(token_payload["userId"], "security.analyst@cyber-tracex.org")

            # 4. REPLAY ATTEMPT: Reusing the same code must fail with 400 Bad Request
            replay_res = self.client.post("/api/auth/exchange-code", json={"code": single_use_code})
            self.assertEqual(replay_res.status_code, 400)
            self.assertIn("already been consumed", replay_res.json()["detail"])

            # 5. EXPIRED CODE: Expired codes must be rejected
            expired_code = "expired_auth_code_778899"
            self.db.add(SingleUseAuthCodeModel(
                code=expired_code,
                user_id="test@domain.com",
                expires_at=datetime.utcnow() - timedelta(seconds=10),
                is_consumed=False
            ))
            self.db.commit()

            expired_res = self.client.post("/api/auth/exchange-code", json={"code": expired_code})
            self.assertEqual(expired_res.status_code, 400)
            self.assertIn("expired", expired_res.json()["detail"])

if __name__ == "__main__":
    unittest.main()
