import unittest
from unittest.mock import patch, MagicMock
import sqlite3
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path
from starlette.testclient import TestClient

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.main import app
from app.db.session import get_db, Base
from app.core.config import settings
from app.models.settings import UserSettingsModel
from app.models.notification_outbox import NotificationOutboxModel
from app.models.case import CaseModel
from app.services.notification_service import NotificationService, validate_email_address, sanitize_header_value
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

PROD_DB_PATH = BASE_DIR / "data" / "tracex.db"
TEST_DB_PATH = BASE_DIR / "data" / "test_notifications_disposable.db"

class TestNotificationDeliverySuite(unittest.TestCase):
    """
    Exhaustive acceptance test suite for TRACE-X Email Notifications and Critical Threat Delivery.
    Covers all 15 required scenarios in complete isolation from production data.
    """

    @classmethod
    def setUpClass(cls):
        if not PROD_DB_PATH.exists():
            raise FileNotFoundError(f"Production DB not found at {PROD_DB_PATH}")

        # Baseline count on production DB
        conn = sqlite3.connect(PROD_DB_PATH)
        c = conn.cursor()
        c.execute("SELECT count(*) FROM user_settings")
        cls.baseline_prod_settings = c.fetchone()[0]
        c.execute("SELECT count(*) FROM notifications_outbox")
        cls.baseline_prod_outbox = c.fetchone()[0]
        conn.close()

        # Remove stale test DB
        if TEST_DB_PATH.exists():
            try:
                TEST_DB_PATH.unlink()
            except Exception:
                pass

        # Create isolated test snapshot using SQLite backup API
        src_conn = sqlite3.connect(PROD_DB_PATH)
        dst_conn = sqlite3.connect(TEST_DB_PATH)
        with dst_conn:
            src_conn.backup(dst_conn)
        dst_conn.close()
        src_conn.close()

        # Configure SQLAlchemy session override
        cls.test_engine = create_engine(
            f"sqlite:///{TEST_DB_PATH}",
            connect_args={"check_same_thread": False}
        )
        Base.metadata.create_all(bind=cls.test_engine)
        cls.TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=cls.test_engine)

        def override_get_db():
            db = cls.TestingSessionLocal()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = override_get_db
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        app.dependency_overrides.clear()
        if TEST_DB_PATH.exists():
            try:
                TEST_DB_PATH.unlink()
            except Exception:
                pass

        # Verify zero pollution of production DB
        conn = sqlite3.connect(PROD_DB_PATH)
        c = conn.cursor()
        c.execute("SELECT count(*) FROM user_settings")
        current_settings = c.fetchone()[0]
        c.execute("SELECT count(*) FROM notifications_outbox")
        current_outbox = c.fetchone()[0]
        conn.close()

        assert current_settings == cls.baseline_prod_settings, "Production user_settings polluted!"
        assert current_outbox == cls.baseline_prod_outbox, "Production notifications_outbox polluted!"

    def setUp(self):
        self.db = self.TestingSessionLocal()
        # Ensure default test user exists
        user = self.db.query(UserSettingsModel).filter(UserSettingsModel.user_id == "analyst-test-user").first()
        if not user:
            user = UserSettingsModel(
                user_id="analyst-test-user",
                full_name="Lead Forensic Analyst",
                email="lead.analyst@soc-tracex.internal",
                role="SOC Lead Tier 2",
                email_alerts=True,
                critical_alerts=True,
                theme="dark",
                auto_archive_evidence=True
            )
            self.db.add(user)
            self.db.commit()

    def tearDown(self):
        self.db.close()

    # -------------------------------------------------------------------------
    # Scenario 1: Email Alerts ON
    # -------------------------------------------------------------------------
    def test_01_email_alerts_on_queues_digest(self):
        """When Email Alerts is ON, completing a batch sync queues and dispatches a digest."""
        user = self.db.query(UserSettingsModel).filter(UserSettingsModel.user_id == "analyst-test-user").first()
        user.email_alerts = True
        self.db.commit()

        mock_config = {
            "host": "smtp.test.soc",
            "port": 587,
            "username": "user",
            "password": "pwd",
            "from_email": "alerts@tracex.soc",
            "use_tls": False,
            "use_ssl": False,
            "timeout": 5.0,
            "frontend_url": "http://localhost:5173"
        }

        with patch("smtplib.SMTP") as mock_smtp:
            server_instance = MagicMock()
            mock_smtp.return_value = server_instance

            sync_stats = {"imported": 3, "spam_count": 1, "genuine_count": 2, "review_count": 0}
            cases = [
                {"caseId": "CASE-DIGEST-1", "subject": "Invoice Attachment", "riskScore": 88, "verdict": "Critical Threat"},
                {"caseId": "CASE-DIGEST-2", "subject": "Newsletter", "riskScore": 12, "verdict": "Clean"}
            ]

            with patch.object(NotificationService, "get_smtp_config", return_value=mock_config):
                outbox_item = NotificationService.queue_batch_digest(
                    db=self.db,
                    sync_stats=sync_stats,
                    user_id="analyst-test-user",
                    case_summaries=cases,
                    sync_id="test_sync_batch_01"
                )

                self.assertIsNotNone(outbox_item)
                self.assertEqual(outbox_item.notification_type, "DIGEST")
                self.assertEqual(outbox_item.recipient_email, "lead.analyst@soc-tracex.internal")
                self.assertEqual(outbox_item.delivery_status, "SENT")
                self.assertTrue(server_instance.sendmail.called)

    # -------------------------------------------------------------------------
    # Scenario 2: Email Alerts OFF
    # -------------------------------------------------------------------------
    def test_02_email_alerts_off_suppresses_digest(self):
        """When Email Alerts is OFF, no digest is queued or sent."""
        user = self.db.query(UserSettingsModel).filter(UserSettingsModel.user_id == "analyst-test-user").first()
        user.email_alerts = False
        self.db.commit()

        sync_stats = {"imported": 5, "spam_count": 2, "genuine_count": 3, "review_count": 0}
        outbox_item = NotificationService.queue_batch_digest(
            db=self.db,
            sync_stats=sync_stats,
            user_id="analyst-test-user",
            case_summaries=[],
            sync_id="test_sync_batch_02"
        )
        self.assertIsNone(outbox_item)

    # -------------------------------------------------------------------------
    # Scenario 3: Critical Threat Alerts ON
    # -------------------------------------------------------------------------
    def test_03_critical_alerts_on_dispatches_qualifying_threat(self):
        """When Critical Threat Alerts is ON, risk_score > 80 triggers immediate notification."""
        user = self.db.query(UserSettingsModel).filter(UserSettingsModel.user_id == "analyst-test-user").first()
        user.critical_alerts = True
        self.db.commit()

        mock_config = {
            "host": "smtp.test.soc",
            "port": 587,
            "username": "user",
            "password": "pwd",
            "from_email": "alerts@tracex.soc",
            "use_tls": False,
            "use_ssl": False,
            "timeout": 5.0,
            "frontend_url": "http://localhost:5173"
        }

        with patch("smtplib.SMTP") as mock_smtp:
            server_instance = MagicMock()
            mock_smtp.return_value = server_instance

            case_data = {
                "caseId": "CASE-CRIT-99",
                "subject": "Wire Transfer Authorization Required",
                "from": "fraud@ceo-spoofed-domain.com",
                "riskScore": 92,
                "verdict": "Critical Threat",
                "signals": [{"title": "Executive Impersonation", "description": "Display name mismatch."}],
                "threatIntel": [{"indicator": "198.51.100.22", "type": "IPv4", "details": "Phishing relay"}]
            }

            with patch.object(NotificationService, "get_smtp_config", return_value=mock_config):
                outbox_item = NotificationService.queue_critical_threat_alert(
                    db=self.db,
                    case_data=case_data,
                    user_id="analyst-test-user"
                )

                self.assertIsNotNone(outbox_item)
                self.assertEqual(outbox_item.notification_type, "CRITICAL_ALERT")
                self.assertEqual(outbox_item.case_id, "CASE-CRIT-99")
                self.assertEqual(outbox_item.delivery_status, "SENT")
                self.assertIn("CASE-CRIT-99", outbox_item.subject)
                self.assertIn("92/100", outbox_item.subject)

    # -------------------------------------------------------------------------
    # Scenario 4: Critical Threat Alerts OFF
    # -------------------------------------------------------------------------
    def test_04_critical_alerts_off_suppresses_notification(self):
        """When Critical Threat Alerts is OFF, no notification is sent even if score is 99/100."""
        user = self.db.query(UserSettingsModel).filter(UserSettingsModel.user_id == "analyst-test-user").first()
        user.critical_alerts = False
        self.db.commit()

        case_data = {
            "caseId": "CASE-CRIT-OFF",
            "subject": "Severe Malware",
            "from": "bad@actor.com",
            "riskScore": 99,
            "verdict": "Critical Threat"
        }

        outbox_item = NotificationService.queue_critical_threat_alert(
            db=self.db,
            case_data=case_data,
            user_id="analyst-test-user"
        )
        self.assertIsNone(outbox_item)

    # -------------------------------------------------------------------------
    # Scenario 5: Actual Digest Generation
    # -------------------------------------------------------------------------
    def test_05_digest_content_and_formatting(self):
        """Validates digest subject, MIME structure, statistics, and case links."""
        sync_stats = {"imported": 10, "spam_count": 3, "genuine_count": 5, "review_count": 2}
        cases = [
            {"caseId": "CASE-101", "subject": "Account Suspension", "riskScore": 85, "verdict": "Malicious"},
            {"caseId": "CASE-102", "subject": "Team Meeting Notes", "riskScore": 5, "verdict": "Clean"}
        ]
        subj, text_body, html_body = NotificationService.format_digest_email(sync_stats, cases)

        self.assertIn("10 New Emails Triaged", subj)
        self.assertIn("CASE-101", text_body)
        self.assertIn("CASE-102", text_body)
        self.assertIn("?tab=investigations&caseId=CASE-101", text_body)
        self.assertIn("10", html_body)
        self.assertIn("3", html_body)  # Threats count
        self.assertIn("CASE-101", html_body)

    # -------------------------------------------------------------------------
    # Scenario 6: Actual Critical Alert Generation
    # -------------------------------------------------------------------------
    def test_06_critical_alert_content_and_formatting(self):
        """Validates critical alert subject, SOC branding, signals, and link."""
        case_data = {
            "caseId": "CASE-ALERT-FORMAT",
            "subject": "Payroll Direct Deposit Verification",
            "from": "hr-urgent@company-portal.xyz",
            "riskScore": 89,
            "verdict": "Phishing Dropper",
            "signals": [{"title": "DKIM Header Mismatch", "description": "Key invalidated."}],
            "threatIntel": [{"indicator": "evil.xyz", "type": "Domain", "details": "Known C2"}]
        }
        subj, text_body, html_body = NotificationService.format_critical_threat_email(case_data)

        self.assertIn("CASE-ALERT-FORMAT", subj)
        self.assertIn("Score: 89/100", subj)
        self.assertIn("hr-urgent@company-portal.xyz", text_body)
        self.assertIn("DKIM Header Mismatch", text_body)
        self.assertIn("evil.xyz", text_body)
        self.assertIn("?tab=investigations&caseId=CASE-ALERT-FORMAT", html_body)

    # -------------------------------------------------------------------------
    # Scenario 7: Risk Score Strictness (79 vs 80 vs 81)
    # -------------------------------------------------------------------------
    def test_07_strict_risk_threshold_79_80_81(self):
        """Score 79: NO alert. Score 80: NO alert. Score 81: ALERT dispatched."""
        user = self.db.query(UserSettingsModel).filter(UserSettingsModel.user_id == "analyst-test-user").first()
        user.critical_alerts = True
        self.db.commit()

        # Score 79: should NOT trigger
        case_79 = {"caseId": "CASE-SCORE-79", "subject": "Borderline 79", "riskScore": 79, "verdict": "Suspicious"}
        item_79 = NotificationService.queue_critical_threat_alert(self.db, case_79, user_id="analyst-test-user")
        self.assertIsNone(item_79, "Risk score 79 should not trigger critical alert")

        # Score 80: should NOT trigger (threshold is strictly riskScore > 80)
        case_80 = {"caseId": "CASE-SCORE-80", "subject": "Threshold Boundary 80", "riskScore": 80, "verdict": "Suspicious"}
        item_80 = NotificationService.queue_critical_threat_alert(self.db, case_80, user_id="analyst-test-user")
        self.assertIsNone(item_80, "Risk score 80 should not trigger critical alert (strict > 80 required)")

        # Score 81: MUST trigger
        case_81 = {"caseId": "CASE-SCORE-81", "subject": "Qualifying Threat 81", "riskScore": 81, "verdict": "Critical Threat"}
        with patch.object(NotificationService, "deliver_notification", return_value=True):
            item_81 = NotificationService.queue_critical_threat_alert(self.db, case_81, user_id="analyst-test-user")
            self.assertIsNotNone(item_81, "Risk score 81 must trigger critical alert")
            self.assertEqual(item_81.case_id, "CASE-SCORE-81")

    # -------------------------------------------------------------------------
    # Scenario 8: Duplicate Synchronization Prevention
    # -------------------------------------------------------------------------
    def test_08_duplicate_sync_digest_prevention(self):
        """Prevent multiple digests for the same batch sync ID."""
        user = self.db.query(UserSettingsModel).filter(UserSettingsModel.user_id == "analyst-test-user").first()
        user.email_alerts = True
        self.db.commit()

        sync_stats = {"imported": 2, "spam_count": 0, "genuine_count": 2, "review_count": 0}
        with patch.object(NotificationService, "deliver_notification", return_value=True):
            first = NotificationService.queue_batch_digest(
                db=self.db,
                sync_stats=sync_stats,
                user_id="analyst-test-user",
                case_summaries=[],
                sync_id="batch_unique_1001"
            )
            self.assertIsNotNone(first)

            # Second attempt with same sync_id must return existing record without re-dispatching
            second = NotificationService.queue_batch_digest(
                db=self.db,
                sync_stats=sync_stats,
                user_id="analyst-test-user",
                case_summaries=[],
                sync_id="batch_unique_1001"
            )
            self.assertEqual(first.id, second.id)

    # -------------------------------------------------------------------------
    # Scenario 9: Duplicate Critical Notification Prevention
    # -------------------------------------------------------------------------
    def test_09_duplicate_critical_notification_prevention(self):
        """Reanalyzing or resynchronizing the same case must not send duplicate alerts."""
        user = self.db.query(UserSettingsModel).filter(UserSettingsModel.user_id == "analyst-test-user").first()
        user.critical_alerts = True
        self.db.commit()

        case_data = {
            "caseId": "CASE-DEDUP-TEST",
            "subject": "Repeated Threat Ingest",
            "from": "spammer@repeat.com",
            "riskScore": 95,
            "verdict": "Critical Threat"
        }

        with patch.object(NotificationService, "deliver_notification", return_value=True):
            first = NotificationService.queue_critical_threat_alert(self.db, case_data, user_id="analyst-test-user")
            second = NotificationService.queue_critical_threat_alert(self.db, case_data, user_id="analyst-test-user")
            self.assertEqual(first.id, second.id, "Duplicate alert for same case should be rejected by idempotency key")

    # -------------------------------------------------------------------------
    # Scenario 10: SMTP Authentication Failure
    # -------------------------------------------------------------------------
    def test_10_smtp_auth_failure_handling(self):
        """SMTP authentication failure updates outbox to FAILED/RETRY with clear error message."""
        import smtplib

        mock_config = {
            "host": "smtp.test.soc",
            "port": 587,
            "username": "baduser",
            "password": "wrongpassword",
            "from_email": "alerts@tracex.soc",
            "use_tls": False,
            "use_ssl": False,
            "timeout": 5.0
        }

        with patch("smtplib.SMTP") as mock_smtp:
            server_instance = MagicMock()
            server_instance.login.side_effect = smtplib.SMTPAuthenticationError(535, b"5.7.8 Authentication credentials invalid")
            mock_smtp.return_value = server_instance

            success, msg_id, err = NotificationService.send_email_smtp(
                recipient_email="lead.analyst@soc-tracex.internal",
                subject="Auth Test",
                body_text="Body",
                body_html="<p>Body</p>",
                override_config=mock_config
            )

            self.assertFalse(success)
            self.assertIsNone(msg_id)
            self.assertIn("Authentication credentials invalid", err)

    # -------------------------------------------------------------------------
    # Scenario 11: Network Outage and Retry with Exponential Backoff
    # -------------------------------------------------------------------------
    def test_11_network_outage_and_exponential_backoff(self):
        """Network drop increments retry count and sets backoff timer."""
        import socket

        item = NotificationService.queue_notification(
            db=self.db,
            recipient_id="analyst-test-user",
            recipient_email="lead.analyst@soc-tracex.internal",
            notification_type="TEST",
            subject="Network Failure Test",
            body_text="Text",
            body_html="<p>Text</p>"
        )

        mock_config = {
            "host": "unreachable.smtp.relay",
            "port": 587,
            "use_tls": False,
            "use_ssl": False,
            "timeout": 2.0
        }

        with patch("smtplib.SMTP", side_effect=socket.timeout("Connection timed out")):
            delivered = NotificationService.deliver_notification(self.db, item, override_config=mock_config)
            self.assertFalse(delivered)
            self.assertEqual(item.delivery_status, "RETRY_SCHEDULED")
            self.assertEqual(item.retry_count, 1)
            self.assertIsNotNone(item.next_retry_at)
            self.assertIn("timed out", item.last_error)

    # -------------------------------------------------------------------------
    # Scenario 12: Backend Restart Crash Recovery
    # -------------------------------------------------------------------------
    def test_12_backend_restart_crash_recovery(self):
        """Stalled SENDING notifications from previous session are recovered and processed."""
        # Create a stalled notification simulating process kill while sending
        stalled = NotificationOutboxModel(
            id="notif_stalled_restart_01",
            recipient_id="analyst-test-user",
            recipient_email="lead.analyst@soc-tracex.internal",
            notification_type="TEST",
            idempotency_key="restart_recovery_test_01",
            subject="Crashed Job",
            body_text="Recover me",
            body_html="<p>Recover me</p>",
            delivery_status="SENDING",
            created_at=datetime.utcnow() - timedelta(minutes=10)
        )
        self.db.add(stalled)
        self.db.commit()

        with patch.object(NotificationService, "send_email_smtp", return_value=(True, "<msg-recovered@tracex.soc>", None)):
            mock_config = {"host": "smtp.test.soc"}
            results = NotificationService.process_outbox_queue(self.db, override_config=mock_config)
            self.assertGreaterEqual(results["processed"], 1)

            refreshed = self.db.query(NotificationOutboxModel).filter(NotificationOutboxModel.id == "notif_stalled_restart_01").first()
            self.assertEqual(refreshed.delivery_status, "SENT")
            self.assertEqual(refreshed.provider_message_id, "<msg-recovered@tracex.soc>")

    # -------------------------------------------------------------------------
    # Scenario 13: Multiple-User Notification Isolation
    # -------------------------------------------------------------------------
    def test_13_multi_user_notification_isolation(self):
        """User A's alerts dispatch to User A's email; User B's alerts dispatch to User B's email."""
        user_b = UserSettingsModel(
            user_id="analyst-user-b",
            full_name="Second Analyst",
            email="analyst.b@soc-tracex.internal",
            role="SOC Analyst Tier 1",
            email_alerts=True,
            critical_alerts=True,
            theme="light",
            auto_archive_evidence=True
        )
        self.db.add(user_b)
        self.db.commit()

        case_a = {"caseId": "CASE-USER-A", "subject": "Threat for Analyst A", "riskScore": 90, "verdict": "Critical Threat"}
        case_b = {"caseId": "CASE-USER-B", "subject": "Threat for Analyst B", "riskScore": 90, "verdict": "Critical Threat"}

        with patch.object(NotificationService, "deliver_notification", return_value=True):
            item_a = NotificationService.queue_critical_threat_alert(self.db, case_a, user_id="analyst-test-user")
            item_b = NotificationService.queue_critical_threat_alert(self.db, case_b, user_id="analyst-user-b")

            self.assertEqual(item_a.recipient_email, "lead.analyst@soc-tracex.internal")
            self.assertEqual(item_b.recipient_email, "analyst.b@soc-tracex.internal")
            self.assertNotEqual(item_a.recipient_email, item_b.recipient_email)

    # -------------------------------------------------------------------------
    # Scenario 14: Test Notification Delivery Endpoint & Honest NOT_CONFIGURED
    # -------------------------------------------------------------------------
    def test_14_test_notification_delivery_and_unconfigured_behavior(self):
        """Test notification reports honest NOT_CONFIGURED when host unset, and SUCCESS when mock accepts."""
        # When SMTP_HOST is unset: returns NOT_CONFIGURED
        with patch.object(settings, "SMTP_HOST", ""):
            res_unconfigured = NotificationService.send_test_notification(
                db=self.db,
                user_id="analyst-test-user",
                recipient_email="lead.analyst@soc-tracex.internal"
            )
            self.assertEqual(res_unconfigured["status"], "NOT_CONFIGURED")
            self.assertIn("unconfigured", res_unconfigured["message"].lower())

        # When SMTP_HOST is configured: dispatches and reports SUCCESS
        mock_config = {
            "host": "smtp.prod-relay.soc",
            "port": 587,
            "from_email": "alerts@tracex.soc",
            "use_tls": False,
            "use_ssl": False,
            "timeout": 5.0
        }
        with patch.object(NotificationService, "send_email_smtp", return_value=(True, "<msg-test-123@tracex.soc>", None)):
            res_success = NotificationService.send_test_notification(
                db=self.db,
                user_id="analyst-test-user",
                recipient_email="lead.analyst@soc-tracex.internal",
                override_config=mock_config
            )
            self.assertEqual(res_success["status"], "SUCCESS")
            self.assertEqual(res_success["providerMessageId"], "<msg-test-123@tracex.soc>")

    # -------------------------------------------------------------------------
    # Scenario 15: Settings Persistence After Refresh
    # -------------------------------------------------------------------------
    def test_15_notification_preferences_persist_in_database(self):
        """User preferences save to SQLite user_settings table and persist across queries."""
        # Turn Email Alerts OFF and Critical Alerts ON
        user = self.db.query(UserSettingsModel).filter(UserSettingsModel.user_id == "analyst-test-user").first()
        user.email_alerts = False
        user.critical_alerts = True
        self.db.commit()

        # Re-query in a fresh session simulating page reload
        fresh_session = self.TestingSessionLocal()
        reloaded_user = fresh_session.query(UserSettingsModel).filter(UserSettingsModel.user_id == "analyst-test-user").first()
        self.assertFalse(reloaded_user.email_alerts)
        self.assertTrue(reloaded_user.critical_alerts)
        fresh_session.close()

if __name__ == "__main__":
    unittest.main()
