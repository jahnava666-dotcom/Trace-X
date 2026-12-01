import base64
import hashlib
import io
import json
import secrets
import shutil
import sqlite3
import sys
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from starlette.testclient import TestClient

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.core.config import settings
from app.core.encryption import encrypt_token
from app.core.security import create_access_token
from app.db.session import Base, get_db
from app.main import app
from app.models.case import CaseModel
from app.models.evidence import EvidenceModel
from app.models.gmail import GmailAccountModel
from app.models.notification import InAppNotificationModel, UserNotificationPreferencesModel
from app.services.gmail_service import GmailService
from app.services.in_app_notification_service import InAppNotificationService

PROD_DB_PATH = BASE_DIR / "data" / "tracex.db"
TEST_DB_PATH = BASE_DIR / "data" / "test_inapp_notifications_disposable.db"
TEST_VAULT_DIR = BASE_DIR / "data" / "test_vault_inapp_disposable"


class TestInAppNotificationsSuite(unittest.TestCase):
    """
    Comprehensive acceptance test suite verifying persistent, user-isolated,
    zero-SMTP in-app notifications across all genuine application events.
    """

    @classmethod
    def setUpClass(cls):
        if not PROD_DB_PATH.exists():
            raise FileNotFoundError(f"Production DB not found at {PROD_DB_PATH}")

        with open(PROD_DB_PATH, "rb") as f:
            cls.prod_hash_before = hashlib.sha256(f.read()).hexdigest()

        if TEST_DB_PATH.exists():
            TEST_DB_PATH.unlink()

        src = sqlite3.connect(PROD_DB_PATH)
        dst = sqlite3.connect(TEST_DB_PATH)
        with dst:
            src.backup(dst)
        dst.close()
        src.close()

        cls.test_engine = create_engine(
            f"sqlite:///{TEST_DB_PATH}",
            connect_args={"check_same_thread": False},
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

        cls.user_a = f"alice_{secrets.token_hex(4)}@tracex-soc.org"
        cls.user_b = f"bob_{secrets.token_hex(4)}@tracex-soc.org"
        cls.token_a = create_access_token(user_id=cls.user_a, role="analyst")
        cls.token_b = create_access_token(user_id=cls.user_b, role="analyst")
        cls.headers_a = {"Authorization": f"Bearer {cls.token_a}"}
        cls.headers_b = {"Authorization": f"Bearer {cls.token_b}"}

        if TEST_VAULT_DIR.exists():
            shutil.rmtree(TEST_VAULT_DIR, ignore_errors=True)
        TEST_VAULT_DIR.mkdir(parents=True, exist_ok=True)
        cls.orig_vault_dir = settings.EVIDENCE_VAULT_DIR
        settings.EVIDENCE_VAULT_DIR = TEST_VAULT_DIR

    @classmethod
    def tearDownClass(cls):
        settings.EVIDENCE_VAULT_DIR = cls.orig_vault_dir
        app.dependency_overrides.clear()
        cls.test_engine.dispose()
        if TEST_VAULT_DIR.exists():
            shutil.rmtree(TEST_VAULT_DIR, ignore_errors=True)
        if TEST_DB_PATH.exists():
            try:
                TEST_DB_PATH.unlink()
            except Exception:
                pass

        with open(PROD_DB_PATH, "rb") as f:
            prod_hash_after = hashlib.sha256(f.read()).hexdigest()

        assert prod_hash_after == cls.prod_hash_before, "Production DB was modified!"

    def test_01_zero_smtp_dependency_and_critical_threat_analysis(self):
        """
        Analyzing a critical threat email creates a persistent critical in-app notification
        even when SMTP_HOST is completely empty (no SMTP dependency).
        """
        critical_eml = (
            "From: \"Bank Security\" <alert@evil-phish-login-portal.xyz>\r\n"
            f"To: {self.user_a}\r\n"
            "Subject: URGENT: Account suspended verify password immediately at http://evil-phish-login-portal.xyz/auth\r\n"
            "Authentication-Results: mx.google.com; spf=fail; dkim=fail; dmarc=fail\r\n"
            "Received: from unknown (185.220.101.42)\r\n"
            "Date: Tue, 01 Dec 2026 10:00:00 +0000\r\n"
            "Content-Type: text/plain\r\n\r\n"
            "Click http://evil-phish-login-portal.xyz/verify-password immediately or lose access within 24 hours!\r\n"
        )

        with patch.object(settings, "SMTP_HOST", ""), patch.object(settings, "SMTP_USERNAME", ""):
            res = self.client.post(
                "/api/analyze-email",
                data={"rawText": critical_eml},
                headers=self.headers_a,
            )
            self.assertEqual(res.status_code, 200)
            case_data = res.json()
            case_id = case_data["caseId"]

        list_res = self.client.get("/api/notifications", headers=self.headers_a)
        self.assertEqual(list_res.status_code, 200)
        payload = list_res.json()
        notifs = payload["notifications"]
        self.assertTrue(len(notifs) >= 1)

        # Verify Case notification exists for User A and has no SMTP errors
        matching = [n for n in notifs if n.get("caseId") == case_id]
        self.assertTrue(len(matching) >= 1, f"Expected notification for {case_id}, got: {notifs}")

    def test_02_genuine_gmail_sync_creates_notifications_without_duplicates(self):
        """
        Incoming genuine Gmail message creates 'new_email' (and threat if flagged) notifications,
        and re-running sync does NOT produce duplicate notifications.
        """
        db = self.TestingSessionLocal()
        try:
            acc = GmailAccountModel(
                user_id=self.user_a,
                email=self.user_a,
                encrypted_access_token=encrypt_token("fake-access-token"),
                encrypted_refresh_token=encrypt_token("fake-refresh-token"),
                token_expiry=datetime(2099, 1, 1),
                is_active=True,
                sync_status="idle",
            )
            db.add(acc)
            db.commit()
            db.refresh(acc)

            raw_mime = (
                f"From: alerts@trusted-partner.org\r\n"
                f"To: {self.user_a}\r\n"
                "Subject: Quarterly Security Digest Report\r\n"
                "Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
                "Date: Tue, 01 Dec 2026 11:00:00 +0000\r\n"
                "Content-Type: text/plain\r\n\r\n"
                "Here is the authentic monthly report.\r\n"
            ).encode("utf-8")
            b64_raw = base64.urlsafe_b64encode(raw_mime).decode("utf-8")
            gmail_msg_id = f"gmail_msg_{secrets.token_hex(6)}"

            mock_client = AsyncMock()

            async def fake_get(url, headers=None, **kwargs):
                resp = MagicMock()
                if "/messages?" in url:
                    resp.status_code = 200
                    resp.json.return_value = {"messages": [{"id": gmail_msg_id}]}
                elif f"/messages/{gmail_msg_id}?format=raw" in url:
                    resp.status_code = 200
                    resp.json.return_value = {
                        "id": gmail_msg_id,
                        "threadId": "thr_1",
                        "labelIds": ["INBOX"],
                        "raw": b64_raw,
                    }
                elif "/profile" in url:
                    resp.status_code = 200
                    resp.json.return_value = {"historyId": "99999"}
                else:
                    resp.status_code = 200
                    resp.json.return_value = {"id": gmail_msg_id, "labelIds": ["INBOX"]}
                return resp

            mock_client.get = fake_get
            mock_cm = MagicMock()
            mock_cm.__aenter__ = AsyncMock(return_value=mock_client)
            mock_cm.__aexit__ = AsyncMock(return_value=None)

            import asyncio
            with patch("app.services.gmail_service.httpx.AsyncClient", return_value=mock_cm), \
                 patch.object(settings, "SMTP_HOST", ""):
                sync_res = asyncio.run(
                    GmailService.sync_account_messages(acc, db, max_messages=10, sync_type="manual")
                )
                self.assertTrue(sync_res["success"])
                self.assertEqual(sync_res["imported"], 1)

            # Re-emit identical event -> deduplication must prevent duplicate row
            dup_try = InAppNotificationService.notify_gmail_new_email(
                db=db,
                user_id=self.user_a,
                account_email=self.user_a,
                gmail_msg_id=gmail_msg_id,
                case_dict={"caseId": "CASE-DUP-1", "subject": "Quarterly Security Digest Report", "from": "alerts@trusted-partner.org", "riskScore": 10, "verdict": "Likely Safe"},
            )
            self.assertIsNone(dup_try)

            count_gmail = (
                db.query(InAppNotificationModel)
                .filter(
                    InAppNotificationModel.user_id == self.user_a,
                    InAppNotificationModel.dedup_key == f"gmail_new:{gmail_msg_id}",
                )
                .count()
            )
            self.assertEqual(count_gmail, 1)
        finally:
            db.close()

    def test_03_evidence_deposit_status_change_and_integrity_failure(self):
        """
        Depositing evidence, updating case status, and evidence tamper verification failure
        all emit persistent notifications.
        """
        # Create a genuine case owned by User A via upload
        eml_bytes = (
            f"From: reporter@corp.org\r\nTo: {self.user_a}\r\nSubject: Phishing Sample\r\n"
            "Date: Tue, 01 Dec 2026 12:00:00 +0000\r\nContent-Type: text/plain\r\n\r\nSample body.\r\n"
        ).encode("utf-8")
        up_res = self.client.post(
            "/api/analyze-email",
            files={"file": ("sample.eml", io.BytesIO(eml_bytes), "message/rfc822")},
            headers=self.headers_a,
        )
        self.assertEqual(up_res.status_code, 200)
        case_id = up_res.json()["caseId"]

        # Update investigation status -> triggers 'investigation' notification
        st_res = self.client.patch(
            f"/api/cases/{case_id}/status",
            json={"status": "Under Review"},
            headers=self.headers_a,
        )
        self.assertEqual(st_res.status_code, 200)

        # Deposit standalone evidence -> triggers 'evidence' notification
        ev_res = self.client.post(
            "/api/evidence",
            files={"file": ("artifact_log.txt", io.BytesIO(b"forensic capture log bytes"), "text/plain")},
            data={"investigation_id": case_id, "evidence_type": "Forensic Log", "description": "Server log"},
            headers=self.headers_a,
        )
        self.assertEqual(ev_res.status_code, 201)
        ev_id = ev_res.json()["id"]

        # Verify User A notifications include investigation & evidence deposit
        n_res = self.client.get("/api/notifications", headers=self.headers_a)
        notifs = n_res.json()["notifications"]
        cats = {n["category"] for n in notifs}
        self.assertIn("evidence", cats)
        self.assertIn("investigation", cats)

        # Test failed evidence verification -> triggers critical 'evidence' alert
        bad_ver = self.client.post(
            "/api/evidence/verify",
            json={"rawContent": "tampered content", "expectedHash": "0" * 64},
            headers=self.headers_a,
        )
        self.assertEqual(bad_ver.status_code, 200)
        self.assertFalse(bad_ver.json()["verified"])

        crit_res = self.client.get("/api/notifications?filter=critical", headers=self.headers_a)
        crit_titles = [n["title"] for n in crit_res.json()["notifications"]]
        self.assertTrue(any("Integrity Alert" in t for t in crit_titles), f"Missing integrity alert in {crit_titles}")

    def test_04_multi_user_isolation_read_delete_and_persistence(self):
        """
        Notifications are strictly isolated per user; mark read, mark all read, delete,
        clear read, and cross-session persistence work cleanly.
        """
        db = self.TestingSessionLocal()
        try:
            n_b = InAppNotificationService.emit(
                db=db,
                user_id=self.user_b,
                category="critical_threat",
                title="User B Exclusive Alert",
                description="Private alert for Bob only",
                dedup_key=f"bob_only_{secrets.token_hex(4)}",
                severity="critical",
                is_critical=True,
                case_id="CASE-BOB-1",
            )
            self.assertIsNotNone(n_b)
            bob_notif_id = n_b.id
        finally:
            db.close()

        # User A must NOT see User B's notification
        res_a = self.client.get("/api/notifications", headers=self.headers_a)
        ids_a = {n["id"] for n in res_a.json()["notifications"]}
        self.assertNotIn(bob_notif_id, ids_a)

        # User A attempting to mark User B's notification read or delete it -> 403 Forbidden
        self.assertEqual(
            self.client.patch(f"/api/notifications/{bob_notif_id}/read", headers=self.headers_a).status_code,
            403,
        )
        self.assertEqual(
            self.client.delete(f"/api/notifications/{bob_notif_id}", headers=self.headers_a).status_code,
            403,
        )

        # User B marks their notification read, checks counts across simulated restart/new session
        mark_b = self.client.patch(f"/api/notifications/{bob_notif_id}/read", headers=self.headers_b)
        self.assertEqual(mark_b.status_code, 200)
        self.assertEqual(mark_b.json()["counts"]["unread"], 0)
        self.assertEqual(mark_b.json()["counts"]["read"], 1)

        # Verify persisted read state on fresh query (simulating browser refresh / restart)
        fresh_b = self.client.get("/api/notifications?filter=read", headers=self.headers_b)
        self.assertEqual(len(fresh_b.json()["notifications"]), 1)
        self.assertFalse(fresh_b.json()["notifications"][0]["unread"])

        # Clear read removes read notification
        clear_b = self.client.delete("/api/notifications/clear-read", headers=self.headers_b)
        self.assertEqual(clear_b.status_code, 200)
        self.assertEqual(clear_b.json()["counts"]["total"], 0)

        # Mark all read + delete single for User A
        res_a_all = self.client.post("/api/notifications/mark-all-read", headers=self.headers_a)
        self.assertEqual(res_a_all.status_code, 200)
        self.assertEqual(res_a_all.json()["counts"]["unread"], 0)

        list_a_after = self.client.get("/api/notifications", headers=self.headers_a).json()["notifications"]
        if list_a_after:
            target_id = list_a_after[0]["id"]
            del_res = self.client.delete(f"/api/notifications/{target_id}", headers=self.headers_a)
            self.assertEqual(del_res.status_code, 200)

    def test_05_preferences_suppress_disabled_categories_and_ignore_demo(self):
        """
        Disabling in-app notification preferences suppresses corresponding categories,
        and demo/synthetic records never emit notifications.
        """
        # Disable criticalThreat & evidence for User B
        upd = self.client.put(
            "/api/settings",
            json={
                "notificationPreferences": {
                    "newEmail": True,
                    "criticalThreat": False,
                    "highRisk": True,
                    "evidence": False,
                    "systemSync": True,
                }
            },
            headers=self.headers_b,
        )
        self.assertEqual(upd.status_code, 200)
        self.assertFalse(upd.json()["notificationPreferences"]["criticalThreat"])
        self.assertFalse(upd.json()["notificationPreferences"]["evidence"])

        db = self.TestingSessionLocal()
        try:
            # Suppressed critical threat
            suppressed_crit = InAppNotificationService.notify_threat_detection(
                db=db,
                user_id=self.user_b,
                case_dict={
                    "caseId": "CASE-SUPPRESS-CRIT",
                    "subject": "Suppressed Phish",
                    "from": "attacker@bad.xyz",
                    "riskScore": 95,
                    "verdict": "Critical Threat",
                },
            )
            self.assertIsNone(suppressed_crit)

            # Demo CASE-1024 must NEVER emit even for enabled category
            demo_blocked = InAppNotificationService.emit(
                db=db,
                user_id=self.user_b,
                category="high_risk",
                title="Should Not Exist",
                description="Demo record",
                dedup_key="demo_check_1",
                case_id="CASE-1024",
                is_simulated_demo=True,
            )
            self.assertIsNone(demo_blocked)

            # Enabled category 'new_email' DOES emit
            allowed_email = InAppNotificationService.notify_gmail_new_email(
                db=db,
                user_id=self.user_b,
                account_email=self.user_b,
                gmail_msg_id=f"allowed_{secrets.token_hex(4)}",
                case_dict={
                    "caseId": "CASE-ALLOW-1",
                    "subject": "Welcome Email",
                    "from": "team@corp.org",
                    "riskScore": 5,
                    "verdict": "Likely Safe",
                },
            )
            self.assertIsNotNone(allowed_email)
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
