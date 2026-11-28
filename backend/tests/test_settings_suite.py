import unittest
import sqlite3
import os
import sys
from pathlib import Path
from starlette.testclient import TestClient

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.main import app
from app.db.session import get_db
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

PROD_DB_PATH = BASE_DIR / "data" / "tracex.db"
TEST_DB_PATH = BASE_DIR / "data" / "test_settings_disposable.db"

class TestSettingsAndForensicEngineSuite(unittest.TestCase):
    """
    Comprehensive regression test suite for TRACE-X Settings, Analyst Profiles,
    Notification Alerts, Appearance Themes, Password Reset, and Forensic Engine Ingestion.
    
    Guarantees strict test isolation:
      - Operates exclusively on isolated test snapshot (test_settings_disposable.db).
      - Overrides FastAPI get_db dependency.
      - Never touches or pollutes production tracex.db.
    """

    @classmethod
    def setUpClass(cls):
        if not PROD_DB_PATH.exists():
            raise FileNotFoundError(f"Production DB not found at {PROD_DB_PATH}")

        # Baseline count on production DB
        conn = sqlite3.connect(PROD_DB_PATH)
        c = conn.cursor()
        c.execute("SELECT count(*) FROM user_settings")
        cls.baseline_prod_settings_count = c.fetchone()[0]
        c.execute("SELECT count(*) FROM audit_trail")
        cls.baseline_prod_audit_count = c.fetchone()[0]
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
        test_engine = create_engine(
            f"sqlite:///{TEST_DB_PATH}",
            connect_args={"check_same_thread": False}
        )
        TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

        def override_get_db():
            db = TestingSessionLocal()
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

        # Verify production DB remained untouched
        conn = sqlite3.connect(PROD_DB_PATH)
        c = conn.cursor()
        c.execute("SELECT count(*) FROM user_settings")
        final_settings_count = c.fetchone()[0]
        c.execute("SELECT count(*) FROM audit_trail")
        final_audit_count = c.fetchone()[0]
        conn.close()

        assert final_settings_count == cls.baseline_prod_settings_count, (
            f"Production pollution detected! Settings count changed from {cls.baseline_prod_settings_count} to {final_settings_count}"
        )
        assert final_audit_count == cls.baseline_prod_audit_count, (
            f"Production pollution detected! Audit count changed from {cls.baseline_prod_audit_count} to {final_audit_count}"
        )

    def test_01_get_user_settings_default(self):
        """GET /api/settings returns settings object and honest provider status."""
        res = self.client.get("/api/settings")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("settings", data)
        self.assertIn("providers", data)

        settings = data["settings"]
        self.assertIn("userId", settings)
        self.assertIn("fullName", settings)
        self.assertIn("email", settings)
        self.assertIn("role", settings)
        self.assertIn("emailAlerts", settings)
        self.assertIn("criticalAlerts", settings)
        self.assertIn("theme", settings)
        self.assertIn("autoArchiveEvidence", settings)

        providers = data["providers"]
        self.assertIn("emailAlerts", providers)
        self.assertIn("criticalAlerts", providers)
        self.assertIn("passwordReset", providers)
        # Providers should be NOT_CONFIGURED in test environment without live credentials
        self.assertEqual(providers["emailAlerts"], "NOT_CONFIGURED")
        self.assertEqual(providers["criticalAlerts"], "NOT_CONFIGURED")
        self.assertEqual(providers["passwordReset"], "NOT_CONFIGURED")

    def test_02_update_settings_validation_errors(self):
        """PUT /api/settings validates input constraints."""
        # 1. Full name too short (< 2 chars)
        res = self.client.put("/api/settings", json={"fullName": "A"})
        self.assertEqual(res.status_code, 422)
        self.assertIn("between 2 and 100 characters", res.json()["detail"])

        # 2. Full name too long (> 100 chars)
        res = self.client.put("/api/settings", json={"fullName": "X" * 105})
        self.assertEqual(res.status_code, 422)

        # 3. Full name with HTML / script injection
        res = self.client.put("/api/settings", json={"fullName": "Analyst <script>alert(1)</script>"})
        self.assertEqual(res.status_code, 422)
        self.assertIn("HTML or script markup", res.json()["detail"])

        # 4. Invalid theme
        res = self.client.put("/api/settings", json={"theme": "neon-green"})
        self.assertEqual(res.status_code, 422)
        self.assertIn("Theme must be either 'light' or 'dark'", res.json()["detail"])

    def test_03_update_settings_successful_persistence(self):
        """PUT /api/settings persists preferences, theme, and profile updates."""
        update_payload = {
            "fullName": "Senior Forensic Investigator",
            "emailAlerts": False,
            "criticalAlerts": True,
            "theme": "dark",
            "autoArchiveEvidence": False
        }
        res = self.client.put("/api/settings", json=update_payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(data.get("success"))

        s = data["settings"]
        self.assertEqual(s["fullName"], "Senior Forensic Investigator")
        self.assertEqual(s["emailAlerts"], False)
        self.assertEqual(s["criticalAlerts"], True)
        self.assertEqual(s["theme"], "dark")
        self.assertEqual(s["autoArchiveEvidence"], False)

        # Confirm persistence on subsequent GET
        get_res = self.client.get("/api/settings")
        self.assertEqual(get_res.status_code, 200)
        get_data = get_res.json()["settings"]
        self.assertEqual(get_data["fullName"], "Senior Forensic Investigator")
        self.assertEqual(get_data["theme"], "dark")
        self.assertEqual(get_data["autoArchiveEvidence"], False)

    def test_04_role_and_email_immutability(self):
        """PUT /api/settings prevents self-escalation of role or alteration of corporate email."""
        # Attempt to inject elevated role and spoofed email in PUT body
        malicious_payload = {
            "fullName": "Senior Forensic Investigator",
            "role": "Super Admin Global Owner",
            "email": "root@evil.attacker.com"
        }
        res = self.client.put("/api/settings", json=malicious_payload)
        self.assertEqual(res.status_code, 200)

        # Verify email and role remained protected
        s = res.json()["settings"]
        self.assertNotEqual(s["role"], "Super Admin Global Owner")
        self.assertNotEqual(s["email"], "root@evil.attacker.com")

    def test_05_password_reset_honest_unconfigured_response(self):
        """POST /api/settings/password-reset returns honest status when provider unconfigured."""
        res = self.client.post("/api/settings/password-reset", json={"email": "analyst@tracex.internal"})
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["status"], "NOT_CONFIGURED")
        self.assertIn("unconfigured", data["message"].lower())
        self.assertEqual(data["email"], "analyst@tracex.internal")

    def test_06_forensic_engine_auto_archiving_control(self):
        """
        Verify that autoArchiveEvidence parameter in user settings controls
        evidence ingestion in /api/analyze-email.
        """
        sample_eml = (
            "From: spoofed-attacker@bad-domain.xyz\n"
            "To: victim@corp.internal\n"
            "Subject: Urgent Action Required: Account Expiration\n"
            "Date: Thu, 28 Nov 2026 10:00:00 +0000\n"
            "Content-Type: text/plain\n\n"
            "Please click http://malicious-phish-portal.cc to verify.\n"
        )

        # 1. Disable autoArchiveEvidence
        self.client.put("/api/settings", json={"autoArchiveEvidence": False})

        # Run email analysis
        res_disabled = self.client.post(
            "/api/analyze-email",
            data={"rawText": sample_eml}
        )
        self.assertEqual(res_disabled.status_code, 200)
        case_disabled = res_disabled.json()
        self.assertFalse(case_disabled.get("autoArchived", True))
        self.assertIsNone(case_disabled.get("evidenceId"))

        # 2. Re-enable autoArchiveEvidence
        self.client.put("/api/settings", json={"autoArchiveEvidence": True})

        res_enabled = self.client.post(
            "/api/analyze-email",
            data={"rawText": sample_eml}
        )
        self.assertEqual(res_enabled.status_code, 200)
        case_enabled = res_enabled.json()
        self.assertTrue(case_enabled.get("autoArchived", False))
        self.assertIsNotNone(case_enabled.get("evidenceId"))


if __name__ == "__main__":
    unittest.main()
