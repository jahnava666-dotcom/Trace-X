import hashlib
import os
import re
import secrets
import socketserver
import sqlite3
import sys
import threading
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from starlette.testclient import TestClient

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.core.config import settings
from app.core.security import verify_access_token
from app.db.session import Base, get_db
from app.main import app
from app.models.audit import AuditLogModel
from app.models.auth import PasswordResetTokenModel, UserAccountModel

PROD_DB_PATH = BASE_DIR / "data" / "tracex.db"
TEST_DB_PATH = BASE_DIR / "data" / "test_auth_recovery_disposable.db"


class _CapturedSMTPHandler(socketserver.StreamRequestHandler):
    """Minimal real RFC-5321 SMTP server for end-to-end SMTP email capture in tests."""

    def handle(self):
        self.wfile.write(b"220 localhost TRACE-X Test ESMTP\r\n")
        self.wfile.flush()
        mail_from = ""
        rcpt_to = []
        in_data = False
        data_lines = []

        while True:
            raw_line = self.rfile.readline()
            if not raw_line:
                break
            line_str = raw_line.decode("utf-8", errors="replace")

            if in_data:
                if line_str.rstrip("\r\n") == ".":
                    in_data = False
                    body = "\r\n".join(data_lines)
                    self.server.captured_emails.append(
                        {
                            "mail_from": mail_from,
                            "rcpt_to": list(rcpt_to),
                            "raw": body,
                        }
                    )
                    self.wfile.write(b"250 2.0.0 OK queued\r\n")
                    self.wfile.flush()
                else:
                    clean_line = line_str.rstrip("\r\n")
                    if clean_line.startswith(".."):
                        clean_line = clean_line[1:]
                    data_lines.append(clean_line)
                continue

            cmd = line_str.strip()
            upper = cmd.upper()
            if upper.startswith("EHLO") or upper.startswith("HELO"):
                self.wfile.write(b"250-localhost\r\n250 OK\r\n")
            elif upper.startswith("MAIL FROM:"):
                mail_from = cmd[10:].strip()
                self.wfile.write(b"250 OK\r\n")
            elif upper.startswith("RCPT TO:"):
                rcpt_to.append(cmd[8:].strip())
                self.wfile.write(b"250 OK\r\n")
            elif upper == "DATA":
                in_data = True
                data_lines = []
                self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            elif upper == "QUIT":
                self.wfile.write(b"221 Bye\r\n")
                self.wfile.flush()
                break
            elif upper == "NOOP":
                self.wfile.write(b"250 OK\r\n")
            else:
                self.wfile.write(b"250 OK\r\n")
            self.wfile.flush()


class _CaptureSMTPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address):
        self.captured_emails = []
        super().__init__(server_address, _CapturedSMTPHandler)


class TestAuthAndPasswordRecoverySuite(unittest.TestCase):
    """
    End-to-end tests for Authentication (Register / Login / Session Invalidation)
    and Password Recovery (SMTP Delivery, Token Expiry, Single-Use, Replay Prevention,
    Non-Enumeration, Rate Limiting, Audit Logging) on an isolated disposable database.
    """

    @classmethod
    def setUpClass(cls):
        if not PROD_DB_PATH.exists():
            raise FileNotFoundError(f"Production DB not found at {PROD_DB_PATH}")

        # Baseline production DB hash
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

        # Ensure migrated columns/tables exist on snapshot
        cls.TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=cls.test_engine)

        def override_get_db():
            db = cls.TestingSessionLocal()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = override_get_db
        cls.client = TestClient(app)

        # Start local real SMTP capture server
        cls.smtp_server = _CaptureSMTPServer(("127.0.0.1", 0))
        cls.smtp_port = cls.smtp_server.server_address[1]
        cls.smtp_thread = threading.Thread(target=cls.smtp_server.serve_forever, daemon=True)
        cls.smtp_thread.start()

    @classmethod
    def tearDownClass(cls):
        app.dependency_overrides.clear()
        cls.smtp_server.shutdown()
        cls.smtp_server.server_close()
        cls.test_engine.dispose()

        if TEST_DB_PATH.exists():
            try:
                TEST_DB_PATH.unlink()
            except Exception:
                pass

        with open(PROD_DB_PATH, "rb") as f:
            prod_hash_after = hashlib.sha256(f.read()).hexdigest()

        assert prod_hash_after == cls.prod_hash_before, "Production DB was modified by test suite!"

    def _clear_captured_emails(self):
        self.smtp_server.captured_emails.clear()

    def test_01_register_and_login_flow(self):
        """New user can register, existing user can login, duplicate registration blocked."""
        email = f"analyst_{secrets.token_hex(4)}@tracex-soc.org"
        password = "StrongSoc@2026!"

        # Weak password rejected
        res_weak = self.client.post(
            "/api/auth/register",
            json={"fullName": "Alex Carter", "email": email, "password": "weak"},
        )
        self.assertEqual(res_weak.status_code, 400)

        # Valid registration
        res_reg = self.client.post(
            "/api/auth/register",
            json={"fullName": "Alex Carter", "email": email, "password": password},
        )
        self.assertEqual(res_reg.status_code, 201)
        data = res_reg.json()
        self.assertTrue(data["success"])
        self.assertEqual(data["user"]["email"], email)
        self.assertIn("accessToken", data)

        # Duplicate registration rejected
        res_dup = self.client.post(
            "/api/auth/register",
            json={"fullName": "Alex Carter", "email": email, "password": password},
        )
        self.assertEqual(res_dup.status_code, 409)

        # Wrong password rejected generically
        res_bad = self.client.post(
            "/api/auth/login",
            json={"email": email, "password": "WrongPassword@2026!"},
        )
        self.assertEqual(res_bad.status_code, 401)
        self.assertEqual(res_bad.json()["detail"], "Invalid email or password.")

        # Existing user login succeeds
        res_login = self.client.post(
            "/api/auth/login",
            json={"email": email, "password": password},
        )
        self.assertEqual(res_login.status_code, 200)
        login_data = res_login.json()
        self.assertTrue(login_data["success"])
        token = login_data["accessToken"]

        # /api/auth/me validates session
        res_me = self.client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(res_me.status_code, 200)
        self.assertEqual(res_me.json()["user"]["email"], email)

    def test_02_forgot_password_honest_unconfigured_smtp_error(self):
        """When SMTP is unconfigured, forgot-password returns 503 NOT_CONFIGURED without faking email."""
        with patch.object(settings, "SMTP_HOST", ""), patch.object(settings, "SMTP_FROM_EMAIL", ""):
            res = self.client.post(
                "/api/auth/forgot-password",
                json={"email": "unconfigured_test@tracex-soc.org"},
            )
            self.assertEqual(res.status_code, 503)
            detail = res.json()["detail"]
            self.assertEqual(detail["status"], "NOT_CONFIGURED")
            self.assertIn("SMTP_HOST", detail["missingEnvVars"])
            self.assertIn("SMTP_FROM_EMAIL", detail["missingEnvVars"])
            self.assertNotIn("token", str(detail).lower())

    def test_03_full_real_smtp_recovery_reset_and_session_invalidation(self):
        """
        End-to-end password recovery via real SMTP:
        1. Register user & obtain active session token
        2. Trigger forgot-password -> real SMTP email delivered with recovery URL
        3. DB stores ONLY SHA-256 hash of token (not raw token), expiry ~30 mins
        4. Non-registered email yields identical generic response & zero email sent
        5. Verify token -> reject mismatch -> reset password
        6. Old session token is invalidated, old password rejected, token replay rejected
        7. New password logs in successfully
        """
        email = f"recovery_{secrets.token_hex(4)}@tracex-soc.org"
        old_pw = "OldPass#2026!"
        new_pw = "NewPass#2026$Verified"

        reg = self.client.post(
            "/api/auth/register",
            json={"fullName": "Recovery Analyst", "email": email, "password": old_pw},
        )
        self.assertEqual(reg.status_code, 201)
        old_session_token = reg.json()["accessToken"]

        self._clear_captured_emails()

        with patch.object(settings, "SMTP_HOST", "127.0.0.1"), \
             patch.object(settings, "SMTP_PORT", self.smtp_port), \
             patch.object(settings, "SMTP_USERNAME", ""), \
             patch.object(settings, "SMTP_PASSWORD", ""), \
             patch.object(settings, "SMTP_FROM_EMAIL", "security@tracex-soc.org"), \
             patch.object(settings, "SMTP_USE_TLS", False), \
             patch.object(settings, "SMTP_USE_SSL", False), \
             patch.object(settings, "FRONTEND_URL", "http://localhost:5173"):

            # 1. Request recovery for registered email
            res_reg_forgot = self.client.post("/api/auth/forgot-password", json={"email": email})
            self.assertEqual(res_reg_forgot.status_code, 200)

            # 2. Request recovery for unregistered email -> identical response, NO email sent
            unreg_email = f"nonexistent_{secrets.token_hex(4)}@tracex-soc.org"
            res_unreg_forgot = self.client.post("/api/auth/forgot-password", json={"email": unreg_email})
            self.assertEqual(res_unreg_forgot.status_code, 200)
            self.assertEqual(res_reg_forgot.json(), res_unreg_forgot.json())

        # Exactly 1 real SMTP email captured (only for registered email)
        self.assertEqual(len(self.smtp_server.captured_emails), 1)
        raw_email = self.smtp_server.captured_emails[0]["raw"]
        import email as py_email

        parsed_msg = py_email.message_from_string(raw_email)
        decoded_parts = []
        for part in parsed_msg.walk():
            payload_bytes = part.get_payload(decode=True)
            if payload_bytes:
                decoded_parts.append(payload_bytes.decode("utf-8", errors="replace"))
        decoded_body = "\n".join(decoded_parts)
        self.assertIn("http://localhost:5173/reset-password?token=", decoded_body)

        match = re.search(r"http://localhost:5173/reset-password\?token=([A-Za-z0-9_\-]+)", decoded_body)
        self.assertIsNotNone(match, "Reset link with token not found in decoded SMTP email payload")
        raw_token = match.group(1)

        # Verify raw token is NOT stored in DB, only SHA-256 hash
        db = self.TestingSessionLocal()
        try:
            expected_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
            token_row = (
                db.query(PasswordResetTokenModel)
                .filter(PasswordResetTokenModel.token_hash == expected_hash)
                .first()
            )
            self.assertIsNotNone(token_row)
            self.assertFalse(token_row.is_used)
            ttl_mins = (token_row.expires_at - token_row.created_at).total_seconds() / 60.0
            self.assertGreaterEqual(ttl_mins, 29.0)
            self.assertLessEqual(ttl_mins, 31.0)

            # Audit trail must NOT contain raw token or passwords
            recent_audits = db.query(AuditLogModel).order_by(AuditLogModel.id.desc()).limit(10).all()
            for a in recent_audits:
                meta_str = str(a.metadata_json or {})
                self.assertNotIn(raw_token, meta_str)
                self.assertNotIn(old_pw, meta_str)
                self.assertNotIn(new_pw, meta_str)
        finally:
            db.close()

        # Verify valid token passes GET /api/auth/verify-reset-token
        res_verify = self.client.get(f"/api/auth/verify-reset-token?token={raw_token}")
        self.assertEqual(res_verify.status_code, 200)
        self.assertTrue(res_verify.json()["valid"])

        # Verify invalid token rejected
        res_invalid = self.client.get("/api/auth/verify-reset-token?token=invalid-bogus-token")
        self.assertEqual(res_invalid.status_code, 400)

        # Verify password mismatch rejected
        res_mismatch = self.client.post(
            "/api/auth/reset-password",
            json={"token": raw_token, "newPassword": new_pw, "confirmPassword": "Different@2026!"},
        )
        self.assertEqual(res_mismatch.status_code, 400)

        # Complete reset
        res_reset = self.client.post(
            "/api/auth/reset-password",
            json={"token": raw_token, "newPassword": new_pw, "confirmPassword": new_pw},
        )
        self.assertEqual(res_reset.status_code, 200)
        self.assertTrue(res_reset.json()["success"])

        # Reused token rejected (replay protection)
        res_replay = self.client.post(
            "/api/auth/reset-password",
            json={"token": raw_token, "newPassword": "Another@2026!", "confirmPassword": "Another@2026!"},
        )
        self.assertEqual(res_replay.status_code, 400)
        self.assertIn("already been used", res_replay.json()["detail"].lower())

        # Pre-reset session token invalidated
        res_old_session = self.client.get(
            "/api/auth/me", headers={"Authorization": f"Bearer {old_session_token}"}
        )
        self.assertEqual(res_old_session.status_code, 401)

        # Old password no longer logs in
        res_old_pw = self.client.post("/api/auth/login", json={"email": email, "password": old_pw})
        self.assertEqual(res_old_pw.status_code, 401)

        # New password logs in cleanly
        res_new_pw = self.client.post("/api/auth/login", json={"email": email, "password": new_pw})
        self.assertEqual(res_new_pw.status_code, 200)
        new_token = res_new_pw.json()["accessToken"]
        res_new_me = self.client.get("/api/auth/me", headers={"Authorization": f"Bearer {new_token}"})
        self.assertEqual(res_new_me.status_code, 200)

    def test_04_expired_reset_token_rejected(self):
        """Expired reset tokens are rejected on both verify and confirm endpoints."""
        email = f"expired_{secrets.token_hex(4)}@tracex-soc.org"
        self.client.post(
            "/api/auth/register",
            json={"fullName": "Expiry Tester", "email": email, "password": "ValidStart@2026!"},
        )
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        now = datetime.utcnow()

        db = self.TestingSessionLocal()
        try:
            db.add(
                PasswordResetTokenModel(
                    user_id=email,
                    email=email,
                    token_hash=token_hash,
                    created_at=now - timedelta(minutes=45),
                    expires_at=now - timedelta(minutes=15),
                    is_used=False,
                    attempts=0,
                )
            )
            db.commit()
        finally:
            db.close()

        res_v = self.client.get(f"/api/auth/verify-reset-token?token={raw_token}")
        self.assertEqual(res_v.status_code, 400)
        self.assertIn("expired", res_v.json()["detail"].lower())

        res_c = self.client.post(
            "/api/auth/reset-password",
            json={"token": raw_token, "newPassword": "NextPass#2026!", "confirmPassword": "NextPass#2026!"},
        )
        self.assertEqual(res_c.status_code, 400)

    def test_05_rate_limiting_forgot_password(self):
        """Excessive forgot-password requests trigger 429 rate limiting."""
        email = f"ratelimit_{secrets.token_hex(4)}@tracex-soc.org"
        with patch.object(settings, "SMTP_HOST", "127.0.0.1"), \
             patch.object(settings, "SMTP_PORT", self.smtp_port), \
             patch.object(settings, "SMTP_FROM_EMAIL", "security@tracex-soc.org"):
            for i in range(3):
                r = self.client.post("/api/auth/forgot-password", json={"email": email})
                self.assertEqual(r.status_code, 200, f"Attempt {i+1} unexpectedly failed: {r.text}")

            r_limited = self.client.post("/api/auth/forgot-password", json={"email": email})
            self.assertEqual(r_limited.status_code, 429)
            self.assertIn("Retry-After", r_limited.headers)


if __name__ == "__main__":
    unittest.main()
