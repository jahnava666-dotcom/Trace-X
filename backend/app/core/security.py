import hashlib
import hmac
import base64
import json
import time
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Tuple, Optional, Dict, Any, Set

from .config import settings

# In-memory fast cache for revoked tokens, backed persistently by RevokedTokenModel
_REVOKED_CACHE: Set[str] = set()

DEFAULT_WEAK_SECRETS = {
    "tracex-secret-key-32-chars-aes",
    "tracex-session-signing-key-32-chars-hmac",
    "tracex-checkpoint-key-32-chars-hmac",
    "secret",
    "changeme",
    "12345678",
    "password",
    "default-secret-key"
}

def validate_production_keys() -> Tuple[str, str, str]:
    """
    KEY SEPARATION & STRENGTH VALIDATION:
    Ensures that:
    1. GMAIL_TOKEN_ENCRYPTION_KEY (AES-256 Fernet for email OAuth credentials)
    2. TRACE_X_SESSION_SIGNING_KEY (HMAC-SHA256 for user session tokens)
    3. TRACE_X_AUDIT_CHECKPOINT_KEY (HMAC-SHA256 for custody audit checkpoints)
    are all distinct, non-empty, and robust.
    
    In production environments, raises RuntimeError if any key is missing or weak (< 32 characters or default).
    """
    enc_key = getattr(settings, "GMAIL_TOKEN_ENCRYPTION_KEY", "").strip()
    sign_key = getattr(settings, "TRACE_X_SESSION_SIGNING_KEY", "").strip()
    chk_key = getattr(settings, "TRACE_X_AUDIT_CHECKPOINT_KEY", "").strip()
    is_prod = getattr(settings, "ENVIRONMENT", "development").lower() == "production"

    if is_prod:
        if not enc_key:
            raise RuntimeError(
                "[FATAL SECURITY ERROR] GMAIL_TOKEN_ENCRYPTION_KEY is missing in production environment."
            )
        if len(enc_key) < 32 or enc_key in DEFAULT_WEAK_SECRETS:
            raise RuntimeError(
                f"[FATAL SECURITY ERROR] GMAIL_TOKEN_ENCRYPTION_KEY in production is weak ({len(enc_key)} chars). "
                "Requires >= 32 characters."
            )
        if not sign_key:
            raise RuntimeError(
                "[FATAL SECURITY ERROR] TRACE_X_SESSION_SIGNING_KEY is missing in production environment. "
                "Key separation requires a dedicated session signing key distinct from token encryption."
            )
        if len(sign_key) < 32 or sign_key in DEFAULT_WEAK_SECRETS:
            raise RuntimeError(
                f"[FATAL SECURITY ERROR] TRACE_X_SESSION_SIGNING_KEY in production is weak ({len(sign_key)} chars). "
                "Requires >= 32 characters."
            )
        if not chk_key:
            raise RuntimeError(
                "[FATAL SECURITY ERROR] TRACE_X_AUDIT_CHECKPOINT_KEY is missing in production environment. "
                "Key separation requires a dedicated checkpoint signing key distinct from session signing."
            )
        if len(chk_key) < 32 or chk_key in DEFAULT_WEAK_SECRETS:
            raise RuntimeError(
                f"[FATAL SECURITY ERROR] TRACE_X_AUDIT_CHECKPOINT_KEY in production is weak ({len(chk_key)} chars). "
                "Requires >= 32 characters."
            )
        if len({enc_key, sign_key, chk_key}) < 3:
            raise RuntimeError(
                "[FATAL SECURITY ERROR] Key reuse detected! GMAIL_TOKEN_ENCRYPTION_KEY, "
                "TRACE_X_SESSION_SIGNING_KEY, and TRACE_X_AUDIT_CHECKPOINT_KEY must all be distinct keys."
            )

    # In development: fallback to deterministic distinct keys if unset
    if not sign_key:
        sign_key = "tracex-session-signing-key-32-chars-hmac"
    if not enc_key:
        enc_key = "tracex-secret-key-32-chars-aes"
    if not chk_key:
        chk_key = "tracex-checkpoint-key-32-chars-hmac"

    return enc_key, sign_key, chk_key

def _get_signing_key() -> bytes:
    """Derive dedicated HMAC session signing key (Key Separation)."""
    _, sign_key, _ = validate_production_keys()
    return sign_key.encode("utf-8")

def get_audit_checkpoint_key() -> Tuple[bytes, str]:
    """
    Derive dedicated HMAC audit checkpoint signing key and key identifier (Key Separation).
    Returns (key_bytes, key_id). Never leaks key material to logs or client responses.
    """
    _, _, chk_key = validate_production_keys()
    key_id = getattr(settings, "TRACE_X_AUDIT_CHECKPOINT_KEY_ID", "chk-v1").strip() or "chk-v1"
    return chk_key.encode("utf-8"), key_id
    return sign_key.encode("utf-8")

def create_access_token(
    user_id: str,
    role: str = "analyst",
    expires_in_seconds: int = 86400,
    token_version: Optional[int] = None
) -> str:
    """
    Generate a cryptographically signed HMAC-SHA256 session token.
    Token format: <base64url_payload>.<base64url_signature>
    """
    if not user_id or not user_id.strip():
        raise ValueError("Cannot issue token for empty or null user_id.")

    payload: Dict[str, Any] = {
        "jti": secrets.token_hex(16),
        "sub": user_id.strip(),
        "role": role,
        "iat": int(time.time()),
        "exp": int(time.time()) + expires_in_seconds
    }
    if token_version is not None:
        payload["tv"] = int(token_version)
    raw_payload = base64.urlsafe_b64encode(json.dumps(payload, separators=(',', ':')).encode("utf-8")).decode("utf-8").rstrip("=")
    signature = hmac.new(_get_signing_key(), raw_payload.encode("utf-8"), hashlib.sha256).digest()
    raw_signature = base64.urlsafe_b64encode(signature).decode("utf-8").rstrip("=")
    return f"{raw_payload}.{raw_signature}"

def revoke_access_token(token: str, db=None) -> bool:
    """
    Revoke an active session token, recording its jti persistently in the database
    and updating the in-memory lookup cache.
    """
    if not token or "." not in token:
        return False
    try:
        raw_payload, raw_signature = token.strip().split(".", 1)
        payload_bytes = base64.urlsafe_b64decode(raw_payload + "=" * (-len(raw_payload) % 4))
        payload = json.loads(payload_bytes.decode("utf-8"))
        jti = payload.get("jti")
        user_id = payload.get("sub", "unknown")
        exp_ts = payload.get("exp")
        exp_dt = datetime.utcfromtimestamp(exp_ts) if exp_ts else None

        if jti:
            _REVOKED_CACHE.add(jti)
        _REVOKED_CACHE.add(raw_signature)

        # Persistent storage across worker processes and restarts
        if db is not None and jti:
            from ..models.auth import RevokedTokenModel
            existing = db.query(RevokedTokenModel).filter(RevokedTokenModel.jti == jti).first()
            if not existing:
                db.add(RevokedTokenModel(
                    jti=jti,
                    token_signature=raw_signature,
                    user_id=user_id,
                    expires_at=exp_dt
                ))
                db.commit()
        return True
    except Exception:
        return False

def get_user_token_version(db, user_id: str) -> int:
    """Retrieve the active session version for a user without altering existing schemas."""
    if db is None or not user_id:
        return 1
    from ..models.auth import UserSessionVersionModel
    rec = db.query(UserSessionVersionModel).filter(UserSessionVersionModel.user_id == user_id).first()
    return int(rec.token_version) if rec else 1


def bump_user_token_version(db, user_id: str) -> int:
    """Increment the session version for a user to invalidate all previously issued tokens."""
    if db is None or not user_id:
        return 1
    from ..models.auth import UserSessionVersionModel
    now = datetime.utcnow()
    rec = db.query(UserSessionVersionModel).filter(UserSessionVersionModel.user_id == user_id).first()
    if rec:
        rec.token_version = int(rec.token_version or 1) + 1
        rec.updated_at = now
        return int(rec.token_version)
    rec = UserSessionVersionModel(user_id=user_id, token_version=2, updated_at=now)
    db.add(rec)
    return 2


def is_token_revoked(jti: Optional[str], raw_signature: str, db=None) -> bool:
    """Check revocation status against fast cache and persistent shared database."""
    if jti and jti in _REVOKED_CACHE:
        return True
    if raw_signature in _REVOKED_CACHE:
        return True

    # Check database persistence
    if db is not None and jti:
        from ..models.auth import RevokedTokenModel
        found = db.query(RevokedTokenModel).filter(RevokedTokenModel.jti == jti).first()
        if found:
            _REVOKED_CACHE.add(jti)
            return True

    return False

def verify_access_token(token: str, db=None) -> Optional[Dict[str, Any]]:
    """
    Verify HMAC-SHA256 signature, expiration, and persistent revocation status of a session token.
    Returns decoded payload if valid, None otherwise.
    """
    if not token or "." not in token:
        return None
    try:
        raw_payload, raw_signature = token.strip().split(".", 1)
        
        # Verify signature using constant-time comparison
        expected_sig = hmac.new(_get_signing_key(), raw_payload.encode("utf-8"), hashlib.sha256).digest()
        actual_sig = base64.urlsafe_b64decode(raw_signature + "=" * (-len(raw_signature) % 4))
        if not hmac.compare_digest(expected_sig, actual_sig):
            return None
        
        # Decode payload
        payload_bytes = base64.urlsafe_b64decode(raw_payload + "=" * (-len(raw_payload) % 4))
        payload = json.loads(payload_bytes.decode("utf-8"))
        jti = payload.get("jti")

        # Persistent revocation check
        if is_token_revoked(jti, raw_signature, db=db):
            return None

        if "exp" in payload and time.time() > payload["exp"]:
            return None  # Expired token

        if not payload.get("sub") or not isinstance(payload.get("sub"), str):
            return None  # Malformed identity claim

        # Validate session token version / password-change invalidation against persistent user state
        if db is not None:
            if payload.get("tv") is not None:
                current_tv = get_user_token_version(db, payload["sub"])
                if current_tv != int(payload["tv"]):
                    return None  # Session invalidated by password change/reset
            else:
                from ..models.auth import UserAccountModel
                account = db.query(UserAccountModel).filter(
                    UserAccountModel.user_id == payload["sub"]
                ).first()
                if account and account.password_updated_at and account.created_at:
                    if (account.password_updated_at - account.created_at) > timedelta(seconds=1):
                        pwd_ts = int(account.password_updated_at.replace(tzinfo=timezone.utc).timestamp())
                        if int(payload.get("iat", 0)) < pwd_ts:
                            return None

        return payload
    except Exception:
        return None

def compute_sha256_bytes(data: bytes) -> str:
    """Compute standard SHA-256 hex digest for binary data."""
    return hashlib.sha256(data).hexdigest()

def compute_sha256_file(filepath: Path) -> str:
    """Compute standard SHA-256 hex digest for a file stream."""
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()

def sanitize_filename(filename: str) -> str:
    """
    Sanitize filename to prevent directory traversal and illegal characters.
    """
    clean = re.sub(r"[^a-zA-Z0-9._-]", "_", Path(filename).name)
    return clean[:120] if clean else "evidence_artifact.bin"

def validate_file_payload(filename: str, content: bytes, max_size: int = 25 * 1024 * 1024) -> Tuple[bool, str]:
    """
    Validate file size, extension, and actual binary content.
    Rejects empty, oversized, unsupported, corrupted, and renamed invalid files.
    """
    if len(content) > max_size:
        return False, f"File size exceeds maximum allowed threshold of {max_size // (1024 * 1024)} MB."
    if len(content) == 0:
        return False, "Uploaded file payload is empty."

    lower_name = (filename or "").lower().strip()
    valid_exts = (".eml", ".msg", ".txt", ".rfc822")
    if not any(lower_name.endswith(ext) for ext in valid_exts):
        return False, f"Unsupported file type '{filename}'. Only .eml, .msg, and raw header (.txt) files are accepted."

    # Validate Outlook MSG binary structure (Compound File Binary Format / OLE magic bytes)
    if lower_name.endswith(".msg"):
        ole_magic = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
        if not content.startswith(ole_magic):
            return False, "Invalid or corrupted MSG file: does not contain valid Outlook Compound Document header."
        try:
            import olefile
            import io
            if not olefile.isOleFile(io.BytesIO(content)):
                return False, "Malformed Outlook MSG file: OLE structure verification failed."
        except Exception as e:
            return False, f"Corrupted MSG file structure: {str(e)}"

    # Validate RFC 822 / EML / Header text files
    if lower_name.endswith((".eml", ".txt", ".rfc822")):
        # Check that it's not a renamed binary or image file (e.g. PE exe, ELF, ZIP, PNG, JPEG, PDF)
        disallowed_binaries = (
            (b"MZ", "Windows Executable (PE)"),
            (b"\x7fELF", "ELF Binary"),
            (b"PK\x03\x04", "ZIP / Compressed Archive"),
            (b"\x89PNG\r\n\x1a\n", "PNG Image"),
            (b"\xff\xd8\xff", "JPEG Image"),
            (b"%PDF-", "PDF Document")
        )
        for sig, name in disallowed_binaries:
            if content.startswith(sig):
                return False, f"Invalid email file: file is actually a {name}, not an RFC-822 email."

        # Verify minimal RFC 822 header formatting or readable text
        try:
            sample = content[:4096].decode("utf-8", errors="replace")
            # Must contain at least one standard email header pattern or readable ASCII lines
            header_pattern = re.compile(r"^(From|To|Subject|Date|Received|Return-Path|Message-ID|MIME-Version|Authentication-Results):", re.IGNORECASE | re.MULTILINE)
            if not header_pattern.search(sample) and not ("@" in sample and ":" in sample):
                # Also check if it's plain text without headers
                ascii_ratio = sum(1 for c in content[:1024] if 32 <= c <= 126 or c in (9, 10, 13)) / min(len(content), 1024)
                if ascii_ratio < 0.70:
                    return False, "Corrupted or non-text email content: file contains unreadable binary data."
        except Exception as e:
            return False, f"Malformed email file text encoding: {str(e)}"

    return True, "Valid"

def validate_evidence_payload(
    filename: str,
    content: bytes,
    evidence_type: str = "",
    max_size: int = 25 * 1024 * 1024
) -> Tuple[bool, str, str]:
    """
    Validate evidence artifact size, filename, and binary signature.
    Supports: EML, MSG, PDF, Images (PNG, JPG, GIF, WebP), Archives (ZIP), PCAP, Text/Logs, and Raw Artifacts.
    Returns: (is_valid, error_or_success_message, detected_mime_type)
    """
    if not content or len(content) == 0:
        return False, "Evidence file payload is empty (0 bytes).", ""

    if len(content) > max_size:
        return False, f"Evidence file size ({len(content) // (1024 * 1024)} MB) exceeds maximum allowed limit of {max_size // (1024 * 1024)} MB.", ""

    clean_name = sanitize_filename(filename or "evidence.bin").lower()
    
    # Check Magic Bytes and determine authentic MIME type
    if content.startswith(b"%PDF-"):
        return True, "Valid PDF document artifact.", "application/pdf"
        
    if content.startswith(b"\x89PNG\r\n\x1a\n"):
        return True, "Valid PNG image artifact.", "image/png"
        
    if content.startswith(b"\xff\xd8\xff"):
        return True, "Valid JPEG image artifact.", "image/jpeg"
        
    if content.startswith(b"GIF87a") or content.startswith(b"GIF89a"):
        return True, "Valid GIF image artifact.", "image/gif"
        
    if content.startswith(b"RIFF") and len(content) > 12 and content[8:12] == b"WEBP":
        return True, "Valid WebP image artifact.", "image/webp"

    if content.startswith(b"PK\x03\x04") or content.startswith(b"PK\x05\x06") or content.startswith(b"PK\x07\x08"):
        return True, "Valid ZIP archive artifact.", "application/zip"

    # Outlook Compound Document format (MSG)
    if content.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return True, "Valid Outlook MSG compound document artifact.", "application/vnd.ms-outlook"

    # PCAP packet capture
    if content.startswith(b"\xa1\xb2\xc3\xd4") or content.startswith(b"\xd4\xc3\xb2\xa1") or content.startswith(b"\n\r\r\n"):
        return True, "Valid PCAP network capture artifact.", "application/vnd.tcpdump.pcap"

    # RFC-822 EML or Plaintext Headers / Forensic notes
    if clean_name.endswith((".eml", ".rfc822", ".msg")):
        # Check that it's not a renamed dangerous binary
        if content.startswith(b"MZ") or content.startswith(b"\x7fELF"):
            return False, "Invalid email artifact: file is an executable binary.", ""
        return True, "Valid RFC-822 email message artifact.", "message/rfc822"

    if clean_name.endswith((".txt", ".log", ".json", ".csv")):
        return True, "Valid text/structured log evidence artifact.", "text/plain"

    # General supported extensions: .pdf, .png, .jpg, .jpeg, .eml, .msg, .zip, .txt, .raw, .bin
    allowed_evidence_extensions = {
        ".eml", ".msg", ".txt", ".rfc822", ".pdf", ".png", ".jpg", ".jpeg",
        ".gif", ".webp", ".zip", ".tar", ".gz", ".raw", ".bin", ".pcap", ".json", ".csv", ".log"
    }
    
    ext = Path(clean_name).suffix
    if ext not in allowed_evidence_extensions:
        return False, f"Unsupported file extension '{ext}'. Supported formats: .eml, .msg, .pdf, images (.png, .jpg), .zip, .pcap, .txt, .raw.", ""

    # Rejection of dangerous PE/ELF executable scripts disguised as generic artifacts
    if content.startswith(b"MZ") and ext not in (".raw", ".bin"):
        return False, "Executable PE binaries (.exe/.dll) cannot be deposited directly as standard evidence.", ""

    return True, "Valid evidence artifact.", "application/octet-stream"

# Digital Forensic Legal Caveat
FORENSIC_INTEGRITY_DISCLAIMER = (
    "Cryptographic hash (SHA-256) verifies data integrity from the moment of capture, "
    "confirming that the payload has not been modified or tampered with in storage. "
    "A valid hash does not independently prove the provenance, authenticity, or legal admissibility "
    "of the originating sender or MTA relay."
)

GEOLOCATION_DISCLAIMER = (
    "IP geolocation represents network infrastructure routing and Autonomous System (ASN) intelligence. "
    "It does not prove or establish the physical location, identity, or personal device of an attacker."
)

# =============================================================================
# Enterprise Password Hashing & Policy Verification (PBKDF2-HMAC-SHA256)
# =============================================================================

def hash_password(password: str, salt: Optional[bytes] = None, iterations: int = 600000) -> str:
    """
    Hash a password using PBKDF2-HMAC-SHA256 with 600,000 iterations (NIST recommendation).
    Format: pbkdf2_sha256$<iterations>$<salt_hex>$<hash_hex>
    """
    if not password:
        raise ValueError("Password cannot be empty.")
    if salt is None:
        salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verify a plaintext password against a stored PBKDF2 hash using constant-time comparison.
    """
    if not plain_password or not hashed_password:
        return False
    try:
        parts = hashed_password.split("$")
        if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
            return False
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected_hash = parts[3]
        actual_dk = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual_dk.hex(), expected_hash)
    except Exception:
        return False

def validate_password_strength(password: str) -> Tuple[bool, Optional[str]]:
    """
    Validate password meets enterprise SOC policy:
    - At least 8 characters (prefer >= 10)
    - At most 128 characters
    - At least one uppercase letter [A-Z]
    - At least one lowercase letter [a-z]
    - At least one digit [0-9]
    - At least one special symbol [!@#$%^&*(),.?":{}|<>]
    - Rejects common weak passwords
    """
    if not password:
        return False, "Password cannot be empty."
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if len(password) > 128:
        return False, "Password cannot exceed 128 characters."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter (A-Z)."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter (a-z)."
    if not re.search(r"[0-9]", password):
        return False, "Password must contain at least one numeric digit (0-9)."
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>\-_=+[\]\\/`~]", password):
        return False, "Password must contain at least one special character (e.g. !@#$%^&*)."
    
    lower_pw = password.lower()
    common_weak = {
        "password", "password123", "admin123", "12345678", "qwerty123", "tracex123",
        "changeme123", "welcome123", "letmein123"
    }
    if lower_pw in common_weak:
        return False, "Password is too common or predictable. Choose a stronger passphrase."

    return True, None
