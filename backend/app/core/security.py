import hashlib
import hmac
import base64
import json
import time
import re
import secrets
from datetime import datetime
from pathlib import Path
from typing import Tuple, Optional, Dict, Any, Set

from .config import settings

# In-memory fast cache for revoked tokens, backed persistently by RevokedTokenModel
_REVOKED_CACHE: Set[str] = set()

DEFAULT_WEAK_SECRETS = {
    "tracex-secret-key-32-chars-aes",
    "tracex-session-signing-key-32-chars-hmac",
    "secret",
    "changeme",
    "12345678",
    "password",
    "default-secret-key"
}

def validate_production_keys() -> Tuple[str, str]:
    """
    KEY SEPARATION & STRENGTH VALIDATION:
    Ensures that GMAIL_TOKEN_ENCRYPTION_KEY (AES-256 Fernet) and
    TRACE_X_SESSION_SIGNING_KEY (HMAC-SHA256) are distinct and robust.
    
    In production environments, raises RuntimeError if either key is missing or weak (< 32 characters or default).
    """
    enc_key = getattr(settings, "GMAIL_TOKEN_ENCRYPTION_KEY", "").strip()
    sign_key = getattr(settings, "TRACE_X_SESSION_SIGNING_KEY", "").strip()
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
        if enc_key == sign_key:
            raise RuntimeError(
                "[FATAL SECURITY ERROR] Key reuse detected! GMAIL_TOKEN_ENCRYPTION_KEY and "
                "TRACE_X_SESSION_SIGNING_KEY must be distinct keys."
            )

    # In development: fallback to deterministic distinct keys if unset
    if not sign_key:
        sign_key = "tracex-session-signing-key-32-chars-hmac"
    if not enc_key:
        enc_key = "tracex-secret-key-32-chars-aes"

    return enc_key, sign_key

def _get_signing_key() -> bytes:
    """Derive dedicated HMAC session signing key (Key Separation)."""
    _, sign_key = validate_production_keys()
    return sign_key.encode("utf-8")

def create_access_token(user_id: str, role: str = "analyst", expires_in_seconds: int = 86400) -> str:
    """
    Generate a cryptographically signed HMAC-SHA256 session token.
    Token format: <base64url_payload>.<base64url_signature>
    """
    if not user_id or not user_id.strip():
        raise ValueError("Cannot issue token for empty or null user_id.")

    payload = {
        "jti": secrets.token_hex(16),
        "sub": user_id.strip(),
        "role": role,
        "iat": int(time.time()),
        "exp": int(time.time()) + expires_in_seconds
    }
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
