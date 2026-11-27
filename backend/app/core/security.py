import hashlib
import hmac
import base64
import json
import time
import re
import secrets
from pathlib import Path
from typing import Tuple, Optional, Dict, Any, Set

from .config import settings

# In-memory revocation set for invalidated session tokens (blacklist)
_REVOKED_TOKENS: Set[str] = set()

DEFAULT_WEAK_SECRETS = {
    "tracex-secret-key-32-chars-aes",
    "secret",
    "changeme",
    "12345678",
    "password",
    "default-secret-key"
}

def validate_production_secret() -> str:
    """
    Validate that the server possesses a cryptographically robust secret.
    In production environments, raises RuntimeError if secret is missing or weak (< 32 characters or default).
    """
    raw_key = getattr(settings, "GMAIL_TOKEN_ENCRYPTION_KEY", "").strip()
    is_prod = getattr(settings, "ENVIRONMENT", "development").lower() == "production"

    if is_prod:
        if not raw_key:
            raise RuntimeError(
                "[FATAL SECURITY ERROR] GMAIL_TOKEN_ENCRYPTION_KEY is missing in production environment. "
                "Refusing to boot insecurely."
            )
        if len(raw_key) < 32 or raw_key in DEFAULT_WEAK_SECRETS:
            raise RuntimeError(
                f"[FATAL SECURITY ERROR] GMAIL_TOKEN_ENCRYPTION_KEY in production is weak ({len(raw_key)} chars). "
                "Production requires a strong persistent random secret of at least 32 characters."
            )
    return raw_key or "tracex-secret-key-32-chars-aes"

def _get_signing_key() -> bytes:
    """Derive HMAC secret key from server configuration."""
    key = validate_production_secret()
    return key.encode("utf-8")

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

def revoke_access_token(token: str) -> bool:
    """Revoke an active session token, adding its jti or signature to the revocation blocklist."""
    if not token or "." not in token:
        return False
    try:
        raw_payload, raw_signature = token.strip().split(".", 1)
        payload_bytes = base64.urlsafe_b64decode(raw_payload + "=" * (-len(raw_payload) % 4))
        payload = json.loads(payload_bytes.decode("utf-8"))
        jti = payload.get("jti")
        if jti:
            _REVOKED_TOKENS.add(jti)
        _REVOKED_TOKENS.add(raw_signature)
        return True
    except Exception:
        return False

def verify_access_token(token: str) -> Optional[Dict[str, Any]]:
    """
    Verify HMAC-SHA256 signature, expiration, and revocation status of a session token.
    Returns decoded payload if valid, None otherwise.
    """
    if not token or "." not in token:
        return None
    try:
        raw_payload, raw_signature = token.strip().split(".", 1)
        
        # Check revocation list
        if raw_signature in _REVOKED_TOKENS:
            return None

        # Verify signature using constant-time comparison
        expected_sig = hmac.new(_get_signing_key(), raw_payload.encode("utf-8"), hashlib.sha256).digest()
        actual_sig = base64.urlsafe_b64decode(raw_signature + "=" * (-len(raw_signature) % 4))
        if not hmac.compare_digest(expected_sig, actual_sig):
            return None
        
        # Decode and verify payload
        payload_bytes = base64.urlsafe_b64decode(raw_payload + "=" * (-len(raw_payload) % 4))
        payload = json.loads(payload_bytes.decode("utf-8"))
        
        if payload.get("jti") in _REVOKED_TOKENS:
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
    """Validate file size and structure."""
    if len(content) > max_size:
        return False, f"File size exceeds maximum allowed threshold of {max_size // (1024 * 1024)} MB."
    if len(content) == 0:
        return False, "Uploaded file payload is empty."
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
