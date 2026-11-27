import hashlib
import hmac
import base64
import json
import time
import re
from pathlib import Path
from typing import Tuple, Optional, Dict, Any

from .config import settings

def _get_signing_key() -> bytes:
    """Derive HMAC secret key from server configuration."""
    key = getattr(settings, "GMAIL_TOKEN_ENCRYPTION_KEY", "tracex-secret-key-32-chars-aes")
    return key.encode("utf-8")

def create_access_token(user_id: str, role: str = "analyst", expires_in_seconds: int = 86400) -> str:
    """
    Generate a cryptographically signed HMAC-SHA256 session token.
    Token format: <base64url_payload>.<base64url_signature>
    """
    payload = {
        "sub": user_id,
        "role": role,
        "iat": int(time.time()),
        "exp": int(time.time()) + expires_in_seconds
    }
    raw_payload = base64.urlsafe_b64encode(json.dumps(payload, separators=(',', ':')).encode("utf-8")).decode("utf-8").rstrip("=")
    signature = hmac.new(_get_signing_key(), raw_payload.encode("utf-8"), hashlib.sha256).digest()
    raw_signature = base64.urlsafe_b64encode(signature).decode("utf-8").rstrip("=")
    return f"{raw_payload}.{raw_signature}"

def verify_access_token(token: str) -> Optional[Dict[str, Any]]:
    """
    Verify HMAC-SHA256 signature and expiration of a session token.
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
        
        # Decode and verify payload
        payload_bytes = base64.urlsafe_b64decode(raw_payload + "=" * (-len(raw_payload) % 4))
        payload = json.loads(payload_bytes.decode("utf-8"))
        if "exp" in payload and time.time() > payload["exp"]:
            return None  # Expired token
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
