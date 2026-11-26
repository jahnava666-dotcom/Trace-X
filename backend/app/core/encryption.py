import base64
import hashlib
from typing import Optional
from cryptography.fernet import Fernet
from .config import settings

def _get_fernet_instance() -> Fernet:
    """Derive a deterministic 32-byte Fernet key from the configured encryption key."""
    raw_key = getattr(settings, "GMAIL_TOKEN_ENCRYPTION_KEY", "tracex-default-secret-key-32-chars")
    derived_key = base64.urlsafe_b64encode(hashlib.sha256(raw_key.encode("utf-8")).digest())
    return Fernet(derived_key)

def encrypt_token(plain_token: Optional[str]) -> str:
    """Encrypt a plaintext OAuth token for secure storage at rest."""
    if not plain_token:
        return ""
    f = _get_fernet_instance()
    encrypted_bytes = f.encrypt(plain_token.encode("utf-8"))
    return encrypted_bytes.decode("utf-8")

def decrypt_token(encrypted_token: Optional[str]) -> str:
    """Decrypt an encrypted OAuth token from storage."""
    if not encrypted_token:
        return ""
    try:
        f = _get_fernet_instance()
        decrypted_bytes = f.decrypt(encrypted_token.encode("utf-8"))
        return decrypted_bytes.decode("utf-8")
    except Exception as err:
        print(f"[TRACE-X Encryption Error] Failed to decrypt token: {err}")
        return ""
