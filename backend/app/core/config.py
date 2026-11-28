import os
from pathlib import Path
from typing import List, Optional
from dotenv import load_dotenv

# Base directory of the backend
BASE_DIR = Path(__file__).resolve().parent.parent.parent

# Load environment variables from backend/.env only
load_dotenv(dotenv_path=BASE_DIR / ".env", override=True)

class Settings:
    PROJECT_NAME: str = "TRACE-X AI Forensic Intelligence Platform"
    PROJECT_VERSION: str = "1.0.0"
    API_V1_PREFIX: str = "/api"
    
    # Environment
    ENVIRONMENT: str = os.getenv("ENVIRONMENT", "development")
    DEBUG: bool = os.getenv("DEBUG", "True").lower() in ("true", "1")
    
    # Server
    HOST: str = os.getenv("HOST", "0.0.0.0")
    PORT: int = int(os.getenv("PORT", "8000"))
    
    # CORS
    CORS_ORIGINS: List[str] = [
        origin.strip()
        for origin in os.getenv(
            "CORS_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000,http://127.0.0.1:3000"
        ).split(",")
        if origin.strip()
    ]
    
    # Storage & Database
    DATA_DIR: Path = BASE_DIR / "data"
    _raw_vault_dir: str = os.getenv("EVIDENCE_VAULT_DIR", "")
    if _raw_vault_dir.startswith("./data/"):
        EVIDENCE_VAULT_DIR: Path = DATA_DIR / _raw_vault_dir.replace("./data/", "")
    elif _raw_vault_dir.startswith("data/"):
        EVIDENCE_VAULT_DIR: Path = DATA_DIR / _raw_vault_dir.replace("data/", "")
    elif _raw_vault_dir:
        EVIDENCE_VAULT_DIR: Path = Path(_raw_vault_dir)
    else:
        EVIDENCE_VAULT_DIR: Path = DATA_DIR / "evidence_vault"
    
    # Standardize SQLite database URL to canonical absolute path to prevent split-brain
    _raw_db_url: str = os.getenv("DATABASE_URL", "")
    if _raw_db_url.startswith("sqlite:///./data/"):
        _db_name = _raw_db_url.replace("sqlite:///./data/", "")
        DATABASE_URL: str = f"sqlite:///{DATA_DIR / _db_name}".replace("\\", "/")
    elif _raw_db_url.startswith("sqlite:///data/"):
        _db_name = _raw_db_url.replace("sqlite:///data/", "")
        DATABASE_URL: str = f"sqlite:///{DATA_DIR / _db_name}".replace("\\", "/")
    elif _raw_db_url:
        DATABASE_URL: str = _raw_db_url.replace("\\", "/")
    else:
        DATABASE_URL: str = f"sqlite:///{DATA_DIR / 'tracex.db'}".replace("\\", "/")
    
    # Security limits
    MAX_UPLOAD_SIZE_BYTES: int = 25 * 1024 * 1024  # 25 MB max upload
    ALLOWED_EXTENSIONS: set = {".eml", ".msg", ".txt", ".zip", ".pdf", ".docx", ".raw"}
    
    # External APIs (Optional)
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "")
    IPINFO_TOKEN: str = os.getenv("IPINFO_TOKEN", "")
    
    # Modular AI Chatbot Provider Integration
    # Supports Gemini, OpenAI, Groq, Anthropic, and Ollama via server-side env vars
    AI_PROVIDER_OVERRIDE: str = os.getenv("AI_PROVIDER", "").lower()  # e.g. "gemini", "openai", "groq"
    AI_TIMEOUT_SECONDS: float = float(os.getenv("AI_TIMEOUT_SECONDS", "20.0"))

    # Gemini (Google GenAI Python SDK - gemini-3.8-flash with automatic high-speed fallback)
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")
    GEMINI_FALLBACK_MODEL: str = os.getenv("GEMINI_FALLBACK_MODEL", "gemini-3.5-flash-lite")

    # OpenAI
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
    OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini")

    # Groq
    GROQ_API_KEY: str = os.getenv("GROQ_API_KEY", "")
    GROQ_MODEL: str = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")

    # Anthropic Claude
    ANTHROPIC_API_KEY: str = os.getenv("ANTHROPIC_API_KEY", "")
    ANTHROPIC_MODEL: str = os.getenv("ANTHROPIC_MODEL", "claude-3-5-sonnet-20241022")

    # Ollama local instance
    OLLAMA_BASE_URL: str = os.getenv("OLLAMA_BASE_URL", "")
    OLLAMA_MODEL: str = os.getenv("OLLAMA_MODEL", "llama3")

    # Google OAuth & Gmail API Integration
    GOOGLE_CLIENT_ID: str = os.getenv("GOOGLE_CLIENT_ID", "")
    GOOGLE_CLIENT_SECRET: str = os.getenv("GOOGLE_CLIENT_SECRET", "")
    GOOGLE_REDIRECT_URI: str = os.getenv("GOOGLE_REDIRECT_URI", "http://localhost:8000/api/gmail/oauth/callback")
    GMAIL_PUBSUB_TOPIC: str = os.getenv("GMAIL_PUBSUB_TOPIC", "")
    # Token Encryption: 32-byte secret or passphrase used to derive AES-256 Fernet key for encrypting OAuth tokens at rest
    GMAIL_TOKEN_ENCRYPTION_KEY: str = os.getenv("GMAIL_TOKEN_ENCRYPTION_KEY", "tracex-secret-key-32-chars-aes")

    # Cryptographic Session Signing: Dedicated 32+ byte HMAC-SHA256 secret key for signing session tokens (Key Separation)
    TRACE_X_SESSION_SIGNING_KEY: str = os.getenv("TRACE_X_SESSION_SIGNING_KEY", "")

    # Cryptographic Audit Checkpoint Signing: Dedicated 32+ byte HMAC-SHA256 secret key for custody checkpoints (Key Separation)
    TRACE_X_AUDIT_CHECKPOINT_KEY: str = os.getenv("TRACE_X_AUDIT_CHECKPOINT_KEY", "")
    TRACE_X_AUDIT_CHECKPOINT_KEY_ID: str = os.getenv("TRACE_X_AUDIT_CHECKPOINT_KEY_ID", "chk-v1")

    # SQLite Durability Mode: NORMAL (default for WAL) or FULL (high durability for critical forensic writes)
    SQLITE_SYNCHRONOUS: str = os.getenv("SQLITE_SYNCHRONOUS", "NORMAL").upper()
    GMAIL_AUTO_SYNC_INTERVAL_SECONDS: int = int(os.getenv("GMAIL_AUTO_SYNC_INTERVAL_SECONDS", "300"))
    GMAIL_DEFAULT_SYNC_HOURS: int = int(os.getenv("GMAIL_DEFAULT_SYNC_HOURS", "48"))

    # SMTP Notification Delivery Service (TLS-enabled email dispatch)
    SMTP_HOST: str = os.getenv("SMTP_HOST", "")
    SMTP_PORT: int = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USERNAME: str = os.getenv("SMTP_USERNAME", "")
    SMTP_PASSWORD: str = os.getenv("SMTP_PASSWORD", "")
    SMTP_FROM_EMAIL: str = os.getenv("SMTP_FROM_EMAIL", "")
    SMTP_USE_TLS: bool = os.getenv("SMTP_USE_TLS", "true").lower() in ("true", "1", "yes")
    SMTP_USE_SSL: bool = os.getenv("SMTP_USE_SSL", "false").lower() in ("true", "1", "yes")
    SMTP_TIMEOUT_SECONDS: float = float(os.getenv("SMTP_TIMEOUT_SECONDS", "10.0"))
    FRONTEND_URL: str = os.getenv("FRONTEND_URL", "http://localhost:5173")

    def get_active_provider_name(self) -> Optional[str]:
        """Return the identifier of the primary configured AI provider, or None."""
        if self.AI_PROVIDER_OVERRIDE:
            return self.AI_PROVIDER_OVERRIDE
        if self.GEMINI_API_KEY:
            return "gemini"
        if self.OPENAI_API_KEY:
            return "openai"
        if self.GROQ_API_KEY:
            return "groq"
        if self.ANTHROPIC_API_KEY:
            return "anthropic"
        if self.OLLAMA_BASE_URL:
            return "ollama"
        return None

settings = Settings()

# Ensure directories exist
settings.DATA_DIR.mkdir(parents=True, exist_ok=True)
settings.EVIDENCE_VAULT_DIR.mkdir(parents=True, exist_ok=True)

