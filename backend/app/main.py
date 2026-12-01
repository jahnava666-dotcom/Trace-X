from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .core.config import settings
from .db.init_db import init_db
from .api.routes import (
    health,
    auth,
    analyze_email,
    threat_intel,
    geolocation,
    cases,
    evidence,
    reports,
    ai_assistant,
    chat,
    gmail,
    notifications,
    settings as settings_route
)

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Validate key separation and cryptographic parameters
    from .core.security import validate_production_keys
    validate_production_keys()

    print(f"[TRACE-X] Starting {settings.PROJECT_NAME} v{settings.PROJECT_VERSION}")
    init_db()

    # Launch background periodic Gmail polling daemon (auto-sync for connected mailboxes)
    import asyncio
    from .services.gmail_service import GmailService
    polling_interval = getattr(settings, "GMAIL_AUTO_SYNC_INTERVAL_SECONDS", 30)
    daemon_task = asyncio.create_task(
        GmailService.run_periodic_background_sync(interval_seconds=polling_interval)
    )

    yield

    # Shutdown
    daemon_task.cancel()
    try:
        await daemon_task
    except asyncio.CancelledError:
        pass
    print(f"[TRACE-X] Backend server shutting down.")

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.PROJECT_VERSION,
    description="Backend API for TRACE-X: AI-Powered Email Threat Detection, Geolocation, and Forensic Intelligence Platform.",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan
)

# CORS Middleware Configuration
# Note: When allow_credentials=True, explicit origins must be specified according to W3C Fetch spec.
_allowed_origins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:8000",
    "http://127.0.0.1:8000"
]
if getattr(settings, "ENVIRONMENT", "development").lower() == "production":
    _allowed_origins = [settings.BACKEND_CORS_ORIGINS] if hasattr(settings, "BACKEND_CORS_ORIGINS") else ["http://localhost:5173"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global Exception Handler
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    print(f"[TRACE-X Server Error] {request.method} {request.url}: {exc}")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An internal forensic processing exception occurred.", "error": str(exc)}
    )

# Register API Routers
app.include_router(health.router, prefix=settings.API_V1_PREFIX)
app.include_router(auth.router, prefix=settings.API_V1_PREFIX)
app.include_router(analyze_email.router, prefix=settings.API_V1_PREFIX)
app.include_router(threat_intel.router, prefix=settings.API_V1_PREFIX)
app.include_router(geolocation.router, prefix=settings.API_V1_PREFIX)
app.include_router(cases.router, prefix=settings.API_V1_PREFIX)
app.include_router(evidence.router, prefix=settings.API_V1_PREFIX)
app.include_router(reports.router, prefix=settings.API_V1_PREFIX)
app.include_router(ai_assistant.router, prefix=settings.API_V1_PREFIX)
app.include_router(chat.router, prefix=settings.API_V1_PREFIX)
app.include_router(gmail.router, prefix=settings.API_V1_PREFIX)
app.include_router(notifications.router, prefix=settings.API_V1_PREFIX)
app.include_router(settings_route.router, prefix=settings.API_V1_PREFIX)

@app.get("/")
def root():
    return {
        "service": settings.PROJECT_NAME,
        "version": settings.PROJECT_VERSION,
        "status": "online",
        "docs": "/docs",
        "apiPrefix": settings.API_V1_PREFIX
    }
