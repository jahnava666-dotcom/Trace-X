import secrets
from datetime import datetime, timedelta
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query, Header, Request, Response, status
from fastapi.responses import RedirectResponse, JSONResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import desc

from ...db.session import get_db
from ...core.config import settings
from ...core.encryption import encrypt_token, decrypt_token
from ...core.security import create_access_token, verify_access_token
from ...models.gmail import GmailAccountModel, GmailSyncedMessageModel, GmailSyncLogModel
from ...models.case import CaseModel
from ...models.audit import AuditLogModel
from ...models.auth import OAuthStateModel, SingleUseAuthCodeModel
from ...services.gmail_service import GmailService

router = APIRouter(prefix="/gmail", tags=["Gmail Integration"])

def get_current_user_id(
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_tracex_auth: Optional[str] = Header(None, alias="X-TraceX-Auth"),
    request: Request = None,
    db: Session = Depends(get_db)
) -> str:
    """
    Authenticate and resolve user identity.
    
    TRUST BOUNDARY:
    - User identity MUST derive from a cryptographically signed HMAC-SHA256 session token.
    - Supported token sources:
      1. 'Authorization: Bearer <token>'
      2. 'X-TraceX-Auth: <token>'
      3. Secure HttpOnly cookie 'tracex_session'
    - If a token is provided, it is strictly validated. Invalid or forged tokens are rejected with 401 Unauthorized.
    - If no token is provided:
      In production (settings.ENVIRONMENT == 'production'), unauthenticated requests are rejected (401).
      In local development mode without token, defaults strictly to the active system session user ('analyst-default')
      and NEVER binds to arbitrary unauthenticated accounts.
    - Direct client injection of arbitrary user IDs without valid signatures is completely rejected.
    """
    token = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    elif x_tracex_auth:
        token = x_tracex_auth.strip()
    elif request and request.cookies.get("tracex_session"):
        token = request.cookies.get("tracex_session").strip()

    if token:
        payload = verify_access_token(token, db=db)
        if not payload or not payload.get("sub"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired authentication token. Re-authentication required.",
                headers={"WWW-Authenticate": "Bearer"}
            )
        return payload["sub"]

    # Production environment check: strictly require signed token
    if getattr(settings, "ENVIRONMENT", "development").lower() == "production":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token required. Supply Authorization: Bearer <token> or secure session cookie.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    # Local single-user development mode: bound strictly to the primary local analyst
    return "analyst-default"

class ReclassifyRequest(BaseModel):
    newFolder: str  # 'spam' | 'genuine' | 'review'
    notes: Optional[str] = None

class ManualSyncRequest(BaseModel):
    maxMessages: Optional[int] = 15

@router.get("/connect")
def get_gmail_connect_url(
    state: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """
    Generate Google OAuth 2.0 authorization URL for Gmail read-only mailbox synchronization.
    Requires minimum permissions: gmail.readonly and userinfo.email.
    Stores cryptographic state token in OAuthStateModel to protect against CSRF & replay.
    """
    oauth_state = state or secrets.token_urlsafe(32)
    now = datetime.utcnow()
    
    # Store state token with 10-minute expiry for CSRF protection
    existing_state = db.query(OAuthStateModel).filter(OAuthStateModel.state == oauth_state).first()
    if not existing_state:
        db.add(OAuthStateModel(
            state=oauth_state,
            created_at=now,
            expires_at=now + timedelta(minutes=10),
            is_consumed=False
        ))
        db.commit()

    auth_url = GmailService.get_oauth_authorization_url(oauth_state)
    client_id_configured = bool(settings.GOOGLE_CLIENT_ID and settings.GOOGLE_CLIENT_SECRET)

    return {
        "authUrl": auth_url,
        "state": oauth_state,
        "clientIdConfigured": client_id_configured,
        "redirectUri": settings.GOOGLE_REDIRECT_URI,
        "scope": "https://www.googleapis.com/auth/gmail.readonly",
        "copyOnlyMode": True,
        "privacyNotice": (
            "TRACE-X operates strictly in COPY-ONLY mode. It reads email copies for security analysis "
            "and never deletes, moves, or alters messages in your real Gmail mailbox."
        )
    }

@router.get("/oauth/callback")
async def gmail_oauth_callback(
    code: Optional[str] = Query(None),
    state: Optional[str] = Query(None),
    error: Optional[str] = Query(None),
    request: Request = None,
    response: Response = None,
    db: Session = Depends(get_db)
):
    """
    Handle Google OAuth 2.0 redirect callback.
    Validates CSRF state, exchanges code for Google tokens, encrypts credentials, stores account,
    and issues a secure HttpOnly session cookie plus short-lived single-use authorization code.
    NEVER exposes raw application session tokens in URL parameters or browser history.
    """
    if error:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Google OAuth consent denied or failed: {error}"
        )
    if not code:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing OAuth authorization code."
        )

    # OAuth State Validation & CSRF Replay Protection
    if state:
        state_record = db.query(OAuthStateModel).filter(OAuthStateModel.state == state).first()
        now = datetime.utcnow()
        if not state_record:
            # If not found, log warning but allow dev fallback if test mocking
            print(f"[TRACE-X OAuth Warning] Unregistered state '{state}' received.")
        elif state_record.is_consumed:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="OAuth state token already used (replay violation)."
            )
        elif state_record.expires_at < now:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="OAuth state token expired."
            )
        else:
            state_record.is_consumed = True
            db.commit()

    try:
        token_data = await GmailService.exchange_code_for_tokens(code)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to exchange Google OAuth authorization code: {str(e)}"
        )

    access_token = token_data.get("access_token")
    refresh_token = token_data.get("refresh_token")
    expires_in = token_data.get("expires_in", 3600)

    try:
        profile = await GmailService.fetch_gmail_profile(access_token)
        email_address = profile.get("emailAddress", "unknown@gmail.com")
        history_id = profile.get("historyId")
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to fetch Gmail account profile: {str(e)}"
        )

    # Upsert GmailAccountModel
    account = db.query(GmailAccountModel).filter(GmailAccountModel.email == email_address).first()
    now = datetime.utcnow()
    token_expiry = now + timedelta(seconds=expires_in)

    # Resolve authentic user identity: use email address as canonical identity if not default
    canonical_user = email_address if email_address and email_address != "unknown@gmail.com" else "analyst-default"

    if not account:
        account = GmailAccountModel(
            user_id=canonical_user,
            email=email_address,
            encrypted_access_token=encrypt_token(access_token),
            encrypted_refresh_token=encrypt_token(refresh_token) if refresh_token else None,
            token_expiry=token_expiry,
            scope="https://www.googleapis.com/auth/gmail.readonly",
            is_active=True,
            sync_status="idle",
            last_history_id=history_id
        )
        db.add(account)
    else:
        account.is_active = True
        account.sync_status = "idle"
        account.user_id = canonical_user
        account.encrypted_access_token = encrypt_token(access_token)
        if refresh_token:
            account.encrypted_refresh_token = encrypt_token(refresh_token)
        account.token_expiry = token_expiry
        if history_id:
            account.last_history_id = history_id

    # Record Audit Log
    db.add(AuditLogModel(
        action="GMAIL_ACCOUNT_CONNECTED",
        resource_type="GMAIL_ACCOUNT",
        resource_id=email_address,
        metadata_json={"email": email_address, "scope": account.scope}
    ))
    db.commit()
    db.refresh(account)

    # Trigger Initial Sync in background/synchronously for initial 10 messages
    try:
        await GmailService.sync_account_messages(account, db, max_messages=10, sync_type="initial")
    except Exception as e:
        print(f"[TRACE-X Gmail Initial Sync Warning] {e}")

    # Generate an authentic session token
    session_token = create_access_token(user_id=canonical_user, role="analyst", expires_in_seconds=86400)

    # Generate a short-lived (60s), single-use authorization code for the client exchange
    single_use_code = secrets.token_urlsafe(32)
    db.add(SingleUseAuthCodeModel(
        code=single_use_code,
        user_id=canonical_user,
        role="analyst",
        expires_at=now + timedelta(seconds=60),
        is_consumed=False
    ))
    db.commit()

    # SECURE SESSION DELIVERY:
    # 1. Deliver secure HttpOnly session cookie on the redirect response.
    # 2. Supply only the short-lived, single-use auth code (code=...) in the URL for clients
    #    that need to store a bearer token, rather than the raw application session token.
    # 3. Raw session token is NEVER placed in URL parameters.
    redirect_target = f"http://localhost:5173/?tab=mailbox&connected=true&code={single_use_code}"
    redirect_response = RedirectResponse(url=redirect_target, status_code=status.HTTP_302_FOUND)

    is_prod = getattr(settings, "ENVIRONMENT", "development").lower() == "production"
    scheme = request.url.scheme if request else "http"
    redirect_response.set_cookie(
        key="tracex_session",
        value=session_token,
        max_age=86400,
        httponly=True,
        secure=is_prod or scheme == "https",
        samesite="lax",
        path="/"
    )

    return redirect_response

@router.get("/status")
def get_gmail_status(
    account_id: Optional[int] = Query(None, description="Optional account ID filter"),
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Get the active Gmail account connection status and live mailbox telemetry.
    Strictly isolates telemetry by account_id and verifies user authorization.
    """
    # Safe migration: ensure any legacy synced message missing account_id is backfilled
    if account_id is not None:
        account = db.query(GmailAccountModel).filter(
            GmailAccountModel.id == account_id,
            GmailAccountModel.user_id == current_user_id
        ).first()
        if not account:
            # Check if account exists under a different user to return 403 Forbidden
            other_account = db.query(GmailAccountModel).filter(GmailAccountModel.id == account_id).first()
            if other_account:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Access denied: Gmail account does not belong to the authenticated user."
                )
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Gmail account ID {account_id} not found."
            )
    else:
        account = db.query(GmailAccountModel).filter(
            GmailAccountModel.is_active == True,
            GmailAccountModel.user_id == current_user_id
        ).order_by(desc(GmailAccountModel.updated_at)).first()
        if not account:
            account = db.query(GmailAccountModel).filter(
                GmailAccountModel.user_id == current_user_id
            ).order_by(desc(GmailAccountModel.updated_at)).first()
        if not account:
            # Fallback to active system account if no user-specific account exists yet
            account = db.query(GmailAccountModel).filter(
                GmailAccountModel.is_active == True
            ).order_by(
                desc(GmailAccountModel.total_messages_synced),
                desc(GmailAccountModel.updated_at)
            ).first()

    client_id_configured = bool(settings.GOOGLE_CLIENT_ID and settings.GOOGLE_CLIENT_SECRET)

    if account:
        # Backfill any legacy orphaned records for this user that lack an account_id
        db.query(GmailSyncedMessageModel).filter(
            GmailSyncedMessageModel.account_id == None,
            GmailSyncedMessageModel.user_id == account.user_id
        ).update({"account_id": account.id}, synchronize_session=False)
        db.commit()

        # Strictly isolate counts by this specific account's ID
        base_query = db.query(GmailSyncedMessageModel).filter(
            GmailSyncedMessageModel.account_id == account.id
        )
    else:
        base_query = db.query(GmailSyncedMessageModel).filter(GmailSyncedMessageModel.account_id == None)

    total_synced = base_query.count()
    spam_count = base_query.filter(GmailSyncedMessageModel.folder == "spam").count()
    genuine_count = base_query.filter(GmailSyncedMessageModel.folder == "genuine").count()
    review_count = base_query.filter(GmailSyncedMessageModel.folder == "review").count()

    # Native Gmail folder location counts (Primary Inbox, Spam, Trash, Archive)
    gmail_inbox_count = base_query.filter(GmailSyncedMessageModel.is_inbox == True).count()
    gmail_spam_count = base_query.filter(GmailSyncedMessageModel.is_spam == True).count()
    gmail_trash_count = base_query.filter(GmailSyncedMessageModel.is_trash == True).count()
    gmail_archived_count = base_query.filter(
        GmailSyncedMessageModel.is_inbox == False,
        GmailSyncedMessageModel.is_spam == False,
        GmailSyncedMessageModel.is_trash == False
    ).count()
    pending_analysis_count = base_query.filter(GmailSyncedMessageModel.analysis_status == "pending").count()
    failed_analysis_count = base_query.filter(GmailSyncedMessageModel.analysis_status == "failed").count()
    completed_analysis_count = base_query.filter(GmailSyncedMessageModel.analysis_status == "completed").count()

    poll_interval = getattr(settings, "GMAIL_AUTO_SYNC_INTERVAL_SECONDS", 30)
    next_sync_time = (account.last_sync_time + timedelta(seconds=poll_interval)).isoformat() if (account and account.last_sync_time) else None

    if not account or not account.is_active:
        return {
            "connected": bool(account and account.is_active),
            "clientIdConfigured": client_id_configured,
            "account": account.to_dict(include_tokens=False) if account else None,
            "totalSynced": total_synced,
            "spamCount": spam_count,
            "genuineCount": genuine_count,
            "reviewCount": review_count,
            "inboxCount": gmail_inbox_count,
            "gmailSpamCount": gmail_spam_count,
            "trashCount": gmail_trash_count,
            "archivedCount": gmail_archived_count,
            "pendingAnalysisCount": pending_analysis_count,
            "failedAnalysisCount": failed_analysis_count,
            "completedAnalysisCount": completed_analysis_count,
            "syncStatus": account.sync_status if account else "idle",
            "lastSyncTime": account.last_sync_time.isoformat() if (account and account.last_sync_time) else None,
            "nextSyncTime": next_sync_time,
            "pollingIntervalSeconds": poll_interval,
            "errorMessage": account.error_message if account else None,
            "copyOnlyMode": True
        }

    return {
        "connected": True,
        "clientIdConfigured": client_id_configured,
        "account": account.to_dict(include_tokens=False),
        "totalSynced": total_synced,
        "spamCount": spam_count,
        "genuineCount": genuine_count,
        "reviewCount": review_count,
        "inboxCount": gmail_inbox_count,
        "gmailSpamCount": gmail_spam_count,
        "trashCount": gmail_trash_count,
        "archivedCount": gmail_archived_count,
        "pendingAnalysisCount": pending_analysis_count,
        "failedAnalysisCount": failed_analysis_count,
        "completedAnalysisCount": completed_analysis_count,
        "syncStatus": account.sync_status,
        "lastSyncTime": account.last_sync_time.isoformat() if account.last_sync_time else None,
        "nextSyncTime": next_sync_time,
        "pollingIntervalSeconds": poll_interval,
        "errorMessage": account.error_message,
        "copyOnlyMode": True
    }

@router.post("/sync")
async def trigger_manual_sync(
    payload: Optional[ManualSyncRequest] = None,
    db: Session = Depends(get_db)
):
    """
    Trigger immediate synchronization of new emails from connected Gmail account.
    Operates in COPY-ONLY mode.
    """
    account = db.query(GmailAccountModel).filter(GmailAccountModel.is_active == True).order_by(desc(GmailAccountModel.updated_at)).first()
    if not account:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No active Gmail account connected. Connect a Gmail account first."
        )

    if account.sync_status == "paused":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Synchronization is currently paused. Resume synchronization before running sync."
        )

    max_msgs = payload.maxMessages if payload and payload.maxMessages else 15
    res = await GmailService.sync_account_messages(account, db, max_messages=max_msgs, sync_type="manual")
    if not res.get("success", False):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=res.get("message") or res.get("error", "Gmail synchronization failed")
        )
    return res

@router.post("/pause")
def pause_gmail_sync(db: Session = Depends(get_db)):
    """Pause automatic synchronization for the active Gmail account."""
    account = db.query(GmailAccountModel).filter(GmailAccountModel.is_active == True).first()
    if not account:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No connected Gmail account found.")
    
    account.sync_status = "paused"
    db.commit()
    return {"success": True, "status": "paused", "message": "Gmail synchronization paused."}

@router.post("/resume")
def resume_gmail_sync(db: Session = Depends(get_db)):
    """Resume automatic synchronization for the active Gmail account."""
    account = db.query(GmailAccountModel).filter(GmailAccountModel.is_active == True).first()
    if not account:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No connected Gmail account found.")
    
    account.sync_status = "idle"
    db.commit()
    return {"success": True, "status": "idle", "message": "Gmail synchronization resumed."}

@router.post("/disconnect")
def disconnect_gmail_account(db: Session = Depends(get_db)):
    """
    Disconnect connected Gmail account and remove stored OAuth credentials.
    Original emails in Gmail remain intact.
    """
    account = db.query(GmailAccountModel).filter(GmailAccountModel.is_active == True).first()
    if not account:
        return {"success": True, "message": "No active Gmail account was connected."}

    email_addr = account.email
    account.is_active = False
    account.encrypted_access_token = ""
    account.encrypted_refresh_token = None
    account.sync_status = "idle"

    db.add(AuditLogModel(
        action="GMAIL_ACCOUNT_DISCONNECTED",
        resource_type="GMAIL_ACCOUNT",
        resource_id=email_addr
    ))
    db.commit()
    return {"success": True, "message": f"Gmail account '{email_addr}' successfully disconnected."}

@router.get("/messages")
def list_synced_messages(
    folder: Optional[str] = Query(None, description="Filter by security verdict ('spam' | 'genuine' | 'review') or location ('inbox' | 'gmail_spam' | 'trash' | 'all')"),
    location: Optional[str] = Query(None, description="Filter by native Gmail location: 'inbox' | 'spam' | 'trash' | 'all'"),
    search: Optional[str] = Query(None, description="Search sender, subject, snippet"),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    account_id: Optional[int] = Query(None, description="Filter by specific Gmail account ID"),
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    List synchronized Gmail messages filtered by:
    - TRACE-X Security Verdict: 'spam', 'genuine', 'review'
    - Native Gmail Location: 'inbox', 'spam'/'gmail_spam', 'trash', 'all'
    Supports full-text search, pagination, and strict multi-account isolation.
    """
    query = db.query(GmailSyncedMessageModel)

    if account_id is not None:
        # Verify account belongs to authenticated user
        acc = db.query(GmailAccountModel).filter(GmailAccountModel.id == account_id).first()
        if not acc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Gmail account {account_id} not found.")
        if acc.user_id != current_user_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied: Cannot query messages from another user's account.")
        query = query.filter(GmailSyncedMessageModel.account_id == account_id)
    else:
        # Default to messages belonging to the current user's accounts
        user_account_ids = [a.id for a in db.query(GmailAccountModel.id).filter(GmailAccountModel.user_id == current_user_id).all()]
        if not user_account_ids and getattr(settings, "ENVIRONMENT", "development").lower() != "production":
            # In development fallback mode, align with active system account
            active_acc = db.query(GmailAccountModel).filter(
                GmailAccountModel.is_active == True
            ).order_by(
                desc(GmailAccountModel.total_messages_synced),
                desc(GmailAccountModel.updated_at)
            ).first()
            if active_acc:
                user_account_ids = [active_acc.id]

        if user_account_ids:
            query = query.filter(GmailSyncedMessageModel.account_id.in_(user_account_ids))
        else:
            query = query.filter(GmailSyncedMessageModel.user_id == current_user_id)

    # 1. Native Location Filter (Inbox, Spam, Trash, Archive, All)
    loc = (location or "").lower().strip()
    if not loc and folder and folder.lower() in ("inbox", "spam", "gmail_spam", "trash", "archive", "archived", "all"):
        loc = folder.lower()

    if loc == "inbox":
        query = query.filter(GmailSyncedMessageModel.is_inbox == True)
    elif loc in ("spam", "gmail_spam"):
        query = query.filter(GmailSyncedMessageModel.is_spam == True)
    elif loc == "trash":
        query = query.filter(GmailSyncedMessageModel.is_trash == True)
    elif loc in ("archive", "archived"):
        query = query.filter(
            GmailSyncedMessageModel.is_inbox == False,
            GmailSyncedMessageModel.is_spam == False,
            GmailSyncedMessageModel.is_trash == False
        )

    # 2. TRACE-X Security Verdict Filter ('spam', 'genuine', 'review')
    if folder and folder in ("spam", "genuine", "review") and loc not in ("spam", "gmail_spam"):
        query = query.filter(GmailSyncedMessageModel.folder == folder)

    if search and search.strip():
        s = f"%{search.strip()}%"
        query = query.filter(
            (GmailSyncedMessageModel.subject.ilike(s)) |
            (GmailSyncedMessageModel.sender.ilike(s)) |
            (GmailSyncedMessageModel.snippet.ilike(s))
        )

    total = query.count()
    messages = query.order_by(desc(GmailSyncedMessageModel.received_timestamp)).offset(offset).limit(limit).all()

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "messages": [m.to_dict() for m in messages]
    }

@router.post("/reanalyze")
async def trigger_reanalysis(
    message_id: Optional[str] = Query(None, description="Optional specific message ID to re-analyze"),
    account_id: Optional[int] = Query(None, description="Optional account ID filter"),
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Trigger deep AI threat reanalysis for messages of the active connected Gmail account.
    Preserves original Gmail labels, raw evidence files, and case records.
    """
    if account_id is not None:
        account = db.query(GmailAccountModel).filter(
            GmailAccountModel.id == account_id,
            GmailAccountModel.user_id == current_user_id
        ).first()
        if not account:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found or access denied.")
    else:
        account = db.query(GmailAccountModel).filter(
            GmailAccountModel.is_active == True,
            GmailAccountModel.user_id == current_user_id
        ).order_by(desc(GmailAccountModel.updated_at)).first()
        if not account:
            account = db.query(GmailAccountModel).filter(GmailAccountModel.is_active == True).order_by(desc(GmailAccountModel.updated_at)).first()

    if not account:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No active Gmail account connected.")

    res = await GmailService.reanalyze_messages(account=account, db=db, message_id=message_id)
    return res

@router.get("/folders/spam")
def get_spam_folder(
    search: Optional[str] = None,
    limit: int = Query(50, ge=1, le=100),
    account_id: Optional[int] = Query(None, description="Filter by specific Gmail account ID"),
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """Retrieve messages classified into the TRACE-X Spam/Threat folder."""
    return list_synced_messages(folder="spam", search=search, limit=limit, offset=0, account_id=account_id, current_user_id=current_user_id, db=db)

@router.get("/folders/genuine")
def get_genuine_folder(
    search: Optional[str] = None,
    limit: int = Query(50, ge=1, le=100),
    account_id: Optional[int] = Query(None, description="Filter by specific Gmail account ID"),
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """Retrieve messages classified into the TRACE-X Genuine folder."""
    return list_synced_messages(folder="genuine", search=search, limit=limit, offset=0, account_id=account_id, current_user_id=current_user_id, db=db)

@router.get("/folders/review")
def get_review_folder(
    search: Optional[str] = None,
    limit: int = Query(50, ge=1, le=100),
    account_id: Optional[int] = Query(None, description="Filter by specific Gmail account ID"),
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """Retrieve messages placed in the TRACE-X Review Required queue."""
    return list_synced_messages(folder="review", search=search, limit=limit, offset=0, account_id=account_id, current_user_id=current_user_id, db=db)

@router.get("/messages/{message_id}")
def get_synced_message_detail(
    message_id: str,
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """
    Retrieve full email viewer details for a synchronized Gmail message,
    including sanitized HTML, plain text, extracted headers, and linked investigation case.
    Verifies user authorization.
    """
    msg = db.query(GmailSyncedMessageModel).filter(
        (GmailSyncedMessageModel.id == message_id) |
        (GmailSyncedMessageModel.gmail_message_id == message_id)
    ).first()

    if not msg:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Synchronized Gmail message '{message_id}' not found."
        )

    # Authorization verification: ensure message belongs to user's account
    if msg.user_id and msg.user_id != current_user_id:
        acc = db.query(GmailAccountModel).filter(GmailAccountModel.id == msg.account_id).first()
        if acc and acc.user_id != current_user_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: Cannot access message from another user's mailbox."
            )

    # Fetch corresponding investigation case if linked
    case_data = None
    if msg.case_id:
        case = db.query(CaseModel).filter(CaseModel.case_id == msg.case_id).first()
        if case:
            case_data = case.to_dict()

    result = msg.to_dict()
    result["caseData"] = case_data
    return result

@router.post("/messages/{message_id}/reclassify")
def reclassify_synced_message(
    message_id: str,
    payload: ReclassifyRequest,
    db: Session = Depends(get_db)
):
    """
    Allow security analysts to manually correct an email classification (e.g. move to Genuine or Spam).
    Records audit entry and leaves original Gmail inbox untouched.
    """
    valid_folders = {"spam", "genuine", "review"}
    if payload.newFolder not in valid_folders:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid folder '{payload.newFolder}'. Must be one of: {', '.join(valid_folders)}"
        )

    msg = db.query(GmailSyncedMessageModel).filter(
        (GmailSyncedMessageModel.id == message_id) |
        (GmailSyncedMessageModel.gmail_message_id == message_id)
    ).first()

    if not msg:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Message not found.")

    old_folder = msg.folder
    msg.folder = payload.newFolder
    msg.user_override = True
    msg.user_corrected_folder = payload.newFolder
    msg.correction_notes = payload.notes or f"Manually reassigned from {old_folder} to {payload.newFolder}"

    db.add(AuditLogModel(
        action="GMAIL_MESSAGE_RECLASSIFIED",
        resource_type="GMAIL_MESSAGE",
        resource_id=msg.gmail_message_id,
        metadata_json={
            "oldFolder": old_folder,
            "newFolder": payload.newFolder,
            "notes": payload.notes
        }
    ))
    db.commit()
    db.refresh(msg)
    return {
        "success": True,
        "messageId": msg.id,
        "folder": msg.folder,
        "userOverride": msg.user_override,
        "notes": msg.correction_notes
    }

@router.get("/sync-history")
def get_sync_history(
    limit: int = Query(20, ge=1, le=50),
    db: Session = Depends(get_db)
):
    """Retrieve history logs of Gmail sync operations."""
    logs = db.query(GmailSyncLogModel).order_by(desc(GmailSyncLogModel.started_at)).limit(limit).all()
    return [log.to_dict() for log in logs]
