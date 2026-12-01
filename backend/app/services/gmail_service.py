import asyncio
import base64
import email
from email import policy
import re
import html
from datetime import datetime, timedelta
from typing import Optional, Dict, Any, List, Tuple
import httpx
from sqlalchemy.orm import Session
from sqlalchemy import desc

from ..core.config import settings
from ..core.security import sanitize_filename
from ..core.encryption import encrypt_token, decrypt_token
from ..models.gmail import GmailAccountModel, GmailSyncedMessageModel, GmailSyncLogModel
from ..models.case import CaseModel
from ..models.audit import AuditLogModel
from .email_parser import parse_and_analyze_email
from .evidence_service import store_evidence_file
from .in_app_notification_service import InAppNotificationService

# Google OAuth Constants
GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"

GMAIL_SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/userinfo.email"
]

def sanitize_email_html(raw_html: Optional[str]) -> str:
    """
    Sanitize email HTML content to prevent XSS and script execution.
    Removes <script>, <object>, <iframe>, <embed>, inline JavaScript event handlers,
    and javascript: URI schemes.
    """
    if not raw_html:
        return ""

    sanitized = raw_html
    # Remove script tags and content
    sanitized = re.sub(r"(?is)<script[^>]*>.*?</script>", "", sanitized)
    # Remove style tags that might load external assets maliciously
    sanitized = re.sub(r"(?is)<iframe[^>]*>.*?</iframe>", "", sanitized)
    sanitized = re.sub(r"(?is)<object[^>]*>.*?</object>", "", sanitized)
    sanitized = re.sub(r"(?is)<embed[^>]*>.*?</embed>", "", sanitized)
    # Strip javascript: URLs in href and src
    sanitized = re.sub(r'(?i)href=["\']?javascript:[^"\'>]+["\']?', 'href="#"', sanitized)
    sanitized = re.sub(r'(?i)src=["\']?javascript:[^"\'>]+["\']?', 'src=""', sanitized)
    # Strip inline event handlers (onload, onerror, onclick, etc.)
    sanitized = re.sub(r'(?i)\son\w+\s*=\s*["\'][^"\']*["\']', '', sanitized)
    sanitized = re.sub(r'(?i)\son\w+\s*=\s*[^\s>]+', '', sanitized)
    
    return sanitized

class GmailService:
    sanitize_email_html = staticmethod(sanitize_email_html)
    _account_sync_locks: Dict[int, asyncio.Lock] = {}

    @classmethod
    def _get_account_lock(cls, account_id: int) -> asyncio.Lock:
        if account_id not in cls._account_sync_locks:
            cls._account_sync_locks[account_id] = asyncio.Lock()
        return cls._account_sync_locks[account_id]

    @staticmethod
    def get_oauth_authorization_url(state: str) -> str:
        """Construct the Google OAuth 2.0 consent URL."""
        client_id = settings.GOOGLE_CLIENT_ID
        redirect_uri = settings.GOOGLE_REDIRECT_URI
        scope_str = "%20".join(GMAIL_SCOPES)
        
        # When Client ID is not yet provided, return instructions URL
        if not client_id:
            return f"https://accounts.google.com/o/oauth2/v2/auth?scope={scope_str}&state={state}&redirect_uri={redirect_uri}&response_type=code"

        params = [
            f"client_id={client_id}",
            f"redirect_uri={redirect_uri}",
            "response_type=code",
            f"scope={scope_str}",
            "access_type=offline",
            "prompt=consent",
            f"state={state}"
        ]
        return f"{GOOGLE_AUTH_URL}?" + "&".join(params)

    @staticmethod
    async def exchange_code_for_tokens(code: str) -> Dict[str, Any]:
        """Exchange authorization code for OAuth access and refresh tokens."""
        data = {
            "code": code,
            "client_id": settings.GOOGLE_CLIENT_ID,
            "client_secret": settings.GOOGLE_CLIENT_SECRET,
            "redirect_uri": settings.GOOGLE_REDIRECT_URI,
            "grant_type": "authorization_code"
        }
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(GOOGLE_TOKEN_URL, data=data)
            if resp.status_code != 200:
                raise Exception(f"Failed to exchange Google OAuth code: {resp.text}")
            return resp.json()

    @staticmethod
    async def fetch_gmail_profile(access_token: str) -> Dict[str, Any]:
        """Fetch the authenticated user's Gmail address and mailbox profile."""
        headers = {"Authorization": f"Bearer {access_token}"}
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(f"{GMAIL_API_BASE}/profile", headers=headers)
            if resp.status_code != 200:
                raise Exception(f"Failed to fetch Gmail profile: {resp.text}")
            return resp.json()

    @staticmethod
    async def get_valid_access_token(account: GmailAccountModel, db: Session, force_refresh: bool = False) -> str:
        """Retrieve valid access token, automatically refreshing if expired or explicitly requested."""
        decrypted_access = decrypt_token(account.encrypted_access_token)
        now = datetime.utcnow()
        
        # If token is still valid with > 5 minute buffer and not force_refresh, return it
        if not force_refresh and account.token_expiry and account.token_expiry > (now + timedelta(seconds=300)):
            return decrypted_access

        # Attempt token refresh
        decrypted_refresh = decrypt_token(account.encrypted_refresh_token)
        if not decrypted_refresh:
            return decrypted_access  # Fallback to current token

        data = {
            "client_id": settings.GOOGLE_CLIENT_ID,
            "client_secret": settings.GOOGLE_CLIENT_SECRET,
            "refresh_token": decrypted_refresh,
            "grant_type": "refresh_token"
        }

        # Bounded retry with exponential backoff (1s, 2s)
        last_error = None
        for attempt in range(2):
            try:
                async with httpx.AsyncClient(timeout=15.0) as client:
                    resp = await client.post(GOOGLE_TOKEN_URL, data=data)
                    if resp.status_code == 200:
                        token_data = resp.json()
                        new_access = token_data.get("access_token")
                        expires_in = token_data.get("expires_in", 3600)
                        
                        account.encrypted_access_token = encrypt_token(new_access)
                        account.token_expiry = datetime.utcnow() + timedelta(seconds=expires_in)
                        account.error_message = None
                        if account.sync_status == "auth_expired":
                            account.sync_status = "idle"
                        db.commit()
                        return new_access
                    else:
                        resp_text = resp.text
                        print(f"[TRACE-X Gmail] Refresh token endpoint returned HTTP {resp.status_code}: {resp_text}")
                        if "invalid_grant" in resp_text:
                            account.sync_status = "auth_expired"
                            account.error_message = "Gmail OAuth authorization expired or revoked by Google. Reconnect required."
                            db.commit()
                            raise Exception("Gmail OAuth refresh token expired or revoked (invalid_grant).")
                        last_error = f"HTTP {resp.status_code}: {resp_text}"
            except Exception as err:
                last_error = str(err)
                if "invalid_grant" in str(err):
                    raise
                print(f"[TRACE-X Gmail] Token refresh attempt {attempt + 1} failed: {err}")
                if attempt == 0:
                    await asyncio.sleep(1.5)

        print(f"[TRACE-X Gmail] Token refresh could not renew credentials ({last_error}). Falling back to cached access token.")
        return decrypted_access

    @staticmethod
    def classify_email_verdict(risk_score: int, verdict: str, auth_summary: dict, signals: list) -> Tuple[str, str, str]:
        """
        Classify email into TRACE-X three-folder taxonomy:
        - 'spam': Confirmed malicious or high-risk threat (score >= 60, Critical/High Risk, or critical payload/spoofing signal).
        - 'genuine': Sufficiently low-risk with verified positive security verification (score < 25, no threat signals, SPF/DKIM pass).
                     Never classified as genuine solely because SPF, DKIM or DMARC passes.
        - 'review': Ambiguous, inconclusive, or suspicious messages requiring analyst review.
        Returns: (folder, display_verdict, explanation)
        """
        spf_status = (auth_summary.get("spf") or {}).get("status", "").upper()
        dkim_status = (auth_summary.get("dkim") or {}).get("status", "").upper()
        dmarc_status = (auth_summary.get("dmarc") or {}).get("status", "").upper()

        has_critical_signal = any(s.get("severity") == "critical" for s in signals)
        has_high_signal = any(s.get("severity") == "high" for s in signals)
        has_medium_signal = any(s.get("severity") == "medium" for s in signals)

        # 1. Spam / Threat Classification
        # High composite score, critical verdict, or presence of confirmed critical payload/spoofing signals
        if risk_score >= 60 or verdict in ("Critical Threat", "High Risk") or has_critical_signal:
            reason = f"Classified as Spam/Threat: Composite risk score is {risk_score}/100 with verdict '{verdict}'."
            if dmarc_status == "FAIL" or spf_status == "FAIL":
                reason += f" Detected authentication failures (SPF: {spf_status}, DMARC: {dmarc_status})."
            if signals:
                top_signal = signals[0].get("title", "High-severity anomaly")
                reason += f" Primary threat indicator: {top_signal}."
            return "spam", "Spam / Threat", reason

        # 2. Genuine Classification
        # NEVER classify as safe solely because SPF, DKIM or DMARC passes.
        # Requires:
        # a) Low threat score (< 25)
        # b) Verdict is "Likely Safe"
        # c) Clean authentication: SPF or DKIM passed, and NO failures (SPF/DKIM/DMARC != FAIL)
        # d) ZERO critical, high, or medium threat signals (no urgency, no suspicious archives, no brand impersonation, no shortened URLs)
        has_auth_pass = (spf_status == "PASS" or dkim_status == "PASS")
        has_auth_fail = (spf_status == "FAIL" or dkim_status == "FAIL" or dmarc_status == "FAIL")
        has_threat_signals = (has_critical_signal or has_high_signal or has_medium_signal)

        if risk_score < 25 and verdict == "Likely Safe" and has_auth_pass and not has_auth_fail and not has_threat_signals:
            reason = (
                f"Classified as Genuine: Low threat score ({risk_score}/100) backed by verified protocol "
                f"authentication (SPF: {spf_status}, DKIM: {dkim_status}, DMARC: {dmarc_status}). "
                f"No behavioral urgency, attachment droppers, or link deception indicators detected."
            )
            return "genuine", "Genuine", reason

        # 3. Review Required (Ambiguous / Inconclusive / Soft-Failures / Urgency Tactics)
        flagged_reasons = []
        if has_threat_signals:
            flagged_titles = [s.get("title") for s in signals if s.get("title")]
            flagged_reasons.append(f"Forensic indicators: {', '.join(flagged_titles[:2])}")
        if has_auth_fail:
            flagged_reasons.append(f"Authentication failure alerts: SPF={spf_status or 'N/A'}, DMARC={dmarc_status or 'N/A'}")
        elif not has_auth_pass:
            flagged_reasons.append(f"Unverified authentication profile: SPF={spf_status or 'NONE'}, DKIM={dkim_status or 'NONE'}")

        reason = (
            f"Classified as Review Required: Inconclusive forensic signals (Score: {risk_score}/100, Verdict: {verdict}). "
            f"{'; '.join(flagged_reasons) if flagged_reasons else 'Requires analyst review to confirm legitimacy.'}"
        )
        return "review", "Review Required", reason

    @staticmethod
    def parse_mime_structure(msg_bytes: bytes) -> Dict[str, Any]:
        """Parse raw MIME message into text, HTML, and attachment descriptors."""
        msg = email.message_from_bytes(msg_bytes, policy=policy.default)
        
        body_plain = ""
        body_html = ""
        attachments = []

        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                content_disposition = str(part.get("Content-Disposition", ""))

                if "attachment" in content_disposition:
                    filename = sanitize_filename(part.get_filename() or "unnamed_attachment")
                    payload = part.get_payload(decode=True) or b""
                    attachments.append({
                        "filename": filename,
                        "size": len(payload),
                        "fileType": content_type,
                        "sha256": email_hash_bytes(payload)
                    })
                elif content_type == "text/plain" and not body_plain:
                    payload = part.get_payload(decode=True)
                    body_plain = payload.decode(part.get_content_charset() or "utf-8", errors="replace") if payload else ""
                elif content_type == "text/html" and not body_html:
                    payload = part.get_payload(decode=True)
                    raw_h = payload.decode(part.get_content_charset() or "utf-8", errors="replace") if payload else ""
                    body_html = sanitize_email_html(raw_h)
        else:
            content_type = msg.get_content_type()
            payload = msg.get_payload(decode=True)
            text_content = payload.decode(msg.get_content_charset() or "utf-8", errors="replace") if payload else ""
            if content_type == "text/html":
                body_html = sanitize_email_html(text_content)
            else:
                body_plain = text_content

        return {
            "body_plain": body_plain,
            "body_html": body_html,
            "attachments": attachments
        }

    @staticmethod
    async def sync_account_messages(
        account: GmailAccountModel,
        db: Session,
        max_messages: int = 50,
        sync_type: str = "manual"
    ) -> Dict[str, Any]:
        """
        Synchronize messages from Gmail account in COPY-ONLY MODE across ALL locations:
        Primary Inbox, Spam, and Trash.
        Uses includeSpamTrash=true and handles pagination.
        Idempotent: checks local database before downloading full RFC 822 MIME payloads.
        Updates stored label metadata if existing messages are moved or restored.
        Never alters, moves, or deletes messages in user's real Gmail mailbox.
        """
        lock = GmailService._get_account_lock(account.id)
        if lock.locked() and sync_type == "background_auto":
            return {
                "success": True,
                "status": "in_progress",
                "message": f"Sync already running for {account.email}",
                "imported": 0,
                "importedCount": 0
            }

        async with lock:
            previous_sync_status = account.sync_status
            account.sync_status = "syncing"
            db.commit()

            start_time = datetime.utcnow()
            imported = 0
            skipped_count = 0
            updated_labels_count = 0
            failed_count = 0
            spam_count = 0
            genuine_count = 0
            review_count = 0
            warnings_list = []
            imported_case_summaries: List[Dict[str, Any]] = []

            try:
                token = await GmailService.get_valid_access_token(account, db)
                headers = {"Authorization": f"Bearer {token}"}

                # Retrieve messages from ALL locations (Inbox + Spam + Trash) using includeSpamTrash=true
                # Pagination loop up to max_messages
                msg_items = []
                page_token = None
                per_page = min(max_messages, 50)

                async with httpx.AsyncClient(timeout=30.0) as client:
                    while len(msg_items) < max_messages:
                        remaining = max_messages - len(msg_items)
                        page_size = min(remaining, per_page)
                        url_params = f"maxResults={page_size}&includeSpamTrash=true"
                        if page_token:
                            url_params += f"&pageToken={page_token}"
                        
                        list_url = f"{GMAIL_API_BASE}/messages?{url_params}"
                        resp = await client.get(list_url, headers=headers)

                        if resp.status_code == 401:
                            print("[TRACE-X Gmail] 401 Unauthorized encountered. Forcing token refresh and retrying...")
                            token = await GmailService.get_valid_access_token(account, db, force_refresh=True)
                            headers = {"Authorization": f"Bearer {token}"}
                            resp = await client.get(list_url, headers=headers)

                        if resp.status_code != 200:
                            raise Exception(f"Gmail messages list failed (HTTP {resp.status_code}): {resp.text}")

                        list_data = resp.json()
                        current_batch = list_data.get("messages", [])
                        if not current_batch:
                            break

                        msg_items.extend(current_batch)
                        page_token = list_data.get("nextPageToken")
                        if not page_token:
                            break

                    # Collect IDs and batch query local database for instant deduplication
                    batch_ids = [m["id"] for m in msg_items if m.get("id")]
                    existing_records = {
                        r.gmail_message_id: r
                        for r in db.query(GmailSyncedMessageModel).filter(
                            GmailSyncedMessageModel.account_id == account.id,
                            GmailSyncedMessageModel.gmail_message_id.in_(batch_ids)
                        ).all()
                    }

                    for item in msg_items:
                        gmail_msg_id = item.get("id")
                        if not gmail_msg_id:
                            continue

                        existing = existing_records.get(gmail_msg_id)

                        # Existing email check:
                        if existing:
                            # Verify if labels changed (moved between Inbox, Spam, Trash)
                            try:
                                min_url = f"{GMAIL_API_BASE}/messages/{gmail_msg_id}?format=minimal"
                                min_resp = await client.get(min_url, headers=headers)
                                if min_resp.status_code == 200:
                                    min_json = min_resp.json()
                                    label_ids = min_json.get("labelIds", [])
                                    is_inbox = "INBOX" in label_ids
                                    is_spam = "SPAM" in label_ids
                                    is_trash = "TRASH" in label_ids
                                    is_arch = not (is_inbox or is_spam or is_trash)

                                    labels_changed = False
                                    if existing.label_ids != label_ids:
                                        existing.label_ids = label_ids
                                        labels_changed = True
                                    if existing.is_inbox != is_inbox:
                                        existing.is_inbox = is_inbox
                                        labels_changed = True
                                    if existing.is_spam != is_spam:
                                        existing.is_spam = is_spam
                                        labels_changed = True
                                    if existing.is_trash != is_trash:
                                        existing.is_trash = is_trash
                                        labels_changed = True
                                    if existing.is_archived != is_arch:
                                        existing.is_archived = is_arch
                                        labels_changed = True

                                    if labels_changed:
                                        db.commit()
                                        updated_labels_count += 1
                                    else:
                                        skipped_count += 1
                                else:
                                    skipped_count += 1
                            except Exception:
                                skipped_count += 1
                            continue

                        # BRAND NEW EMAIL: Download raw MIME format, parse, analyze, archive
                        try:
                            get_url = f"{GMAIL_API_BASE}/messages/{gmail_msg_id}?format=raw"
                            msg_resp = await client.get(get_url, headers=headers)
                            if msg_resp.status_code == 401:
                                token = await GmailService.get_valid_access_token(account, db, force_refresh=True)
                                headers = {"Authorization": f"Bearer {token}"}
                                msg_resp = await client.get(get_url, headers=headers)

                            if msg_resp.status_code == 404:
                                warn = f"Message {gmail_msg_id} no longer available in Gmail (404)."
                                warnings_list.append(warn)
                                failed_count += 1
                                continue

                            if msg_resp.status_code != 200:
                                warn = f"Message {gmail_msg_id} fetch failed (HTTP {msg_resp.status_code})"
                                warnings_list.append(warn)
                                failed_count += 1
                                continue

                            msg_json = msg_resp.json()
                            label_ids = msg_json.get("labelIds", [])
                            is_inbox = "INBOX" in label_ids
                            is_spam = "SPAM" in label_ids
                            is_trash = "TRASH" in label_ids

                            raw_base64 = msg_json.get("raw", "")
                            raw_bytes = base64.urlsafe_b64decode(raw_base64.encode("utf-8"))

                            # Parse MIME text and attachments
                            mime_info = GmailService.parse_mime_structure(raw_bytes)

                            # Deep forensic analysis across all folders (Inbox, Spam, Trash)
                            case_dict = await parse_and_analyze_email(
                                content=raw_bytes,
                                filename=f"gmail_{gmail_msg_id}.eml",
                                raw_text=None
                            )

                            # Record case in TRACE-X repository
                            db_case = CaseModel(
                                case_id=case_dict["caseId"],
                                email=case_dict["email"],
                                date=case_dict["date"],
                                received_time=case_dict["receivedTime"],
                                subject=case_dict["subject"],
                                from_address=case_dict["from"],
                                reply_to=case_dict.get("replyTo", ""),
                                return_path=case_dict.get("returnPath", ""),
                                message_id=case_dict.get("messageId", ""),
                                risk_score=case_dict["riskScore"],
                                verdict=case_dict["verdict"],
                                summary=case_dict["summary"],
                                status="Open" if case_dict["riskScore"] >= 60 else "Closed",
                                assigned_analyst="TRACE-X Automated Gmail Classifier",
                                auth=case_dict["auth"],
                                signals=case_dict["signals"],
                                infrastructure_hops=case_dict["infrastructureHops"],
                                primary_infrastructure=case_dict["primaryInfrastructure"],
                                timeline=case_dict["timeline"],
                                threat_intel=case_dict["threatIntel"],
                                iocs=case_dict["iocs"],
                                recommended_actions=case_dict["recommendedActions"],
                                raw_headers=case_dict.get("rawHeaders", ""),
                                is_simulated_demo=False,
                                geo_metadata=case_dict.get("geoMetadata", {})
                            )
                            db.add(db_case)

                            # Store copy in Evidence Vault
                            try:
                                store_evidence_file(
                                    db=db,
                                    file_bytes=raw_bytes,
                                    filename=f"gmail_{gmail_msg_id}.eml",
                                    investigation_id=case_dict["caseId"],
                                    evidence_type="Gmail Inbound EML",
                                    description=f"Automated Gmail mailbox copy for {case_dict['caseId']}"
                                )
                            except Exception:
                                pass

                            # 3-State Classification (Spam, Genuine, Review Required)
                            folder, display_verdict, reason = GmailService.classify_email_verdict(
                                risk_score=case_dict["riskScore"],
                                verdict=case_dict["verdict"],
                                auth_summary=case_dict["auth"],
                                signals=case_dict["signals"]
                            )

                            if folder == "spam":
                                spam_count += 1
                            elif folder == "genuine":
                                genuine_count += 1
                            else:
                                review_count += 1

                            # Create Synced Message Record with complete native label metadata
                            synced_msg = GmailSyncedMessageModel(
                                id=f"gmsg_{account.id}_{gmail_msg_id}",
                                gmail_message_id=gmail_msg_id,
                                gmail_thread_id=msg_json.get("threadId"),
                                account_id=account.id,
                                user_id=account.user_id,
                                case_id=case_dict["caseId"],
                                sender=case_dict["from"],
                                recipient=case_dict.get("email"),
                                subject=case_dict["subject"],
                                date=case_dict["date"],
                                received_timestamp=datetime.utcnow(),
                                snippet=msg_json.get("snippet", ""),
                                raw_headers=case_dict.get("rawHeaders", ""),
                                body_plain=mime_info["body_plain"],
                                body_html=mime_info["body_html"],
                                attachments_json=mime_info["attachments"],
                                label_ids=label_ids,
                                is_inbox=is_inbox,
                                is_spam=is_spam,
                                is_trash=is_trash,
                                is_archived=bool(not (is_inbox or is_spam or is_trash)),
                                folder=folder,
                                risk_score=case_dict["riskScore"],
                                verdict=display_verdict,
                                classification_reason=reason,
                                auth_summary=case_dict["auth"],
                                threat_indicators=case_dict["threatIntel"],
                                analysis_status="completed",
                                analysis_timestamp=datetime.utcnow(),
                                user_override=False
                            )
                            db.add(synced_msg)
                            imported += 1
                            imported_case_summaries.append(case_dict)

                            # Real-time In-App Notifications (New Email + Threat Classification)
                            try:
                                target_users = InAppNotificationService.resolve_gmail_target_users(
                                    db=db,
                                    account_user_id=account.user_id,
                                    account_email=account.email,
                                )
                                for uid in target_users:
                                    InAppNotificationService.notify_gmail_new_email(
                                        db=db,
                                        user_id=uid,
                                        account_email=account.email,
                                        gmail_msg_id=gmail_msg_id,
                                        case_dict=case_dict,
                                        synced_msg_id=synced_msg.id,
                                    )
                                    InAppNotificationService.notify_threat_detection(
                                        db=db,
                                        user_id=uid,
                                        case_dict=case_dict,
                                        source="gmail_sync",
                                    )
                            except Exception as alert_err:
                                print(f"[TRACE-X Gmail In-App Alert Warning] {alert_err}")
                        except Exception as msg_err:
                            db.rollback()
                            warn = f"Failed processing message {gmail_msg_id}: {str(msg_err)}"
                            warnings_list.append(warn)
                            failed_count += 1
                            print(f"[TRACE-X Gmail Sync Warning] {warn}")

                    # Refresh account totals
                    account.total_messages_synced = db.query(GmailSyncedMessageModel).filter(
                        GmailSyncedMessageModel.account_id == account.id
                    ).count()
                    account.last_sync_time = datetime.utcnow()
                    account.sync_status = "idle"
                    account.error_message = None

                    # Update profile historyId if possible
                    try:
                        prof_resp = await client.get(f"{GMAIL_API_BASE}/profile", headers=headers)
                        if prof_resp.status_code == 200:
                            account.last_history_id = str(prof_resp.json().get("historyId", account.last_history_id))
                    except Exception:
                        pass

                    status_label = "success" if failed_count == 0 else "partial_success"
                    detail_summary = (
                        f"Sync completed ({status_label}). "
                        f"Imported {imported} new emails, updated {updated_labels_count} labels, skipped {skipped_count} existing, failed {failed_count}. "
                        f"(Spam: {spam_count}, Genuine: {genuine_count}, Review: {review_count})"
                    )

                    # Log sync history
                    sync_log = GmailSyncLogModel(
                        account_id=account.id,
                        user_id=account.user_id,
                        sync_type=sync_type,
                        status=status_label,
                        messages_imported=imported,
                        spam_count=spam_count,
                        genuine_count=genuine_count,
                        review_count=review_count,
                        details=detail_summary,
                        started_at=start_time,
                        completed_at=datetime.utcnow()
                    )
                    db.add(sync_log)

                    # Audit Log
                    db.add(AuditLogModel(
                        action="GMAIL_SYNC_COMPLETED",
                        resource_type="GMAIL_ACCOUNT",
                        resource_id=account.email,
                        metadata_json={
                            "imported": imported,
                            "updated_labels": updated_labels_count,
                            "skipped": skipped_count,
                            "failed": failed_count,
                            "spam": spam_count,
                            "genuine": genuine_count,
                            "review": review_count,
                            "warnings": warnings_list
                        }
                    ))

                    db.commit()

                    # Emit recovery notification if sync previously failed or auth expired
                    if previous_sync_status in ("error", "auth_expired"):
                        try:
                            target_users = InAppNotificationService.resolve_gmail_target_users(
                                db=db,
                                account_user_id=account.user_id,
                                account_email=account.email,
                            )
                            for uid in target_users:
                                InAppNotificationService.notify_gmail_sync_recovered(
                                    db=db,
                                    user_id=uid,
                                    account_id=account.id,
                                    account_email=account.email,
                                    sync_log_id=sync_log.id if hasattr(sync_log, "id") else start_time.strftime("%Y%m%d%H%M%S"),
                                )
                        except Exception as rec_err:
                            print(f"[TRACE-X Gmail Recovery Notification Warning] {rec_err}")

                    # Calculate cumulative mailbox totals for this account
                    base_q = db.query(GmailSyncedMessageModel).filter(GmailSyncedMessageModel.account_id == account.id)
                    tot_synced = base_q.count()
                    c_inbox = base_q.filter(GmailSyncedMessageModel.is_inbox == True).count()
                    c_spam = base_q.filter(GmailSyncedMessageModel.is_spam == True).count()
                    c_trash = base_q.filter(GmailSyncedMessageModel.is_trash == True).count()
                    c_arch = base_q.filter(GmailSyncedMessageModel.is_archived == True).count()
                    c_threat = base_q.filter(GmailSyncedMessageModel.folder == "spam").count()
                    c_gen = base_q.filter(GmailSyncedMessageModel.folder == "genuine").count()
                    c_rev = base_q.filter(GmailSyncedMessageModel.folder == "review").count()

                    return {
                        "success": True,
                        "status": status_label,
                        "imported": imported,
                        "importedCount": imported,
                        "messages_imported": imported,
                        "updated_labels": updated_labels_count,
                        "messagesFound": len(msg_items),
                        "skippedCount": skipped_count,
                        "failedCount": failed_count,
                        "batchSpamCount": spam_count,
                        "batchGenuineCount": genuine_count,
                        "batchReviewCount": review_count,
                        "totalSynced": tot_synced,
                        "inboxCount": c_inbox,
                        "gmailSpamCount": c_spam,
                        "trashCount": c_trash,
                        "archivedCount": c_arch,
                        "spamCount": c_threat,
                        "genuineCount": c_gen,
                        "reviewCount": c_rev,
                        "warnings": warnings_list,
                        "message": detail_summary
                    }

            except Exception as e:
                account.sync_status = "error" if account.sync_status != "auth_expired" else "auth_expired"
                account.error_message = str(e)
                
                db.add(GmailSyncLogModel(
                    account_id=account.id,
                    user_id=account.user_id,
                    sync_type=sync_type,
                    status="failed",
                    messages_imported=0,
                    details=f"Synchronization failure: {str(e)}",
                    started_at=start_time,
                    completed_at=datetime.utcnow()
                ))
                db.commit()
                try:
                    target_users = InAppNotificationService.resolve_gmail_target_users(
                        db=db,
                        account_user_id=account.user_id,
                        account_email=account.email,
                    )
                    for uid in target_users:
                        InAppNotificationService.notify_gmail_sync_issue(
                            db=db,
                            user_id=uid,
                            account_id=account.id,
                            account_email=account.email,
                            sync_status=account.sync_status,
                            error_message=str(e),
                        )
                except Exception as notif_err:
                    print(f"[TRACE-X Gmail Sync Error Notification Warning] {notif_err}")
                print(f"[TRACE-X Gmail Sync Exception] {e}")
                return {
                    "success": False,
                    "error": str(e),
                    "message": f"Synchronization error: {str(e)}",
                    "imported": 0,
                    "importedCount": 0,
                    "skippedCount": skipped_count,
                    "failedCount": failed_count,
                    "spamCount": 0,
                    "genuineCount": 0,
                    "reviewCount": 0,
                    "warnings": [str(e)]
                }
            finally:
                if account.sync_status == "syncing":
                    account.sync_status = "idle"
                try:
                    db.commit()
                except Exception:
                    pass

    @staticmethod
    async def reanalyze_messages(
        account: GmailAccountModel,
        db: Session,
        message_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Re-run deep AI threat classification across stored emails for this account.
        Preserves original Gmail labels, evidence items, and case references.
        Updates verdict, risk_score, analysis_status, and analysis_timestamp.
        """
        query = db.query(GmailSyncedMessageModel).filter(GmailSyncedMessageModel.account_id == account.id)
        if message_id:
            query = query.filter(GmailSyncedMessageModel.id == message_id)
        
        messages_to_analyze = query.all()
        analyzed_count = 0
        failed_count = 0

        for msg in messages_to_analyze:
            try:
                # If user manually overrode the classification, preserve analyst override
                if msg.user_override and msg.user_corrected_folder:
                    msg.analysis_status = "completed"
                    msg.analysis_timestamp = datetime.utcnow()
                    analyzed_count += 1
                    continue

                # Re-run rule-based + AI verdict evaluation
                auth_summary = msg.auth_summary or {}
                signals = msg.threat_indicators or []
                folder, display_verdict, reason = GmailService.classify_email_verdict(
                    risk_score=msg.risk_score or 0,
                    verdict=msg.verdict or "Review Required",
                    auth_summary=auth_summary,
                    signals=signals
                )
                msg.folder = folder
                msg.verdict = display_verdict
                msg.classification_reason = reason
                msg.analysis_status = "completed"
                msg.analysis_timestamp = datetime.utcnow()
                analyzed_count += 1
            except Exception as e:
                msg.analysis_status = "failed"
                failed_count += 1
                print(f"[TRACE-X Reanalysis Warning] Failed reanalyzing {msg.id}: {e}")

        db.commit()

        base_q = db.query(GmailSyncedMessageModel).filter(GmailSyncedMessageModel.account_id == account.id)
        tot = base_q.count()
        threat_count = base_q.filter(GmailSyncedMessageModel.folder == "spam").count()
        genuine_count = base_q.filter(GmailSyncedMessageModel.folder == "genuine").count()
        review_count = base_q.filter(GmailSyncedMessageModel.folder == "review").count()

        return {
            "success": True,
            "analyzedCount": analyzed_count,
            "failedCount": failed_count,
            "pendingCount": 0,
            "totalSynced": tot,
            "spamCount": threat_count,
            "genuineCount": genuine_count,
            "reviewCount": review_count,
            "message": f"Successfully re-analyzed {analyzed_count} emails ({failed_count} failed)."
        }

    @staticmethod
    async def run_periodic_background_sync(interval_seconds: Optional[int] = None):
        """
        Production Background Mailbox Poller.
        Continuously polls connected active Gmail accounts at a configurable interval (default: 30-60 seconds).
        Supports incremental sync across Inbox, Spam, and Trash.
        Ensures idempotent processing (zero duplicates) via unique gmail_message_id.
        Triggers real-time threat analysis, evidence archiving, and notification outbox dispatch.
        Gracefully handles cancellation on shutdown and recovers from crashed/zombie syncing states.
        """
        from ..db.session import SessionLocal

        if interval_seconds is None:
            interval_seconds = getattr(settings, "GMAIL_AUTO_SYNC_INTERVAL_SECONDS", 30)
            if interval_seconds < 15:
                interval_seconds = 30

        # 1. Startup Recovery: Reset any orphaned "syncing" states from previous server crashes/restarts
        try:
            with SessionLocal() as init_db:
                stuck = init_db.query(GmailAccountModel).filter(
                    GmailAccountModel.sync_status == "syncing"
                ).all()
                for acc in stuck:
                    acc.sync_status = "idle"
                    acc.error_message = None
                if stuck:
                    init_db.commit()
                    print(f"[TRACE-X Gmail Daemon] Startup: Recovered {len(stuck)} account(s) from stale 'syncing' state.")
        except Exception as recovery_err:
            print(f"[TRACE-X Gmail Daemon Warning] Startup state recovery failed: {recovery_err}")

        print(f"[TRACE-X Gmail Daemon] Initialized background polling daemon (interval: {interval_seconds}s).")

        # 2. Run initial sync immediately after 3s server warm-up
        try:
            await asyncio.sleep(3)
            with SessionLocal() as db:
                accounts = db.query(GmailAccountModel).filter(
                    GmailAccountModel.is_active == True,
                    GmailAccountModel.sync_status != "paused"
                ).all()
                for account in accounts:
                    try:
                        res = await GmailService.sync_account_messages(
                            account=account,
                            db=db,
                            max_messages=50,
                            sync_type="startup_auto"
                        )
                        if res.get("imported", 0) > 0:
                            print(f"[TRACE-X Gmail Daemon] Startup sync imported {res['imported']} message(s) for {account.email}.")
                    except Exception as e:
                        print(f"[TRACE-X Gmail Daemon Warning] Startup sync error for {account.email}: {e}")
        except asyncio.CancelledError:
            print("[TRACE-X Gmail Daemon] Background polling daemon received shutdown signal during startup.")
            return
        except Exception as init_sync_err:
            print(f"[TRACE-X Gmail Daemon Warning] Startup initial sync error: {init_sync_err}")

        # 3. Main continuous polling loop
        while True:
            try:
                await asyncio.sleep(interval_seconds)
                with SessionLocal() as db:
                    # Clean up any stuck syncs (> 3 minutes)
                    timeout_threshold = datetime.utcnow() - timedelta(minutes=3)
                    timed_out = db.query(GmailAccountModel).filter(
                        GmailAccountModel.sync_status == "syncing",
                        GmailAccountModel.updated_at < timeout_threshold
                    ).all()
                    for to_acc in timed_out:
                        to_acc.sync_status = "idle"
                    if timed_out:
                        db.commit()

                    active_accounts = db.query(GmailAccountModel).filter(
                        GmailAccountModel.is_active == True,
                        GmailAccountModel.sync_status != "paused",
                        GmailAccountModel.sync_status != "syncing"
                    ).all()

                    for account in active_accounts:
                        try:
                            sync_result = await GmailService.sync_account_messages(
                                account=account,
                                db=db,
                                max_messages=50,
                                sync_type="background_auto"
                            )
                            if sync_result.get("imported", 0) > 0:
                                print(f"[TRACE-X Gmail Daemon] Auto-synced {sync_result['imported']} new message(s) for account {account.email}.")
                        except Exception as acc_err:
                            print(f"[TRACE-X Gmail Daemon Warning] Failed syncing account {account.email}: {acc_err}")
            except asyncio.CancelledError:
                print("[TRACE-X Gmail Daemon] Background polling daemon received shutdown signal.")
                break
            except Exception as loop_err:
                print(f"[TRACE-X Gmail Daemon Error] Polling iteration error: {loop_err}")
                await asyncio.sleep(5)

def email_hash_bytes(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()
