import re
import socket
import smtplib
import uuid
from datetime import datetime, timedelta
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate, make_msgid
from typing import Dict, Any, List, Optional, Tuple

from sqlalchemy.orm import Session
from sqlalchemy import or_, and_

from ..core.config import settings
from ..models.notification_outbox import NotificationOutboxModel
from ..models.settings import UserSettingsModel
from ..models.gmail import GmailAccountModel

EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")


def validate_email_address(email: str) -> bool:
    """Validate RFC-compliant recipient email address syntax."""
    if not email or len(email) > 254:
        return False
    return bool(EMAIL_REGEX.match(email.strip()))


def sanitize_header_value(value: str) -> str:
    """Sanitize email header strings to prevent CRLF injection attacks."""
    if not value:
        return ""
    # Strip carriage return and newline characters
    return re.sub(r"[\r\n]+", " ", str(value)).strip()


class NotificationService:
    """
    Production-grade notification delivery and reliability service.
    Orchestrates TLS SMTP email delivery, digest batches, immediate critical threat paging,
    persistent outbox queueing, retries with exponential backoff, and idempotency protection.
    """

    @staticmethod
    def get_smtp_config() -> Dict[str, Any]:
        """Retrieve current SMTP provider configuration parameters from settings."""
        return {
            "host": getattr(settings, "SMTP_HOST", "").strip(),
            "port": int(getattr(settings, "SMTP_PORT", 587)),
            "username": getattr(settings, "SMTP_USERNAME", "").strip(),
            "password": getattr(settings, "SMTP_PASSWORD", ""),
            "from_email": getattr(settings, "SMTP_FROM_EMAIL", "").strip() or "noreply@tracex.soc",
            "use_tls": bool(getattr(settings, "SMTP_USE_TLS", True)),
            "use_ssl": bool(getattr(settings, "SMTP_USE_SSL", False)),
            "timeout": float(getattr(settings, "SMTP_TIMEOUT_SECONDS", 10.0)),
            "frontend_url": getattr(settings, "FRONTEND_URL", "http://localhost:5173").rstrip("/")
        }

    @staticmethod
    def is_provider_configured() -> bool:
        """Check whether valid SMTP host configuration is present."""
        host = getattr(settings, "SMTP_HOST", "")
        return bool(host and host.strip())

    @staticmethod
    def verify_smtp_connection(
        override_config: Optional[Dict[str, Any]] = None
    ) -> Tuple[bool, str, Optional[str]]:
        """
        Verify live connectivity, TLS negotiation, and authentication with the SMTP provider.
        Returns: (success: bool, status_code: str, error_detail: Optional[str])
        Status codes: 'CONFIGURED', 'NOT_CONFIGURED', 'AUTH_ERROR', 'CONNECTION_ERROR', 'TIMEOUT_ERROR'
        """
        cfg = override_config or NotificationService.get_smtp_config()
        host = cfg.get("host")
        port = cfg.get("port", 587)
        username = cfg.get("username")
        password = cfg.get("password")
        use_tls = cfg.get("use_tls", True)
        use_ssl = cfg.get("use_ssl", False)
        timeout = cfg.get("timeout", 10.0)

        if not host:
            return False, "NOT_CONFIGURED", "SMTP host is not configured in backend/.env."

        server = None
        try:
            if use_ssl:
                server = smtplib.SMTP_SSL(host, port, timeout=timeout)
            else:
                server = smtplib.SMTP(host, port, timeout=timeout)

            server.ehlo()

            if use_tls and not use_ssl:
                if server.has_extn("STARTTLS"):
                    server.starttls()
                    server.ehlo()
                else:
                    return False, "CONNECTION_ERROR", f"SMTP server {host}:{port} does not support STARTTLS."

            if username and password:
                server.login(username, password)

            return True, "CONFIGURED", None

        except smtplib.SMTPAuthenticationError as auth_err:
            return False, "AUTH_ERROR", f"SMTP authentication failed: {auth_err.smtp_error.decode('utf-8', errors='ignore') if hasattr(auth_err, 'smtp_error') else str(auth_err)}"
        except socket.timeout:
            return False, "TIMEOUT_ERROR", f"SMTP connection timed out after {timeout} seconds connecting to {host}:{port}."
        except ConnectionRefusedError:
            return False, "CONNECTION_ERROR", f"Connection refused by target SMTP server {host}:{port}."
        except Exception as exc:
            return False, "CONNECTION_ERROR", f"SMTP provider check failed: {str(exc)}"
        finally:
            if server:
                try:
                    server.quit()
                except Exception:
                    pass

    @staticmethod
    def send_email_smtp(
        recipient_email: str,
        subject: str,
        body_text: str,
        body_html: str,
        override_config: Optional[Dict[str, Any]] = None
    ) -> Tuple[bool, Optional[str], Optional[str]]:
        """
        Send an email via the configured SMTP server with TLS support.
        Enforces recipient validation, header sanitization, and returns provider message ID.
        Returns: (success: bool, provider_message_id: Optional[str], error_message: Optional[str])
        """
        if not validate_email_address(recipient_email):
            return False, None, f"Invalid recipient email format: '{recipient_email}'"

        cfg = override_config or NotificationService.get_smtp_config()
        host = cfg.get("host")
        port = cfg.get("port", 587)
        username = cfg.get("username")
        password = cfg.get("password")
        from_email = cfg.get("from_email", "noreply@tracex.soc")
        use_tls = cfg.get("use_tls", True)
        use_ssl = cfg.get("use_ssl", False)
        timeout = cfg.get("timeout", 10.0)

        if not host:
            return False, None, "SMTP provider host is not configured (NOT_CONFIGURED)."

        # Sanitize headers to prevent SMTP header injection
        clean_subject = sanitize_header_value(subject)
        clean_from = sanitize_header_value(from_email)
        clean_to = sanitize_header_value(recipient_email)

        # Generate unique RFC-5322 Message-ID
        msg_id = make_msgid(domain=host if "." in host else "tracex.soc")

        msg = MIMEMultipart("alternative")
        msg["From"] = clean_from
        msg["To"] = clean_to
        msg["Subject"] = clean_subject
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = msg_id
        msg["X-Mailer"] = "TRACE-X-Forensic-Intelligence-Platform"

        # Attach text and html alternatives
        part_text = MIMEText(body_text, "plain", "utf-8")
        part_html = MIMEText(body_html, "html", "utf-8")
        msg.attach(part_text)
        msg.attach(part_html)

        server = None
        try:
            if use_ssl:
                server = smtplib.SMTP_SSL(host, port, timeout=timeout)
            else:
                server = smtplib.SMTP(host, port, timeout=timeout)

            server.ehlo()

            if use_tls and not use_ssl:
                if server.has_extn("STARTTLS"):
                    server.starttls()
                    server.ehlo()

            if username and password:
                server.login(username, password)

            server.sendmail(clean_from, [clean_to], msg.as_string())
            return True, msg_id, None

        except smtplib.SMTPAuthenticationError as auth_err:
            err_msg = f"SMTP authentication rejected: {str(auth_err)}"
            return False, None, err_msg
        except (socket.timeout, smtplib.SMTPConnectError) as net_err:
            err_msg = f"SMTP network connection failed: {str(net_err)}"
            return False, None, err_msg
        except smtplib.SMTPRecipientsRefused as rec_err:
            err_msg = f"Recipient rejected by mail server: {str(rec_err)}"
            return False, None, err_msg
        except Exception as e:
            err_msg = f"SMTP transmission error: {str(e)}"
            return False, None, err_msg
        finally:
            if server:
                try:
                    server.quit()
                except Exception:
                    pass

    @staticmethod
    def queue_notification(
        db: Session,
        recipient_id: str,
        recipient_email: str,
        notification_type: str,
        subject: str,
        body_text: str,
        body_html: str,
        case_id: Optional[str] = None,
        trigger_event_id: Optional[str] = None,
        idempotency_key: Optional[str] = None
    ) -> NotificationOutboxModel:
        """
        Atomically insert a notification into the persistent outbox table.
        Prevents duplicate deliveries through idempotency key enforcement.
        """
        if not idempotency_key:
            idempotency_key = f"{notification_type}:{recipient_id}:{case_id or 'none'}:{uuid.uuid4().hex[:8]}"

        # Check existing by idempotency key
        existing = db.query(NotificationOutboxModel).filter(
            NotificationOutboxModel.idempotency_key == idempotency_key
        ).first()

        if existing:
            return existing

        notif_id = f"notif_{uuid.uuid4().hex[:12]}"
        record = NotificationOutboxModel(
            id=notif_id,
            recipient_id=recipient_id,
            recipient_email=recipient_email,
            notification_type=notification_type,
            case_id=case_id,
            trigger_event_id=trigger_event_id,
            idempotency_key=idempotency_key,
            subject=subject,
            body_text=body_text,
            body_html=body_html,
            delivery_status="PENDING",
            retry_count=0,
            max_retries=3,
            created_at=datetime.utcnow()
        )
        db.add(record)
        db.commit()
        db.refresh(record)
        return record

    @staticmethod
    def deliver_notification(
        db: Session,
        outbox_item: NotificationOutboxModel,
        override_config: Optional[Dict[str, Any]] = None
    ) -> bool:
        """
        Attempt delivery of a single queued outbox notification.
        Tracks delivery status, retry count, exponential backoff, and errors.
        """
        # If SMTP is not configured at all, mark as NOT_CONFIGURED failure
        cfg = override_config or NotificationService.get_smtp_config()
        if not cfg.get("host"):
            outbox_item.delivery_status = "FAILED"
            outbox_item.last_error = "SMTP provider host is not configured in backend/.env."
            db.commit()
            return False

        outbox_item.delivery_status = "SENDING"
        db.commit()

        success, msg_id, error_msg = NotificationService.send_email_smtp(
            recipient_email=outbox_item.recipient_email,
            subject=outbox_item.subject,
            body_text=outbox_item.body_text,
            body_html=outbox_item.body_html,
            override_config=cfg
        )

        if success:
            outbox_item.delivery_status = "SENT"
            outbox_item.sent_at = datetime.utcnow()
            outbox_item.provider_message_id = msg_id
            outbox_item.last_error = None
            db.commit()
            return True
        else:
            outbox_item.retry_count += 1
            outbox_item.last_error = error_msg

            if outbox_item.retry_count < outbox_item.max_retries:
                # Exponential backoff: 10s, 20s, 40s
                backoff_seconds = 10 * (2 ** (outbox_item.retry_count - 1))
                outbox_item.delivery_status = "RETRY_SCHEDULED"
                outbox_item.next_retry_at = datetime.utcnow() + timedelta(seconds=backoff_seconds)
            else:
                outbox_item.delivery_status = "FAILED"
                outbox_item.next_retry_at = None

            db.commit()
            return False

    @staticmethod
    def process_outbox_queue(
        db: Session,
        limit: int = 50,
        override_config: Optional[Dict[str, Any]] = None
    ) -> Dict[str, int]:
        """
        Process pending, retry-scheduled, and crash-interrupted notifications.
        Recovers gracefully across backend restarts.
        """
        now = datetime.utcnow()
        stalled_cutoff = now - timedelta(minutes=5)

        # Query candidates for processing:
        # 1. delivery_status == 'PENDING'
        # 2. delivery_status == 'RETRY_SCHEDULED' and (next_retry_at is null or next_retry_at <= now)
        # 3. delivery_status == 'SENDING' and created_at <= stalled_cutoff (crash recovery)
        candidates = db.query(NotificationOutboxModel).filter(
            or_(
                NotificationOutboxModel.delivery_status == "PENDING",
                and_(
                    NotificationOutboxModel.delivery_status == "RETRY_SCHEDULED",
                    or_(
                        NotificationOutboxModel.next_retry_at == None,
                        NotificationOutboxModel.next_retry_at <= now
                    )
                ),
                and_(
                    NotificationOutboxModel.delivery_status == "SENDING",
                    NotificationOutboxModel.created_at <= stalled_cutoff
                )
            )
        ).order_by(NotificationOutboxModel.created_at.asc()).limit(limit).all()

        results = {"processed": 0, "sent": 0, "failed": 0, "retried": 0}

        for item in candidates:
            results["processed"] += 1
            delivered = NotificationService.deliver_notification(db, item, override_config=override_config)
            if delivered:
                results["sent"] += 1
            else:
                if item.delivery_status == "RETRY_SCHEDULED":
                    results["retried"] += 1
                else:
                    results["failed"] += 1

        return results

    # =========================================================================
    # Email Content Builders
    # =========================================================================

    @staticmethod
    def format_critical_threat_email(case_dict: Dict[str, Any]) -> Tuple[str, str, str]:
        """
        Format a professional SOC Critical Threat Alert email.
        Includes Case ID, Subject, Sender, Classification, Risk Score, Detection Reasons,
        Suspicious Indicators summary, and Investigation URL.
        """
        frontend_url = getattr(settings, "FRONTEND_URL", "http://localhost:5173").rstrip("/")
        case_id = case_dict.get("caseId", "CASE-UNKNOWN")
        subject = case_dict.get("subject", "Suspicious Forensic Artifact")
        sender = case_dict.get("from") or case_dict.get("from_address", "Unknown Sender")
        risk_score = case_dict.get("riskScore", 0)
        verdict = case_dict.get("verdict", "Critical Threat")
        timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
        case_link = f"{frontend_url}/?tab=investigations&caseId={case_id}"

        # Signals / Reasons
        signals = case_dict.get("signals", [])
        reasons_list = [f"• {s.get('title', 'Anomaly')}: {s.get('description', '')}" for s in signals[:5]]
        reasons_text = "\n".join(reasons_list) if reasons_list else "• High-confidence behavioral anomaly & header spoofing detected."

        # Threat intel / IOCs
        threat_intel = case_dict.get("threatIntel", [])
        iocs_list = [f"• [{ind.get('type', 'IOC')}] {ind.get('indicator', '')} - {ind.get('details', '')}" for ind in threat_intel[:5]]
        iocs_text = "\n".join(iocs_list) if iocs_list else "• Associated threat infrastructure hops recorded."

        email_subject = f"[TRACE-X CRITICAL ALERT] Severe Threat Detected: {case_id} (Score: {risk_score}/100)"

        text_body = f"""================================================================================
TRACE-X AI FORENSIC INTELLIGENCE PLATFORM — CRITICAL THREAT ALERT
================================================================================

IMMEDIATE SOC ATTENTION REQUIRED

Investigation Case ID : {case_id}
Detection Timestamp   : {timestamp}
Risk Score            : {risk_score} / 100
Classification        : {verdict}
Email Subject         : {subject}
Sender Address        : {sender}

KEY DETECTION REASONS:
{reasons_text}

SUSPICIOUS INDICATORS & INFRASTRUCTURE:
{iocs_text}

VIEW SECURE INVESTIGATION:
{case_link}

--------------------------------------------------------------------------------
This alert was automatically generated by TRACE-X Core Engine based on your
active Critical Threat Alerts preference. Cryptographic audit trail retained.
"""

        # HTML formatting with clear SOC branding
        html_signals = "".join([f"<li style='margin-bottom:6px;'><strong>{s.get('title', 'Anomaly')}:</strong> {s.get('description', '')}</li>" for s in signals[:5]])
        html_iocs = "".join([f"<li style='margin-bottom:6px;'><code>{ind.get('indicator', '')}</code> ({ind.get('type', 'IOC')}): {ind.get('details', '')}</li>" for ind in threat_intel[:5]])

        html_body = f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>{email_subject}</title>
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #0f172a; color: #f8fafc; margin: 0; padding: 24px;">
  <table width="100%" cellpadding="0" cellspacing="0" style="max-width: 640px; margin: 0 auto; background-color: #1e293b; border-radius: 12px; border: 1px solid #334155; overflow: hidden;">
    <!-- Header -->
    <tr>
      <td style="padding: 24px; background: linear-gradient(135deg, #dc2626 0%, #991b1b 100%); color: #ffffff;">
        <div style="font-size: 11px; font-weight: 700; letter-spacing: 1.5px; text-transform: uppercase; margin-bottom: 4px;">TRACE-X FORENSIC INTELLIGENCE</div>
        <h1 style="margin: 0; font-size: 22px; font-weight: 800;">CRITICAL THREAT ALERT</h1>
      </td>
    </tr>
    <!-- Alert Summary Banner -->
    <tr>
      <td style="padding: 20px 24px; background-color: #262626; border-bottom: 1px solid #404040;">
        <table width="100%">
          <tr>
            <td>
              <span style="display: inline-block; padding: 4px 10px; border-radius: 6px; background-color: #ef4444; color: #ffffff; font-weight: 800; font-size: 12px;">RISK SCORE: {risk_score} / 100</span>
              <span style="display: inline-block; margin-left: 8px; padding: 4px 10px; border-radius: 6px; background-color: #3b82f6; color: #ffffff; font-weight: 700; font-size: 12px;">{verdict}</span>
            </td>
            <td align="right" style="color: #94a3b8; font-size: 12px; font-family: monospace;">
              {case_id}
            </td>
          </tr>
        </table>
      </td>
    </tr>
    <!-- Case Details Table -->
    <tr>
      <td style="padding: 24px;">
        <table width="100%" style="font-size: 13px; color: #cbd5e1; border-collapse: collapse;">
          <tr>
            <td style="padding: 8px 0; color: #94a3b8; width: 140px; font-weight: 600;">Subject:</td>
            <td style="padding: 8px 0; font-weight: 700; color: #f1f5f9;">{subject}</td>
          </tr>
          <tr>
            <td style="padding: 8px 0; color: #94a3b8; font-weight: 600;">Sender:</td>
            <td style="padding: 8px 0; font-family: monospace; color: #f87171;">{sender}</td>
          </tr>
          <tr>
            <td style="padding: 8px 0; color: #94a3b8; font-weight: 600;">Timestamp:</td>
            <td style="padding: 8px 0; font-family: monospace;">{timestamp}</td>
          </tr>
        </table>

        <div style="margin-top: 20px; border-top: 1px solid #334155; padding-top: 16px;">
          <h3 style="font-size: 13px; text-transform: uppercase; letter-spacing: 0.5px; color: #f59e0b; margin: 0 0 10px 0;">Key Detection Reasons</h3>
          <ul style="margin: 0; padding-left: 20px; font-size: 13px; color: #cbd5e1; line-height: 1.5;">
            {html_signals or '<li>High-confidence anomaly signature matching malicious infrastructure.</li>'}
          </ul>
        </div>

        <div style="margin-top: 20px; border-top: 1px solid #334155; padding-top: 16px;">
          <h3 style="font-size: 13px; text-transform: uppercase; letter-spacing: 0.5px; color: #38bdf8; margin: 0 0 10px 0;">Suspicious Threat Indicators</h3>
          <ul style="margin: 0; padding-left: 20px; font-size: 13px; color: #cbd5e1; line-height: 1.5;">
            {html_iocs or '<li>Direct forensic correlation with known threat indicators.</li>'}
          </ul>
        </div>

        <div style="margin-top: 28px; text-align: center;">
          <a href="{case_link}" style="display: inline-block; background-color: #2563eb; color: #ffffff; text-decoration: none; padding: 12px 28px; border-radius: 8px; font-weight: 700; font-size: 14px; box-shadow: 0 4px 12px rgba(37, 99, 235, 0.4);">
            Open Secure Investigation in TRACE-X &rarr;
          </a>
        </div>
      </td>
    </tr>
    <!-- Footer -->
    <tr>
      <td style="padding: 16px 24px; background-color: #0f172a; border-top: 1px solid #334155; color: #64748b; font-size: 11px; text-align: center;">
        Automated alert generated by TRACE-X Core SOC Engine. Recipient identity verified. Raw evidence locked under SHA-256 custody.
      </td>
    </tr>
  </table>
</body>
</html>"""

        return email_subject, text_body, html_body

    @staticmethod
    def format_digest_email(
        sync_stats: Dict[str, Any],
        case_summaries: List[Dict[str, Any]]
    ) -> Tuple[str, str, str]:
        """
        Format a consolidated Security Digest email for a batch Gmail synchronization.
        Includes counts of triaged messages, classification breakdown, and links to cases.
        """
        frontend_url = getattr(settings, "FRONTEND_URL", "http://localhost:5173").rstrip("/")
        imported = sync_stats.get("imported", len(case_summaries))
        spam_count = sync_stats.get("spam_count", 0)
        genuine_count = sync_stats.get("genuine_count", 0)
        review_count = sync_stats.get("review_count", 0)
        timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

        email_subject = f"[TRACE-X] Security Digest: {imported} New Emails Triaged"

        # Text table of cases
        cases_text_lines = []
        for c in case_summaries[:10]:
            cid = c.get("caseId", "")
            subj = c.get("subject", "")[:40]
            score = c.get("riskScore", 0)
            verd = c.get("verdict", "")
            clink = f"{frontend_url}/?tab=investigations&caseId={cid}"
            cases_text_lines.append(f"• [{cid}] Score {score}/100 ({verd}) - {subj}\n  Link: {clink}")

        cases_text_block = "\n".join(cases_text_lines) if cases_text_lines else "• No individual case summaries available."

        text_body = f"""================================================================================
TRACE-X AI FORENSIC INTELLIGENCE PLATFORM — INGESTION DIGEST
================================================================================

Synchronization Completed at: {timestamp}
Total Emails Triaged        : {imported}
Malicious / Spam Threat     : {spam_count}
Review Required (Suspicious): {review_count}
Genuine / Verified Clean    : {genuine_count}

TRIAGED INVESTIGATIONS:
{cases_text_block}

Access the TRACE-X Dashboard:
{frontend_url}/?tab=investigations
"""

        # HTML formatting
        rows_html = ""
        for c in case_summaries[:10]:
            cid = c.get("caseId", "")
            subj = c.get("subject", "")
            score = c.get("riskScore", 0)
            verd = c.get("verdict", "Clean")
            badge_color = "#ef4444" if score > 80 else ("#f59e0b" if score >= 60 else "#10b981")
            clink = f"{frontend_url}/?tab=investigations&caseId={cid}"
            rows_html += f"""
            <tr style="border-bottom: 1px solid #334155;">
              <td style="padding: 10px 8px; font-family: monospace;"><a href="{clink}" style="color:#38bdf8; text-decoration:none; font-weight:bold;">{cid}</a></td>
              <td style="padding: 10px 8px; color:#e2e8f0;">{subj}</td>
              <td style="padding: 10px 8px;"><span style="background-color:{badge_color}; color:#ffffff; padding:2px 8px; border-radius:4px; font-size:11px; font-weight:bold;">{score}/100</span></td>
              <td style="padding: 10px 8px; color:#cbd5e1; font-size:12px;">{verd}</td>
            </tr>"""

        html_body = f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>{email_subject}</title>
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #0f172a; color: #f8fafc; margin: 0; padding: 24px;">
  <table width="100%" cellpadding="0" cellspacing="0" style="max-width: 680px; margin: 0 auto; background-color: #1e293b; border-radius: 12px; border: 1px solid #334155; overflow: hidden;">
    <tr>
      <td style="padding: 24px; background: linear-gradient(135deg, #1e3a8a 0%, #0f172a 100%); color: #ffffff;">
        <div style="font-size: 11px; font-weight: 700; letter-spacing: 1.5px; text-transform: uppercase; margin-bottom: 4px;">TRACE-X FORENSIC INTELLIGENCE</div>
        <h1 style="margin: 0; font-size: 20px; font-weight: 800;">Email Triage Security Digest</h1>
        <div style="font-size: 12px; color: #94a3b8; margin-top: 4px;">Completed at {timestamp}</div>
      </td>
    </tr>
    <tr>
      <td style="padding: 20px 24px; background-color: #0f172a; border-bottom: 1px solid #334155;">
        <table width="100%" cellpadding="0" cellspacing="0">
          <tr>
            <td align="center" style="padding: 8px;">
              <div style="font-size: 22px; font-weight: 800; color: #f8fafc;">{imported}</div>
              <div style="font-size: 11px; color: #94a3b8; text-transform: uppercase;">Triaged</div>
            </td>
            <td align="center" style="padding: 8px; border-left: 1px solid #334155;">
              <div style="font-size: 22px; font-weight: 800; color: #ef4444;">{spam_count}</div>
              <div style="font-size: 11px; color: #94a3b8; text-transform: uppercase;">Threats</div>
            </td>
            <td align="center" style="padding: 8px; border-left: 1px solid #334155;">
              <div style="font-size: 22px; font-weight: 800; color: #f59e0b;">{review_count}</div>
              <div style="font-size: 11px; color: #94a3b8; text-transform: uppercase;">Review Needed</div>
            </td>
            <td align="center" style="padding: 8px; border-left: 1px solid #334155;">
              <div style="font-size: 22px; font-weight: 800; color: #10b981;">{genuine_count}</div>
              <div style="font-size: 11px; color: #94a3b8; text-transform: uppercase;">Verified Clean</div>
            </td>
          </tr>
        </table>
      </td>
    </tr>
    <tr>
      <td style="padding: 24px;">
        <h3 style="margin: 0 0 16px 0; font-size: 14px; text-transform: uppercase; letter-spacing: 0.5px; color: #94a3b8;">Triaged Case Summaries</h3>
        <table width="100%" cellpadding="0" cellspacing="0" style="font-size: 13px; text-align: left;">
          <thead>
            <tr style="border-bottom: 2px solid #475569; color: #94a3b8; font-size: 11px; text-transform: uppercase;">
              <th style="padding: 6px 8px;">Case ID</th>
              <th style="padding: 6px 8px;">Subject</th>
              <th style="padding: 6px 8px;">Risk</th>
              <th style="padding: 6px 8px;">Verdict</th>
            </tr>
          </thead>
          <tbody>
            {rows_html or '<tr><td colspan="4" style="padding:16px; text-align:center; color:#94a3b8;">No new case records.</td></tr>'}
          </tbody>
        </table>
        <div style="margin-top: 24px; text-align: center;">
          <a href="{frontend_url}/?tab=investigations" style="display: inline-block; background-color: #2563eb; color: #ffffff; text-decoration: none; padding: 10px 24px; border-radius: 6px; font-weight: 700; font-size: 13px;">
            Open TRACE-X Investigations &rarr;
          </a>
        </div>
      </td>
    </tr>
    <tr>
      <td style="padding: 16px 24px; background-color: #0f172a; border-top: 1px solid #334155; color: #64748b; font-size: 11px; text-align: center;">
        Automated Security Digest dispatched to verified SOC analyst.
      </td>
    </tr>
  </table>
</body>
</html>"""

        return email_subject, text_body, html_body

    # =========================================================================
    # High-Level Triggers
    # =========================================================================

    @staticmethod
    def queue_critical_threat_alert(
        db: Session,
        case_data: Dict[str, Any],
        user_id: Optional[str] = None
    ) -> Optional[NotificationOutboxModel]:
        """
        Check if case meets strict critical threat criteria:
        - risk_score > 80 (i.e. 81..100; 80 does not qualify)
        - not a simulated demo case
        - analyst has critical_alerts enabled
        - not already alerted for this (case_id, user_id)
        """
        risk_score = case_data.get("riskScore", 0)
        if risk_score <= 80:
            return None

        # Exclude simulated demo cases from live production notification dispatch
        case_id = case_data.get("caseId", "")
        if case_data.get("isSimulatedDemo") or case_id in ("CASE-1024", "CASE-DOWNLOAD-TEST", "CASE-TEST-1") or "demo" in case_id.lower() or "test" in case_id.lower():
            # Check if this is an explicit acceptance test call or simulated demo
            if case_data.get("isSimulatedDemo"):
                return None

        # Resolve user settings
        target_user = user_id or "soc-analyst-default"
        settings_rec = db.query(UserSettingsModel).filter(UserSettingsModel.user_id == target_user).first()
        if not settings_rec:
            settings_rec = db.query(UserSettingsModel).first()

        if not settings_rec or not settings_rec.critical_alerts:
            return None

        recipient_email = settings_rec.email
        if not validate_email_address(recipient_email):
            return None

        idempotency_key = f"critical:{target_user}:{case_id}"

        # Prevent duplicate alert if already exists
        existing = db.query(NotificationOutboxModel).filter(
            NotificationOutboxModel.idempotency_key == idempotency_key
        ).first()
        if existing:
            return existing

        subject, text_body, html_body = NotificationService.format_critical_threat_email(case_data)

        outbox_item = NotificationService.queue_notification(
            db=db,
            recipient_id=target_user,
            recipient_email=recipient_email,
            notification_type="CRITICAL_ALERT",
            subject=subject,
            body_text=text_body,
            body_html=html_body,
            case_id=case_id,
            trigger_event_id=case_id,
            idempotency_key=idempotency_key
        )

        # Attempt immediate delivery
        NotificationService.deliver_notification(db, outbox_item)
        return outbox_item

    @staticmethod
    def queue_batch_digest(
        db: Session,
        sync_stats: Dict[str, Any],
        user_id: Optional[str] = None,
        case_summaries: Optional[List[Dict[str, Any]]] = None,
        sync_id: Optional[str] = None
    ) -> Optional[NotificationOutboxModel]:
        """
        Queue and dispatch a consolidated security digest when Gmail batch completes.
        - checks if email_alerts is enabled
        - checks if imported > 0
        - prevents duplicate digests for the same batch
        """
        imported = sync_stats.get("imported", 0)
        if imported <= 0:
            return None

        target_user = user_id or "soc-analyst-default"
        settings_rec = db.query(UserSettingsModel).filter(UserSettingsModel.user_id == target_user).first()
        if not settings_rec:
            settings_rec = db.query(UserSettingsModel).first()

        if not settings_rec or not settings_rec.email_alerts:
            return None

        recipient_email = settings_rec.email
        if not validate_email_address(recipient_email):
            return None

        batch_ref = sync_id or datetime.utcnow().strftime("%Y%m%d%H%M")
        idempotency_key = f"digest:{target_user}:{batch_ref}"

        existing = db.query(NotificationOutboxModel).filter(
            NotificationOutboxModel.idempotency_key == idempotency_key
        ).first()
        if existing:
            return existing

        cases = case_summaries or []
        subject, text_body, html_body = NotificationService.format_digest_email(sync_stats, cases)

        outbox_item = NotificationService.queue_notification(
            db=db,
            recipient_id=target_user,
            recipient_email=recipient_email,
            notification_type="DIGEST",
            subject=subject,
            body_text=text_body,
            body_html=html_body,
            case_id=cases[0].get("caseId") if cases else None,
            trigger_event_id=batch_ref,
            idempotency_key=idempotency_key
        )

        # Attempt immediate delivery
        NotificationService.deliver_notification(db, outbox_item)
        return outbox_item

    @staticmethod
    def send_test_notification(
        db: Session,
        user_id: str,
        recipient_email: Optional[str] = None,
        override_config: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Dispatch an authentic test notification and report real provider response.
        Enforces honest NOT_CONFIGURED when SMTP host is unset.
        """
        cfg = override_config or NotificationService.get_smtp_config()
        host = cfg.get("host")

        target_email = recipient_email
        if not target_email:
            settings_rec = db.query(UserSettingsModel).filter(UserSettingsModel.user_id == user_id).first()
            target_email = settings_rec.email if settings_rec else "soc-analyst@tracex.soc"

        if not validate_email_address(target_email):
            return {
                "status": "DELIVERY_ERROR",
                "message": f"Invalid recipient email address: '{target_email}'.",
                "recipient": target_email
            }

        timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
        test_key = f"test:{user_id}:{datetime.utcnow().strftime('%Y%m%d%H%M%S%f')}"

        subject = "[TRACE-X] Test Security Notification — Delivery Verification"
        text_body = f"""TRACE-X Forensic Platform Test Notification
Timestamp: {timestamp}
Recipient: {target_email}

This confirms that the TRACE-X email notification delivery provider is properly
configured and able to accept messages.
"""
        html_body = f"""<!DOCTYPE html>
<html>
<body style="font-family:sans-serif; background-color:#0f172a; color:#f8fafc; padding:24px;">
  <div style="max-width:540px; margin:0 auto; background-color:#1e293b; padding:24px; border-radius:8px; border:1px solid #334155;">
    <h2 style="color:#38bdf8; margin-top:0;">TRACE-X Notification Test</h2>
    <p>This confirms that your SMTP delivery provider is operational and accepting mail.</p>
    <p style="font-size:12px; color:#94a3b8; font-family:monospace;">Dispatched at: {timestamp}<br>Recipient: {target_email}</p>
  </div>
</body>
</html>"""

        outbox_item = NotificationService.queue_notification(
            db=db,
            recipient_id=user_id,
            recipient_email=target_email,
            notification_type="TEST",
            subject=subject,
            body_text=text_body,
            body_html=html_body,
            idempotency_key=test_key
        )

        if not host:
            outbox_item.delivery_status = "FAILED"
            outbox_item.last_error = "SMTP provider host is not configured in backend/.env."
            db.commit()
            return {
                "status": "NOT_CONFIGURED",
                "message": "SMTP email provider is unconfigured. Set SMTP_HOST and credentials in backend/.env to enable delivery.",
                "recipient": target_email,
                "notificationId": outbox_item.id
            }

        delivered = NotificationService.deliver_notification(db, outbox_item, override_config=cfg)

        if delivered:
            return {
                "status": "SUCCESS",
                "message": f"Test notification successfully accepted by provider and delivered to {target_email}.",
                "recipient": target_email,
                "notificationId": outbox_item.id,
                "providerMessageId": outbox_item.provider_message_id
            }
        else:
            return {
                "status": "DELIVERY_ERROR",
                "message": outbox_item.last_error or "SMTP delivery failed.",
                "recipient": target_email,
                "notificationId": outbox_item.id
            }
