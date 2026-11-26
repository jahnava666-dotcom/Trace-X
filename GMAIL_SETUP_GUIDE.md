# TRACE-X — Automatic Gmail Integration & AI Spam Triage Guide

This guide documents the architecture, configuration, security controls, and step-by-step setup for connecting Google Gmail to TRACE-X.

---

## 1. Architectural Principles

### 🔒 Strict Copy-Only Mode Guarantee
TRACE-X is designed as a non-invasive, digital forensics and security intelligence system:
- **Zero In-Place Mutation**: TRACE-X never deletes, marks as read, moves, alters labels, or marks emails as spam inside your actual Gmail account.
- **Minimum Permissions Principle**: The application requests only `https://www.googleapis.com/auth/gmail.readonly` and `userinfo.email`. It never requests write, delete, or send permissions.
- **Isolated Local Mirror**: TRACE-X creates an encrypted, sanitized local copy of incoming emails to execute deep threat modeling, IP origin tracing, and forensic SHA-256 evidence hashing.

### 🛡️ Three-State Classification Taxonomy
Every synchronized email undergoes full multi-vector forensic evaluation and is organized into three distinct folders:
1. **Spam / Threats Folder**:
   - Confirmed malicious or high-risk messages (Risk Score &ge; 60 or Critical/High Risk verdict).
   - Inbound emails with spoofed headers, malicious attachments, or blacklisted origin MTAs.
2. **Genuine Folder**:
   - Verified low-risk communications (Risk Score &lt; 30 with 'Likely Safe' verdict).
   - Requires cryptographically valid authentication (SPF, DKIM, and DMARC alignment pass).
3. **Review Required Queue**:
   - Ambiguous, inconclusive, or borderline emails (Risk Score 30–59).
   - Messages from new senders with missing/neutral authentication or partial policy alignment.
   - Any low-score email with failed authentication is automatically quarantined here rather than marked genuine.

### 🔐 Security & Cryptographic Protection
- **Fernet AES-256 Token Encryption**: Google OAuth access and refresh tokens are encrypted at rest in the database using SHA-256 derived keys. Tokens are stripped from all API outputs.
- **HTML Sanitization Sandbox**: Embedded JavaScript (`<script>`, event handlers like `onload`, `onclick`, and `javascript:` URIs) and active embeds (`<iframe>`, `<object>`, `<embed>`) are neutralized before rendering in the TRACE-X viewer.

---

## 2. Google Cloud Console Setup (Step-by-Step)

To enable live Google OAuth synchronization for your user accounts:

### Step 1: Create a Google Cloud Project
1. Navigate to the [Google Cloud Console](https://console.cloud.google.com/).
2. Click **Select a Project** &rarr; **New Project**.
3. Name your project (e.g. `tracex-forensics-prod`) and click **Create**.

### Step 2: Enable the Gmail API
1. In the navigation menu, go to **APIs & Services** &rarr; **Library**.
2. Search for **Gmail API**.
3. Click **Enable**.

### Step 3: Configure the OAuth Consent Screen
1. Go to **APIs & Services** &rarr; **OAuth consent screen**.
2. Select User Type:
   - **Internal**: For Google Workspace organizations (allows all domain members without verification).
   - **External**: For testing or personal `@gmail.com` accounts (set publishing status to **Testing** and add your Gmail address under **Test users**).
3. Fill in App Name (`TRACE-X Forensic Mailbox`) and user support email.
4. On the **Scopes** page, add:
   - `https://www.googleapis.com/auth/gmail.readonly`
   - `https://www.googleapis.com/auth/userinfo.email`

### Step 4: Create OAuth 2.0 Client Credentials
1. Go to **APIs & Services** &rarr; **Credentials** &rarr; **Create Credentials** &rarr; **OAuth client ID**.
2. Application type: **Web application**.
3. Name: `TRACE-X Web Client`.
4. **Authorized redirect URIs**:
   - `http://localhost:8000/api/gmail/oauth/callback`
   - (For production, add your server's public HTTPS callback URL).
5. Click **Create** and copy your **Client ID** and **Client Secret**.

---

## 3. Configure TRACE-X Environment Variables

In `backend/.env` (or copy from `backend/.env.example`):

```bash
# Google OAuth 2.0 Credentials
GOOGLE_CLIENT_ID="your-client-id.apps.googleusercontent.com"
GOOGLE_CLIENT_SECRET="your-client-secret"
GOOGLE_REDIRECT_URI="http://localhost:8000/api/gmail/oauth/callback"

# Secret key used to encrypt OAuth tokens at rest with AES-256 Fernet
GMAIL_TOKEN_ENCRYPTION_KEY="your-strong-random-encryption-passphrase"

# Ingestion interval in seconds (default: 300 = 5 minutes)
GMAIL_AUTO_SYNC_INTERVAL_SECONDS=300
```

---

## 4. Connecting and Using Gmail in TRACE-X

1. **Launch the TRACE-X Platform**:
   - Backend: `uvicorn backend.app.main:app --reload`
   - Frontend: `npm run dev`
2. **Open the Gmail Mailbox**:
   - Click **Gmail Mailbox** in the left sidebar navigation (or click **Gmail Mailbox** from the Dashboard).
3. **Connect Account**:
   - Click **Connect Gmail via Google OAuth**.
   - Review Google's consent prompt displaying the read-only scope.
   - Upon authorization, you are redirected back to TRACE-X with your active connected inbox.
4. **Sync & Triage**:
   - Click **Sync Now** to pull the latest batch of arriving messages.
   - Click any email to inspect the sanitized HTML, extracted RFC headers, SHA-256 hashes, or jump to its forensic dossier.
   - Use the **Reclassify** controls to correct classifications with audited reasons.

---

## 5. Automated Real-Time Sync (Optional: Google Cloud Pub/Sub)

For zero-latency real-time push synchronization when new emails arrive:
1. In Google Cloud Console, enable **Cloud Pub/Sub API**.
2. Create a Topic: `projects/{YOUR_PROJECT}/topics/gmail-incoming-alerts`.
3. Grant `serviceAccount:gmail-api-push@system.gserviceaccount.com` the **Pub/Sub Publisher** role on the topic.
4. Set in `backend/.env`:
   ```bash
   GMAIL_PUBSUB_TOPIC="projects/{YOUR_PROJECT}/topics/gmail-incoming-alerts"
   ```
5. When configured, TRACE-X registers a watch hook on connected accounts for instant ingestion.
