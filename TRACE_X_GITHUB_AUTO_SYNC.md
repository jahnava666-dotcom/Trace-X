# TRACE-X — Permanent GitHub Automatic Synchronization Protocol

This document establishes the mandatory, permanent project protocol for continuous GitHub synchronization across all TRACE-X development sessions.

---

## 1. Repository Configuration

- **Remote Name**: `origin`
- **Remote Repository URL**: `https://github.com/jahnava666-dotcom/Trace-X.git`
- **Primary Branch**: `main`
- **Local Working Directory**: `C:\sih-2`

---

## 2. Permanent Rule for AI Assistants and Developers

> **MANDATORY AUTOMATIC SYNCHRONIZATION POLICY**
>
> In every prompt or session where code changes, bug fixes, feature implementations, refactoring, test additions, or documentation updates are completed:
> 
> **You MUST automatically commit and push the completed work to GitHub before finishing the turn.**
> 
> Do not wait for the user to prompt for GitHub synchronization.

---

## 3. Standard End-of-Task Lifecycle

Whenever any modification cycle is finalized, perform the following exact sequence:

### Step 1: Pre-Commit Quality & Integrity Checks
Run validation checks to guarantee the codebase builds and passes tests:
1. **Backend Tests**:
   ```powershell
   cmd /c "set PYTHONPATH=backend && backend\venv\Scripts\python.exe -m unittest discover -s backend/app/tests -v"
   ```
2. **Frontend Type-Check & Build**:
   ```powershell
   cmd /c "npm run build"
   ```

### Step 2: Security & Credential Audit
Ensure strict confidentiality before staging:
- Verify `.env`, `backend/.env`, and any local secrets are strictly ignored by `.gitignore`.
- Scan staged diffs to prevent any API keys (e.g., Google Gemini, IPinfo, VirusTotal, Supabase) or secrets from being tracked.
- Keep clean `.env.example` templates in root and `backend/`.

### Step 3: Git Status & Staging
Stage all relevant files:
```powershell
git status
git add -A
```
*(Note: On Windows environments, run Git staging/push commands with elevated permissions / bypass sandbox when writing to `.git/` to prevent permission lock errors on `index.lock`)*.

### Step 4: Conventional Commit Creation
Commit with clear conventional commit syntax:
- Format: `<type>(<scope>): <summary>`
- Types: `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `chore`
- Scope: `trace-x`, `geo`, `parser`, `ui`, `chat`, etc.
- Example: `feat(trace-x): synchronize complete project implementation`

### Step 5: Push to Remote
Push directly to the active working branch:
```powershell
git push origin main
```
- **Never force push** (`--force` or `-f`).
- **Never overwrite remote history or delete existing branches**.
- If a rejected push occurs, inspect remote diff, pull/rebase safely, and push.

### Step 6: Post-Push Verification
Verify remote alignment and capture the commit details:
```powershell
git status
git log -1 --stat
```

### Step 7: Transparent Reporting
Always include in the final response:
- Active branch and remote URL.
- Commit hash (short and full).
- List of committed/modified files.
- Confirmation of successful push to GitHub.

---

## 4. Quick Recovery & Troubleshooting

| Issue | Cause | Solution |
| :--- | :--- | :--- |
| `fatal: Unable to create '.git/index.lock'` | Sandboxed file system lock on Windows | Execute git command with sandbox bypass |
| `fatal: could not read Username for 'https://github.com'` | Missing Git credentials | Use configured system Git credentials or personal access token |
| `Updates were rejected because remote contains work` | Remote has newer commits | Run `git pull origin main --rebase` before re-pushing |
