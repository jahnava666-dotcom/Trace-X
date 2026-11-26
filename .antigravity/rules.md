# TRACE-X Workspace Rules

These rules apply permanently to all Antigravity agent interactions within the `c:\sih-2` workspace.

## Permanent Rule: Automatic GitHub Synchronization

Whenever you complete any task involving code changes, bug fixes, features, refactoring, tests, or documentation:

1. **Verify Integrity**:
   - Run backend tests: `cmd /c "set PYTHONPATH=backend && backend\venv\Scripts\python.exe -m unittest discover -s backend/app/tests -v"`
   - Run frontend build: `cmd /c "npm run build"`

2. **Security Checks**:
   - Strictly verify `.gitignore` covers `.env`, `backend/.env`, `node_modules/`, `dist/`, `venv/`.
   - Never stage credentials, API keys, or private tokens.

3. **Stage, Commit & Push**:
   - Stage all modified and intended untracked files (`git add -A`).
   - Create a clean conventional commit (`feat(...)`, `fix(...)`, `docs(...)`, etc.).
   - Push immediately to `origin main` (remote: `https://github.com/jahnava666-dotcom/Trace-X.git`).
   - Verify the push completed successfully (`git status`, `git log -1`).

4. **Transparent Confirmation**:
   - In your final response, explicitly provide the commit hash, modified files summary, and GitHub synchronization status.

Reference: Detailed instructions are maintained in [TRACE_X_GITHUB_AUTO_SYNC.md](file:///c:/sih-2/TRACE_X_GITHUB_AUTO_SYNC.md).
