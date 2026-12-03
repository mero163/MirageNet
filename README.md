# MirageNet

MirageNet is a local cyber deception demo: it presents a virtual Linux shell, synthetic admin portal, honeyfiles, deterministic threat scoring, a live SOC dashboard, and a tamper-evident evidence vault. All shell commands are interpreted by Python against an in-memory virtual filesystem; the app does not invoke a host shell or make outbound requests.

## Run locally

Use Python 3.10 or newer. From the project root:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn backend.app:app --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000>. The dashboard starts with a demo session. Create additional sessions from the top bar, try the guided scenarios, and inspect the event timeline and evidence vault. Evidence decryption requires an Admin account.

## Deploy on Vercel

The repository is ready for Vercel: the root `app.py` exposes the FastAPI app, `.python-version` pins Python 3.12, and `.vercelignore` keeps the old prototype and tests out of the deployment.

1. Import the GitHub repository in Vercel. Leave **Root Directory** empty (the repository root). Do not point it at `MirageNet/`, which is the old prototype.
2. Connect shared storage: in the Vercel project open **Storage**, add **Upstash Redis** from the Marketplace, and connect it to the project. MirageNet reads `UPSTASH_REDIS_REST_URL` / `UPSTASH_REDIS_REST_TOKEN` or `KV_REST_API_URL` / `KV_REST_API_TOKEN`, whichever the integration provides.
3. Optional: add an environment variable `MIRAGENET_SECRET` with a long random value. The evidence encryption and signing keys are then derived from it instead of being generated once and stored in Redis.
4. Redeploy after adding storage or variables, so the new values take effect.

Vercel runs the app as serverless functions: each request can land on a different short-lived instance. With Redis connected, every API request loads the shared state and every change is saved under a lock, so sessions, evidence, canary hits and sign-ins are the same on every instance and survive restarts. The dashboard refreshes by polling, with the WebSocket used as a bonus where it connects. Without Redis the site still loads, but state lives in one instance's memory and can reset; the page footer says which mode is active. Stored state is bounded (newest 40 sessions, 500 evidence records) to stay within the Upstash free tier.

## Demo accounts

These credentials are public demo values and must only be used in a local demonstration:

| Username | Password | Role |
| --- | --- | --- |
| `soc_admin` | `MirageAdmin!2026` | Admin; may decrypt evidence |
| `analyst_1` | `MirageAnalyst!2026` | Analyst |
| `auditor_1` | `MirageAudit!2026` | Auditor |

Passwords are stored as salted PBKDF2 verifiers. The evidence vault uses AES-256-GCM, a SHA-256 hash chain, and Ed25519 signatures. Sessions, evidence, keys, and login tokens currently live in process memory and reset when the server restarts. This is a demonstration, not a production honeypot: do not expose it to untrusted networks or use real credentials/data.

## What is simulated

- Terminal commands, files, privilege changes, and outbound transfer responses are virtual; there is no real operating system execution, SSH service, or network egress.
- Threat analysis is deterministic rule-based classification with MITRE ATT&CK labels and explainable scoring. It does not call an AI model.
- Honeyfile contents and database rows are synthetic. Canary hits are recorded by the simulator and local beacon endpoint.
- Persistence, multi-worker coordination, production identity management, and deployment hardening are not implemented.

## Project layout

- `backend/`: FastAPI app, virtual honeypot, canary registry, threat analyzer, and evidence vault.
- `frontend/`: static SOC dashboard served by FastAPI.
- `tests/`: backend and API tests.
- `MirageNet/`: an older standalone prototype retained for reference. Use the root app above; the prototype has a separate, less hardened server and database.

## Run checks

```powershell
python -m pytest -v
```

The suite covers the threat engine, the virtual shell and canary hooks, the evidence vault and RBAC, every API endpoint, and the WebSocket stream. Install the test tools with `python -m pip install -r requirements-dev.txt`. `tests/test_state_store.py` runs several simulated server instances against a fake Upstash Redis. The browser end-to-end tests in `tests/test_e2e_browser.py` start a real server and drive the dashboard through Playwright, including a run with the WebSocket blocked and a server restart mid-session. They use the installed Microsoft Edge or Chrome, and are skipped when Playwright is not installed.
