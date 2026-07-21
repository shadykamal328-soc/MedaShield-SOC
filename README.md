# MedaShield SOC

MedaShield SOC is a hospital-focused cybersecurity monitoring project. It combines a FastAPI backend, a React/Next.js dashboard, a NIDS machine-learning pipeline, and infrastructure files for Docker, nginx, Splunk, and network telemetry integrations.

## Architecture

- `backend/`: FastAPI API, realtime WebSocket pipeline, dashboard runtime helpers, Firebase bridge, reports, persistence, and backend tests.
- `frontend/`: React/Next.js SOC dashboard, UI components, hooks, state store, frontend tooling, and TypeScript configuration.
- `ml-model/`: NIDS prediction pipeline, model artifacts, training data, notebooks, feature files, and analysis utilities.
- `infra/`: Docker Compose, frontend/backend Dockerfiles, and nginx reverse-proxy configuration.
- `docs/`: project documentation, audit reports, generated inventory, diagrams/reports, and review notes.
- `scripts/`: reserved for standalone setup or automation scripts that do not depend on living beside backend files.
- `.github/workflows/`: reserved for CI/CD workflows.

## Requirements

- Python 3.11 or newer
- Node.js 22 or compatible with the checked-in Next.js version
- Docker Desktop, if running the container stack
- Access to valid local secrets in `.env` files when integrations are enabled

## Backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn api:app --host 0.0.0.0 --port 8000
```

The backend imports the NIDS pipeline from `../ml-model`. Keep model files in `ml-model/model/`.

## Frontend

```powershell
cd frontend
npm install
npm run dev
```

The dashboard expects `FASTAPI_BASE_URL` and `FASTAPI_WS_URL` in `frontend/.env.local` or the shell environment.

## Docker

```powershell
cd infra
docker compose up --build
```

The compose stack builds the frontend from `../frontend`, the backend from `../backend`, mounts `../ml-model` read-only, and serves through nginx on port `8080`.

## Splunk

Set these values outside source control, normally in `backend/.env` or your deployment secret manager:

```env
SPLUNK_TOKEN=
SPLUNK_HEC_URL=
```

Keep real HEC tokens, VirusTotal keys, AbuseIPDB keys, Firebase service-account JSON, and SNMP communities out of committed source.

## Notes

- `.env.example` lists the required environment variables with empty placeholders.
- Large model artifacts such as `.pkl`, `.h5`, and `.pt` are ignored by `.gitignore`.
- Old duplicate/source folders remain in the workspace for review and were not deleted.
