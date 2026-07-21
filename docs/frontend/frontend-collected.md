# Frontend-Only Editing Guide

This document defines what may be edited when the requested change is dashboard/frontend-only.

## Goal

Change only the visible dashboard experience without changing backend behavior, API contracts, mobile app behavior, Splunk routing, Docker networking, or ingestion endpoints.

## Safe To Edit

These files are frontend presentation files and are safe for UI-only work:

- `app/dashboard/**/page.tsx`
- `components/charts/**`
- `components/widgets/**`
- `components/tables/**`
- `components/layout/**` for visual/navigation-only changes
- `app/globals.css`
- dashboard-only documentation files such as this guide

## Edit With Caution

These can affect frontend behavior beyond styling. Only edit when the requested frontend change clearly requires it:

- `store/liveStore.ts`
- `hooks/useSentraWebSocket.ts`
- `components/providers/AppProviders.tsx`
- `types/soc.ts`

If these files are edited, do not change endpoint names, backend paths, auth behavior, or payload semantics.

## Do Not Edit For Frontend-Only Work

These files/areas must stay untouched unless the user explicitly asks for backend/API/mobile/deployment changes:

- `_extracted_backup/**`
- `MedaShield_SOC_App/**`
- `app/api/**`
- `lib/api.ts`
- `lib/auth.ts`
- `proxy.ts`
- `Dockerfile`
- `Dockerfile.backend`
- `docker-compose.yml`
- `ops/nginx/**`
- `.env` files or any secret/config files
- package dependency files unless a UI-only dependency is explicitly approved

## Endpoint Contract Rule

Do not rename, add, remove, or reroute any API endpoint for frontend-only changes.

Protected paths include:

- `/mobile/*`
- `/history/*`
- `/predict`
- `/predict_batch`
- `/splunk-alert`
- `/ws/alerts`
- `/api/backend/*`
- `/api/auth/*`

## Before Finishing

Run these checks from `sentraiq-next-clone/`:

```bash
npm run typecheck
npm run build
```

If Docker is serving the dashboard, rebuild/restart only the frontend service:

```bash
docker compose up -d --build frontend
```

Do not restart or rebuild backend/mobile services for frontend-only work unless the user explicitly asks.
