# SentraIQ SOC — Operational Runbook

**Version:** 1.0  
**Date:** 2026-05-14  
**Platform:** Windows 10/11 — Python 3.11 — FastAPI/Uvicorn + Dash  

---

## Table of Contents

1. [System Architecture](#system-architecture)
2. [Prerequisites](#prerequisites)
3. [Startup Instructions](#startup-instructions)
4. [Shutdown Instructions](#shutdown-instructions)
5. [Restart Instructions](#restart-instructions)
6. [Health Checks](#health-checks)
7. [Troubleshooting Guide](#troubleshooting-guide)
8. [Operational Procedures](#operational-procedures)
9. [Log Files Reference](#log-files-reference)
10. [Performance Tuning](#performance-tuning)
11. [Scaling Recommendations](#scaling-recommendations)

---

## System Architecture

```
┌─────────────────────────────────────────────────────┐
│                  SentraIQ SOC Platform               │
├─────────────────────────────────────────────────────┤
│                                                     │
│  ┌─────────────┐    ┌─────────────┐                 │
│  │  API Server  │    │  Dashboard   │                │
│  │  (FastAPI)   │◄──►│   (Dash)     │                │
│  │  Port 8000   │    │  Port 8050   │                │
│  └──────┬───────┘    └─────────────┘                 │
│         │                                           │
│  ┌──────┴───────┐    ┌─────────────┐                │
│  │  WebSocket   │    │    Redis     │                │
│  │  /ws/alerts  │◄──►│  (optional)  │                │
│  └──────────────┘    └─────────────┘                │
│                                                     │
│  ┌──────────────┐    ┌─────────────┐                │
│  │    Splunk     │    │  Firebase    │                │
│  │  Integration  │    │  (Alerts)    │                │
│  └──────────────┘    └─────────────┘                │
│                                                     │
│  ┌──────────────────────────────────┐               │
│  │     System Launcher              │               │
│  │  (system_launcher.py / .exe)     │               │
│  └──────────────────────────────────┘               │
└─────────────────────────────────────────────────────┘
```

### Ports

| Service | Port | Protocol |
|---------|------|----------|
| API (FastAPI/Uvicorn) | 8000 | HTTP/WS |
| Dashboard (Dash) | 8050 | HTTP |
| Redis (optional) | 6379 | TCP |
| Splunk HEC | 8088 | HTTP |

---

## Prerequisites

- **Python 3.11** (Windows Store or standalone)
- **Required packages:** see `requirements.txt`
- **Firebase credentials:** `serviceAccountKey.json` in project root
- **Environment:** `.env` file configured

### Install Dependencies

```powershell
pip install -r requirements.txt
```

---

## Startup Instructions

### Option A: Using BAT Scripts (Recommended)

```powershell
# From the project directory:
.\start_system.bat
```

This will:
1. Clean up any orphaned listeners from previous sessions
2. Check if existing services are already healthy (reuse if so)
3. Start API server on port 8000
4. Wait for API health check + WebSocket readiness
5. Start Dashboard on port 8050
6. Wait for Dashboard readiness
7. Open browser to `http://127.0.0.1:8050`

### Option B: Using Python Directly

```powershell
python system_launcher.py start --open-browser
```

### Option C: Using Packaged Executable

```powershell
.\dist\SentraIQ_SOC_Launcher.exe start --open-browser
```

### Option D: Manual Start (No Launcher)

```powershell
# Terminal 1: Start API
python -m uvicorn api:app --host 0.0.0.0 --port 8000

# Terminal 2: Start Dashboard
python dashboard.py
```

> **⚠️ IMPORTANT:** Do NOT use `--reload` in production. It creates additional child processes that complicate PID management.

---

## Shutdown Instructions

### Using BAT Script

```powershell
.\stop_system.bat
```

### Using Python

```powershell
python system_launcher.py stop
```

### What Happens During Stop

1. Dashboard process + all children are terminated
2. API process + all children are terminated
3. Port availability is verified (waits up to 15s for release)
4. If ports remain occupied, force cleanup is attempted
5. PID files are cleared

---

## Restart Instructions

### Using BAT Script

```powershell
.\restart_system.bat
```

### Using Python

```powershell
python system_launcher.py restart --open-browser
```

### What Happens During Restart

1. Pre-restart health snapshot is logged
2. All services are stopped (full process-tree cleanup)
3. Brief delay for Windows port release
4. Services are started fresh
5. Post-start health validation

---

## Health Checks

### Quick Status Check

```powershell
python system_launcher.py status
```

### Manual Health Probes

```powershell
# API Health
curl http://127.0.0.1:8000/health/live

# Dashboard
curl http://127.0.0.1:8050

# WebSocket (use wscat or browser dev tools)
wscat -c ws://127.0.0.1:8000/ws/alerts?dash_session=manual-test
```

### Expected Healthy Output

```
=== System Status ===
Port 8000 (api): pid=XXXX name=python3.11.exe cmdline=...uvicorn api:app...
Port 8050 (dashboard): pid=YYYY name=python3.11.exe cmdline=...dashboard.py...
--- Health Probes ---
API health: OK — {"status":"ok","transport":"redis-pubsub-websocket"}
Dashboard health: OK
WebSocket health: OK
=== System Status: ALL HEALTHY ===
```

### Interpreting "Port offline but health OK"

This is the **known Windows edge case**. It means:
- The port IS listening and healthy
- But Windows cannot resolve PID ownership through `psutil`/`netstat`
- This is **cosmetic** — the service is fully functional

---

## Troubleshooting Guide

### Problem: "Port XXXX is owned by an unexpected process"

**Cause:** A non-Python process is holding the port.

**Fix:**
```powershell
# Find what's using the port
Get-NetTCPConnection -State Listen -LocalPort 8000 | 
    ForEach-Object { Get-Process -Id $_.OwningProcess }

# Kill it manually if safe
Stop-Process -Id <PID> -Force
```

### Problem: Services won't start after crash

**Cause:** Stale processes holding ports.

**Fix:**
```powershell
# Force stop everything
python system_launcher.py stop

# Wait 5 seconds
Start-Sleep -Seconds 5

# Start fresh
python system_launcher.py start
```

### Problem: WebSocket probe times out

**Cause:** API is still initializing ML models (can take 30-60s on first start).

**Fix:** Wait longer, or check API logs:
```powershell
Get-Content runtime\logs\api_runtime.log -Tail 20
```

### Problem: Dashboard shows no data after restart

**Cause:** Browser has stale Dash callback signatures.

**Fix:** Hard reload the browser page (`Ctrl+Shift+R`).

### Problem: PID file shows wrong PID

**Cause:** Previous launcher session crashed without cleanup.

**Fix:**
```powershell
# Clear stale PID files
Remove-Item runtime\pids\*.pid
# Restart
python system_launcher.py restart
```

---

## Operational Procedures

### Daily Operations

1. **Start of shift:** Run `status` to verify all services healthy
2. **Monitor:** Check `runtime/logs/system_launcher.log` for warnings
3. **End of shift:** No action needed (services run continuously)

### Weekly Maintenance

1. **Log rotation:** Archive old logs from `runtime/logs/` and `errors/`
2. **Performance check:** Review `performance_audit.log` for slow callbacks
3. **Dashboard log:** Archive `dashboard_system.log` if > 50MB

### Incident Response

1. Run `status` immediately
2. If degraded: check specific health probe that failed
3. If API unreachable: check `runtime/logs/api_runtime.log`
4. If Dashboard unreachable: check `runtime/logs/dashboard_runtime.log`
5. If WebSocket unreachable: check `errors/websocket_errors.log`
6. Attempt `restart` if health probes fail
7. If restart fails: manual stop + check for port conflicts + manual start

---

## Log Files Reference

| File | Location | Purpose |
|------|----------|---------|
| `system_launcher.log` | `runtime/logs/` | Launcher operations, start/stop/status |
| `api_runtime.log` | `runtime/logs/` | API stdout/stderr |
| `dashboard_runtime.log` | `runtime/logs/` | Dashboard stdout/stderr |
| `dashboard_system.log` | Project root | Dashboard internal logging |
| `performance_audit.log` | Project root | Performance timing data |
| `dashboard_errors.log` | `errors/` | Dashboard error diagnostics |
| `websocket_errors.log` | `errors/` | WebSocket error diagnostics |
| `api_contract_errors.log` | `errors/` | API contract violations |
| `splunk_debug.log` | Project root | Splunk integration debug |
| `splunk_bruteforce_api.log` | `errors/` | Brute force detection logs |
| `delivery_trace.log` | `errors/` | WebSocket delivery tracing |

### PID Files

| File | Location | Content |
|------|----------|---------|
| `api.pid` | `runtime/pids/` | API process PID |
| `dashboard.pid` | `runtime/pids/` | Dashboard process PID |

---

## Performance Tuning

### Dashboard Realtime Settings

| Constant | Default | Effect |
|----------|---------|--------|
| `WS_BUFFER_MAX` | 1024 | Max events buffered per session |
| `WS_DRAIN_LIMIT` | 256 | Max events drained per callback tick |
| `SESSION_BUFFER_IDLE_TTL_SECONDS` | 900 | Idle session cleanup timer (15 min) |
| `ALERT_FRAME_CACHE_TTL_SECONDS` | 45 | Alert DataFrame cache TTL |
| `REACTIVE_ALERT_WINDOW_SECONDS` | 2.0 | Recent alert detection window |
| `MAX_ALERTS` | 1000 | Max alerts stored in live state |
| `MAX_LOGS` | 200 | Max log entries in live state |

### API Settings (via .env)

| Variable | Default | Effect |
|----------|---------|--------|
| `POST_IO_TIMEOUT` | 1.5 | Timeout for POST request processing |
| `GET_IO_TIMEOUT` | 0.5 | Timeout for GET request processing |
| `THREAT_INTEL_TIMEOUT` | 3.0 | Timeout for threat intelligence lookups |
| `STATE_SAVE_DEBOUNCE_SECONDS` | 0.25 | State persistence debounce |

---

## Scaling Recommendations

### Current Capacity

- Single-machine deployment
- Single uvicorn worker (no `--workers` flag)
- Handles moderate alert volume (100-200 alerts/minute)

### Horizontal Scaling Path

1. **Add Redis** for cross-instance pub/sub (already supported in API)
2. **Multiple uvicorn workers:** `--workers N` (requires testing with Windows)
3. **Separate dashboard instances** behind a load balancer
4. **External state store** (Redis/PostgreSQL) instead of file-based persistence

### Vertical Scaling

1. Increase `MAX_ALERTS` and `MAX_LOGS` for larger buffers
2. Reduce `STATE_SAVE_DEBOUNCE_SECONDS` for faster persistence
3. Increase `WS_DRAIN_LIMIT` for faster client sync

### Known Scaling Limits

- `dashboard_system.log` grows unbounded (currently 57MB) — implement rotation
- `logs.csv` grows unbounded (currently 4MB) — implement rotation
- Per-session buffers consume memory linearly with concurrent users
- WebSocket broadcast is O(N) per connected client
