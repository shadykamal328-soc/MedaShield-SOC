# 9) Startup / Stability Report

## Orchestration behavior

Launcher:
- `start_system.bat` → `system_launcher.py` (unless packaged EXE exists)

Services:
- API: port `8000`
- Dashboard: port `8050`

PID + logs:
- `runtime/pids/*.pid`
- `runtime/logs/*_runtime.log`

## Observed cold start characteristics

Repeated restarts during audit showed:
- API health can take ~110–120 seconds to become reachable.

Primary contributors (code-driven):
- ML model load (`Final_Project/pipeline/predict.py` loads `best_model.pkl` + feature columns)
- Firebase initialization + bridge initialization (best effort)
- Large import surface in `api.py`
- Dynamic dependency install path for `aiofiles` in `api.py` (pip install at import time if missing)

## Startup reliability risks

### 1) Launcher WebSocket readiness check is broken
`system_launcher.py::wait_for_websocket()` references an undefined variable (`start`), causing:
- “WebSocket readiness check skipped/failed: name 'start' is not defined”

Impact:
- Launcher declares system “ready” without actually validating WS health.
- This directly masks the root cause of “dashboard not receiving events” at startup.

### 2) Strict scikit-learn version pin can abort startup
`api.py` enforces an exact `scikit-learn==1.8.0` check and exits on mismatch.

Impact:
- Small environment drift produces hard startup failure.

### 3) Orphan processes / port conflicts
`system_launcher.py` attempts to:
- Kill orphans based on port listeners + PID files

Risk:
- If PID files are stale or ports are reused by other python processes, stop/start behavior can become inconsistent.

## Stability under stress

Evidence:
- Under heavy bursts, `/health/live` becomes unresponsive (timeouts observed during audit).

Interpretation:
- Event loop starvation / synchronous work inside async handlers causes global stall, not localized slowdown.

