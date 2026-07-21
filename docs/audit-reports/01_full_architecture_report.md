# 1) Full Architecture Report

## Scope (explicit)

Code-map focus (as requested):
- `SentraIQ_SOC/api.py`
- `SentraIQ_SOC/dashboard.py`
- `SentraIQ_SOC/firebase_realtime_bridge.py`
- `SentraIQ_SOC/Final_Project/pipeline/attack_engine.py`
- `SentraIQ_SOC/start_system.bat`
- `SentraIQ_SOC/system_launcher.py`

## System Composition (runtime processes)

### Launcher / Orchestration
- `start_system.bat` chooses `dist/SentraIQ_SOC_Launcher.exe` if present, else runs `system_launcher.py`.
- `system_launcher.py` starts:
  - API: `uvicorn api:app --host 0.0.0.0 --port 8000`
  - Dashboard: `python dashboard.py` (Dash server on `8050`)
- PID files are written to `SentraIQ_SOC/runtime/pids/{api,dashboard}.pid`.
- Runtime logs written to `SentraIQ_SOC/runtime/logs/{api_runtime.log,dashboard_runtime.log}`.

### API Service (FastAPI / Uvicorn)
Primary responsibilities (from `api.py`):
- HTTP ingestion endpoints:
  - `/predict` (single + array payloads)
  - `/predict_batch` (batch payloads; also contains “safe payload adapter” that reroutes some payloads to other handlers)
  - `/splunk-alert` (Splunk detections)
  - `/user_login`, `/login_failure` (auth telemetry)
  - `/mobile/*` read APIs: `/mobile/alerts`, `/mobile/logs`, `/mobile/stats`, `/mobile/reports`, etc.
- In-memory realtime state store:
  - `RealtimeState` maintains bounded deques for alerts/logs/etc and a stats map.
  - Persistence snapshots saved under `SentraIQ_SOC/persistence/` (see `RealtimeState`).
- Event distribution:
  - `publish_event()` serializes a normalized event payload and publishes to:
    - Local in-process broker: `local_event_broker`
    - Redis Pub/Sub channel `medashield.alerts` when Redis is enabled (default host `127.0.0.1:6379`)
    - Firebase RTDB publisher (best-effort) when enabled
- WebSocket stream:
  - `/ws/alerts` accepts dashboard clients and:
    1) Sends a **full snapshot** (`event_type="snapshot"` + `realtime_state.snapshot()`).
    2) Streams events via Redis Pub/Sub or local broker fallback.

### ML / Rule Pipeline (loaded by API)
- `api.py` imports the “new pipeline” from `Final_Project/pipeline/predict.py`:
  - Model inference via scikit-learn `.predict_proba()` (pandas DataFrame construction per event/batch)
  - Rule classification via `Final_Project/pipeline/attack_engine.py::classify_attack()`

### Dashboard Service (Dash / Plotly)
Primary responsibilities (from `dashboard.py`):
- Dash server renders the UI (port `8050`).
- Browser runtime connects to API WebSocket using `dash_extensions.WebSocket`.
- Message ingestion and state:
  - `consume_stream()` callback receives WebSocket messages and appends them into a per-session buffer.
  - `sync_store_from_buffer()` drains buffered events on `dcc.Interval(id='global-timer', interval=500)` and updates `dcc.Store(id='live-data-store')`.
- Rendering:
  - Many callbacks read `live-data-store` and rebuild tables/figures/counters.
  - A separate “Firebase acceleration” path exists (see below), but has functional issues in the current build.

### Firebase Realtime Bridge (publisher + listener)
- `firebase_realtime_bridge.py` provides:
  - `FirebaseRealtimePublisher` (API-side): writes to RTDB paths like:
    - `/dashboard/traffic`, `/dashboard/system_status`, `/dashboard/ai_decision`
    - `/dashboard/incidents/*`, `/dashboard/blocked_ips/*`, `/dashboard/threat_map/*`
  - `FirebaseDashboardListener` (dashboard-side): subscribes to those RTDB paths and exposes getters used by Dash callbacks.

## End-to-End Event Lifecycle (T0 → T6)

### T0: Ingestion (HTTP)
Typical ingress routes:
- Network-flow inference: `/predict` or `/predict_batch`
- Splunk-detected incidents: `/splunk-alert`
- Auth telemetry: `/user_login`, `/login_failure`

### T1: Pre-processing / Normalization
- Payload is normalized and basic fields extracted (src/dst IP, timestamps).
- For batch mode, `_handle_event_and_publish()` performs per-item handling (in threadpool via `run_in_executor`).

### T2: ML + Rule Classification
- `Final_Project/pipeline/predict.py`:
  - Builds `pandas.DataFrame(...)` from model feature columns.
  - Calls sklearn `MODEL.predict_proba(...)`.
  - Calls rule engine `attack_engine.classify_attack(...)`.

### T3: State Update
- `RealtimeState.record_event()` writes into bounded deques + stats.
- Optional disk persistence snapshot scheduled (implementation-specific within `RealtimeState`).

### T4: Publish / Fanout
- `publish_event()`:
  - Local broker → per-WS-client asyncio queues (in-process)
  - Redis Pub/Sub → `medashield.alerts` channel (if enabled)
  - Firebase RTDB publish of counters/status/feeds (if enabled)

### T5: Dashboard Receive
- Browser WebSocket → `consume_stream()` callback:
  - Parses payload (JSON).
  - Buffers per-session events for later draining.
  - Writes raw message dumps to `SentraIQ_SOC/errors/websocket_raw_dump.log` (diagnostic behavior with performance impact).

### T6: Dashboard Render
- `sync_store_from_buffer()` drains buffered events and updates `live-data-store`.
- Numerous Dash callbacks run to refresh figures/tables/counters.

## Architecture Map (logical)

```mermaid
flowchart LR
  subgraph Launcher["Launcher (system_launcher.py)"]
    L1["Start API (uvicorn)"] --> A
    L2["Start Dashboard (Dash)"] --> D
  end

  subgraph API["API (api.py)"]
    A["FastAPI app"]
    I1["/predict"] --> P
    I2["/predict_batch"] --> P
    I3["/splunk-alert"] --> P
    I4["/user_login /login_failure"] --> Q

    P["ML + Rule Pipeline\n(pipeline/predict.py + attack_engine.py)"] --> S["RealtimeState (bounded deques + stats)"]
    Q["Ingest Queue Worker\n(INGEST_QUEUE)"] --> S

    S --> E["publish_event()"]
    E --> R["Redis Pub/Sub\n(medashield.alerts)"]
    E --> B["LocalEventBroker\n(asyncio queues)"]
    E --> F["Firebase RTDB Publisher\n(firebase_realtime_bridge.py)"]

    W["/ws/alerts"] --> WS
    R --> WS["WS Stream Task\n(redis async)"]
    B --> WS2["WS Stream Task\n(local broker)"]
  end

  subgraph Dashboard["Dashboard (dashboard.py)"]
    D["Dash server"]
    C["Browser WebSocket\n(dash_extensions.WebSocket)"] --> CS["consume_stream()"]
    CS --> BUF["Session buffer"]
    T["global-timer (500ms)"] --> SYNC["sync_store_from_buffer()"]
    BUF --> SYNC
    SYNC --> STORE["live-data-store"]
    STORE --> UI["Dash callbacks\n(figures/tables/counters)"]

    F --> FL["Firebase RTDB"]
    FL --> FBLS["FirebaseDashboardListener\n(firebase_realtime_bridge.py)"]
    FBLS --> FBCB["firebase_update_* callbacks\n(150ms tick)"]
    FBCB --> UI
  end
```

## Key Observations (architecture-impacting)

1) **WebSocket initial snapshot is multi-megabytes**
- Bench evidence: audit runs recorded snapshot payloads ~9–11MB (see `audit/reports/00_run_summary.md`).

2) **Dashboard “Firebase acceleration” path is not operational by default**
- `dashboard_system.log` shows repeated failures:
  - “The default Firebase app does not exist. Make sure to initialize the SDK by calling initialize_app().”

3) **Two concurrent “live update” paths can target the same outputs**
- WebSocket-driven callbacks and Firebase-driven callbacks use `allow_duplicate=True` to update identical component outputs, creating potential for inconsistent UI convergence during bursts.

