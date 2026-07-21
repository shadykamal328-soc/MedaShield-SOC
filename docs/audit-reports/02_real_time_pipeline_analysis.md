# 2) Real-Time Pipeline Analysis

## What “real-time” means in this platform

There are **two separate notions of time**:
1) **Detection time**: how fast `/predict` or `/predict_batch` returns and records into `RealtimeState`.
2) **Operator UI time**: how fast a dashboard session receives a WebSocket event and renders it.

In practice the system behaves as a **near-real-time pipeline under light load**, and as a **backlogged/queued system under burst load** (seconds → minutes).

## Delivery paths

### Path A: HTTP → publish_event() → Redis Pub/Sub → WS → dashboard
- Used for most events.
- WS stream (`/ws/alerts`) prefers Redis if redis package is available.

### Path B: HTTP → publish_event() → LocalEventBroker → WS → dashboard
- Fallback if Redis stream fails.
- Broker uses per-client bounded queues (drops oldest when full).

### Path C: HTTP → publish_event() → Firebase RTDB → dashboard Firebase listener → callbacks
- Designed to accelerate counters/map/feeds.
- In current build, dashboard listener fails to subscribe because Firebase is not initialized in the dashboard process (see Firebase report).

## Observed performance envelope (measured)

All benchmarks were run with the non-destructive harness:
- `SentraIQ_SOC/audit/realtime_audit.py`
- Run summary: `SentraIQ_SOC/audit/reports/00_run_summary.md`

### Baseline (light load, WebSocket works)
Run: `20260515_203622` (scenario `predict-burst`, 80 events, concurrency 10)
- API: ok 100%, avg ~4.5s (ML + publish cost)
- WebSocket: missing 0, avg ~61ms, p95 ~109ms

Interpretation:
- WebSocket transport is low-latency when the API is not saturated.
- The dominant cost is inside detection/inference/publish.

### Burst load (API timeouts + WS missing)
Run: `20260515_205036` (scenario `predict-burst`, 300 events, concurrency 30)
- API: ok 0%, avg ~20s (client timeout ceiling)
- WebSocket: missing 225/235, p95 up to ~123s for the few that arrived

Interpretation:
- Under burst load, `/predict` saturates and the “real-time” contract breaks:
  - HTTP begins timing out
  - WS delivery becomes severely delayed and incomplete

### Auth storms (API ok, UI lags hard)
Run: `20260515_210219` (scenario `auth-storm`, 1200 events, concurrency 60)
- API: ok 100%, avg ~1.6s
- WS: missing 0, but avg ~11.3s, p95 ~16.0s

Interpretation:
- `/user_login` enqueues work into a single ingest worker queue (`INGEST_QUEUE`).
- API responds after enqueue, but WS events arrive much later → **UI lag with “healthy API”**.

### Batch floods collapse due to threadpool starvation
Run: `20260515_204305` (scenario `predict-batch`, 2200 events, concurrency 40, batch-size 50)
- Note: the harness alternates attack-ish vs normal-ish in batch mode, so this run represents ~1100 attack-ish events.
- API: ok 5%, avg ~59–60s (near timeout)
- WS: missing 2134, only 1 matched within the default drain window
- API threads peak ~140 (heavy executor pressure)

Interpretation:
- `/predict_batch` uses `loop.run_in_executor(None, _handle_event_and_publish, ...)` **per event**.
- Under concurrent batch requests this creates a massive executor queue and request handlers wait for all futures → systemic stall.

## Event ordering and UI convergence

### Snapshot + stream coupling
Every WS connect receives a large `snapshot` before streaming live events.
Implications:
- New dashboard sessions can spend seconds waiting for WS handshake and snapshot delivery before any “live” event arrives.
- Snapshot size increases with retained history (bounded by deque sizes, but still multi-MB).

### Duplicate-output update sources (risk)
Dashboard can update the same outputs from:
- WebSocket-derived `live-data-store`
- Firebase callbacks (when enabled) using `allow_duplicate=True`

Implications:
- UI convergence becomes dependent on callback completion timing during bursts.

## Concrete pipeline risks (design-level)

1) **Executor starvation / burst collapse** (`/predict_batch`)
- Per-item executor fanout inside a batch request has O(N_events) futures per request.
- Under concurrency, this becomes O(N_events * concurrency) and queues behind the limited default executor.

2) **Single ingest worker bottleneck** (`INGEST_QUEUE`)
- Auth storms queue into a single worker → deterministic lag.

3) **Snapshot amplification**
- WS connect cost scales with retained history and number of clients.
- Fanout test evidence: `ws-fanout` run timed out most WS handshakes (see `20260515_210501`).
