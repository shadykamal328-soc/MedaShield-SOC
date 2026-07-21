# 11) Safe Fix Recommendations (No Destructive Changes)

This section separates **SAFE PATCHES** (low risk, minimal behavior change) from **OPTIONAL OPTIMIZATIONS** and **FUTURE REDESIGNS**.

## SAFE PATCHES (recommended first)

### 1) Fix launcher WS probe (removes false “ready” state)
- Issue: `system_launcher.py::wait_for_websocket()` uses an undefined variable (`start`), so WS health is never validated.
- Safest solution: fix variable initialization and keep WS probe best-effort.
- Highest-performance solution: keep probe but shorten timeouts and report a “degraded” status explicitly.
- Risk: low (launcher-only change; no API/UI schema changes).

### 2) Fix `/predict_batch` prefetch UnboundLocalError
- Issue: local `import asyncio` inside function makes early `await asyncio.gather(...)` fail.
- Safest solution: remove inner imports and rely on module-level `asyncio`.
- Highest-performance solution: keep prefetch but bound concurrency (e.g., semaphore) and cache results.
- Risk: low (pure bug fix; no schema change).

### 3) Cap WS snapshot size (most important for UI stability)
- Issue: multi-megabyte snapshot causes slow connects and fanout instability.
- Safest solution: send:
  - stats
  - latest N alerts/logs (N configurable)
  - latest N splunk alerts / blocked IPs
- Highest-performance solution: no snapshot on connect; client fetches history via paged HTTP endpoints.
- Tradeoff: less “instant history” after refresh unless paging is implemented.
- Risk: medium-low (WS payload content changes, but can be additive/backward compatible if fields are preserved).

### 4) Make publish_event non-blocking relative to async endpoints
- Issue: synchronous Redis/Firebase publish inside `async def` endpoints can stall the event loop.
- Safest solution: run publish in threadpool (or `asyncio.to_thread`) and keep endpoint logic identical.
- Highest-performance solution: decouple publishing into a dedicated internal queue/worker with backpressure control.
- Risk: medium (timing changes; requires careful ordering guarantees).

### 5) Gate diagnostic per-message WS raw dump logging
- Issue: dashboard writes every WS message to `errors/websocket_raw_dump.log`.
- Safest solution: environment flag OFF by default, ON only for short investigations.
- Highest-performance solution: ring-buffer logging or sampling.
- Risk: low (diagnostics only).

### 6) Fix Firebase dashboard listener initialization (or disable it)
- Issue: Firebase listener fails in dashboard process (“default Firebase app does not exist”).
- Safest solution: initialize Firebase Admin SDK in dashboard process when bridge is enabled.
- Alternative safest: disable Firebase listener and remove 150ms callback load until it’s fixed.
- Risk: low-to-medium (requires handling credentials safely).

## OPTIONAL OPTIMIZATIONS (measurable wins, moderate risk)

### 7) Reduce callback frequency and add change detection
- Increase `firebase-timer` from 150ms and only rebuild map/feeds when the underlying data changed.
- Reduce unnecessary DataFrame re-creation and Plotly figure rebuilds.

### 8) Reduce per-event disk I/O in rule engine
- Gate `engine_debug.jsonl` writes behind a flag, or use buffered logging.
- (Constraint note: this touches `attack_engine.py`, so should be planned carefully and reviewed.)

### 9) Use a dedicated executor for batch inference
- `/predict_batch` currently floods the default executor with per-event tasks.
- Use a bounded ThreadPoolExecutor or a process pool for CPU-bound work.

## FUTURE REDESIGNS (highest performance, highest change risk)

### 10) True streaming architecture
- Replace multi-sink `publish_event` with:
  - an internal durable stream (Redis Streams / Kafka / NATS JetStream)
  - separate consumers for dashboard WS, mobile, persistence, Splunk, and report generation

### 11) Split “operator UI realtime” from “forensic persistence”
- UI should subscribe to a compact state stream (counters + latest N events).
- Persistence and reporting should run async and be eventually consistent.

