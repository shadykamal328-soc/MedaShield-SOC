# 4) API Bottleneck Report

## Key observation

The API is *functionally correct* under light load, but it is not architected to sustain burst concurrency with predictable latency.

## Primary bottlenecks (rooted in implementation)

### 1) ML pipeline overhead (pandas + sklearn + rule engine)
`Final_Project/pipeline/predict.py`:
- Builds pandas DataFrames per call (single + batch).
- Calls sklearn `predict_proba`.
- Calls rule engine `attack_engine.classify_attack`.

`Final_Project/pipeline/attack_engine.py`:
- Appends every classification input to `Final_Project/data/engine_debug.jsonl`.

Impact:
- Per-event disk I/O in the rule engine increases latency variance under burst load.
- DataFrame construction is CPU/memory heavy at high event rates.

### 2) publish_event() is synchronous and does multi-sink fanout
`api.py::publish_event(payload)`
- Serializes payload to JSON (CPU).
- Publishes to:
  - local broker
  - Redis publish (network)
  - Firebase RTDB publish (network, synchronous calls in current bridge)

Impact:
- When invoked inside `async def` endpoints (e.g., `/predict`, `/splunk-alert`), synchronous network calls can block the event loop.
- Under load this can stall unrelated requests (including `/health/live` and WS handshake).

### 3) `/predict_batch` threadpool starvation pattern
`api.py::predict_batch`
- For list payloads, schedules `loop.run_in_executor(None, _handle_event_and_publish, ...)` **per event**.
- Each request waits for `asyncio.gather(*tasks)` to complete.

Impact:
- Concurrent batch requests multiply the number of queued executor tasks.
- The default executor has limited workers → requests stall and time out.

Evidence:
- `predict-batch` run `20260515_204305` collapses (API ok 5%, ~60s avg latency; threads peak ~140).

### 4) Pre-fetch bug in `/predict_batch` (cache warming never works)
In `predict_batch`, a later `import asyncio` makes `asyncio` a local variable, so earlier `await asyncio.gather(...)` raises:
- `UnboundLocalError: cannot access local variable 'asyncio' ...`

Impact:
- Pre-fetch intended optimization fails every time.
- Adds log spam and removes a performance defense mechanism.

### 5) Single ingest worker queue (auth telemetry lag)
`api.py` defines:
- `INGEST_QUEUE` + `_ingest_worker()` started on startup

`/user_login` enqueues `_process_user_login`.

Impact:
- Auth storms are serialized behind a single worker, causing WS/UI lag even when HTTP is “ok”.

Evidence:
- `auth-storm` run `20260515_210219` shows WS latency ~11s avg with 0 missing.

### 6) Heavy alert artifact generation (PDF + Splunk + FCM)
`process_alert_artifacts()` (sync) performs:
- firewall block
- Splunk event posts
- PDF generation
- FCM notification send
- emits `report_ready` event

Impact:
- Under threat storms, this can saturate threadpools and downstream services.
- Creates backpressure that spills into unrelated workloads (WS accept, health, etc.).

## Cold-start / startup fragility

Notable startup behaviors:
- `api.py` tries to `pip install aiofiles` at import time if missing (network + startup delay).
- Hard scikit-learn version equality check can abort startup if versions differ.

Impact:
- Startup time becomes unpredictable and environment-sensitive.

