# SentraIQ SOC Production Audit and Transformation Plan

Date: 2026-05-16  
Workspace: `C:\Users\dell\AndroidStudioProjects\MedaShield_SOC_App\SentraIQ_SOC`  
Audit mode: evidence-backed production readiness audit with live integration validation  
Mutation policy: no application source changes; `Final_Project/pipeline/attack_engine.py` inspected only

## 1. Executive Summary

SentraIQ SOC is a Windows-hosted Python SOC platform built from a FastAPI API service, a Dash/Plotly operator dashboard, a Redis/local-broker WebSocket realtime layer, Firebase RTDB bridge support, file-backed runtime persistence, generated incident reports, and an ML/rule detection pipeline under `Final_Project`.

The system is functional for demo and low-rate operator workflows, but it is not production-ready. Current evidence shows:

- Full launcher startup is unstable: API became healthy after 151 seconds, but dashboard readiness exceeded the launcher 120 second limit and the launcher stopped both services.
- The dashboard can start when launched separately, but startup is slow enough to race the launcher. A standalone dashboard listener was observed on port 8050 after the launcher would already have killed it.
- API health endpoints are fast once warm, but detection and report paths are not consistently low-latency. Fresh live validation measured one attack `/predict` at 5.6 seconds, `/mobile/reports` at 13.7 seconds, and performance logs during dashboard stress show multiple `/predict` calls at 109-115 seconds.
- Realtime transport is materially improved from prior audit runs. Current source includes compact WebSocket snapshots and no-snapshot probe mode. Fresh API-only tests connected 15 no-snapshot WebSocket clients in about 203 ms total with no failures. However, dashboard E2E still failed UI visibility and multi-tab load scenarios.
- The dashboard is the weakest user-facing surface. Fresh Playwright validation scored 80 percent and failed: injected attack IP visibility, burst IP visibility, post-reconnect visibility, WebSocket element check, and multi-tab dashboard navigation.
- Persistence is not a database. It is JSON/report-file based and already large: 7,465 report files, 36.94 MB under `reports`, 97.81 MB of error/runtime logs, `persistence/realtime_state.json` at 678.83 KB, `reports/reports_index.json` at 578.18 KB, and `Final_Project/data/engine_debug.jsonl` at 33.51 MB.
- Security posture is not production-grade: most ingestion endpoints are unauthenticated while binding to `0.0.0.0`; secrets are present in local files; third-party API keys are hardcoded as defaults in `api.py`; no rate limiting or admission control exists.

Production readiness verdict: **not ready for internet-facing or multi-operator production**. The correct path is incremental stabilization, not a rewrite. Keep the current UI and public endpoints, but isolate expensive work, formalize runtime configuration, reduce dashboard callback pressure, add authentication/rate limits, replace file-backed persistence for operational state, and add real observability.

## 2. Full System Understanding

### Runtime Composition

The platform runs as two Python processes plus optional Redis:

- API: `uvicorn api:app --host 0.0.0.0 --port 8000`
- Dashboard: `python dashboard.py`, served through Waitress on `0.0.0.0:8050`
- Redis: expected at `127.0.0.1:6379`, observed listening during audit
- Launcher: `system_launcher.py` and batch wrappers start/stop/status the platform

`start_system.bat`, `stop_system.bat`, and `restart_system.bat` hardcode a Windows Store Python 3.11 executable path and prefer `dist/SentraIQ_SOC_Launcher.exe` when present.

### Source Inventory

Reviewable workspace excluding vendored virtual environments and generated incident report payloads: 234 files. Python source files: 33.

Critical source map:

| File | Lines | Size | Role |
|---|---:|---:|---|
| `api.py` | 6,554 | 195 KB | Primary FastAPI API, WebSocket server, realtime state, report generation, Splunk/FCM/Firebase/OPNsense integrations |
| `dashboard.py` | 7,378 | 236 KB | Dash UI, WebSocket client component, dashboard state stores, charts/tables/maps, Firebase fallback callbacks |
| `firebase_realtime_bridge.py` | 773 | 30 KB | Firebase RTDB publisher/listener, dedupe/throttle/cache logic |
| `system_launcher.py` | 822 | 27 KB | Windows process orchestration and health checks |
| `Final_Project/pipeline/predict.py` | 239 | 10 KB | Model loading, pandas feature frame creation, sklearn prediction, attack engine call |
| `Final_Project/pipeline/attack_engine.py` | 230 | 9 KB | Rule classification engine, inspected but not modified |
| `Final_Project/api/main.py` | 362 | 14 KB | Smaller standalone prediction API |
| `Final_Project/api/schemas.py` | 108 | 4 KB | Pydantic schemas for the standalone prediction API |
| `Final_Project/utils/logger.py` | 391 | 12 KB | JSON logging handlers and sanitization helpers |

Primary public endpoints in `api.py`:

- Health and metrics: `/health/live`, `/health/diag`, `/metrics/ws`
- Mobile/history reads: `/mobile/alerts`, `/mobile/stats`, `/mobile/logs`, `/history/alerts`, `/history/logs`, `/mobile/reports`, `/mobile/reports/download/{filename}`
- Realtime: `/ws/alerts`
- Detection/ingest: `/predict`, `/predict_batch`, `/splunk-alert`, `/Privilege_Escalation`, `/privilege-escalation`, `/user_login`, `/user-login`, `/login-failure`, `/login_failure`
- Actions: `/mobile/approve_block`, `/mobile/approve_block_secure`

## 3. Architecture Overview

The architecture is a two-process modular monolith rather than a cleanly layered service. API responsibilities include ingestion, ML inference, state mutation, WebSocket fanout, report generation, push notifications, Splunk delivery, threat intelligence calls, firewall actions, static report serving, and persistence. Dashboard responsibilities include UI layout, live state buffering, rendering, SNMP polling helpers, Firebase fallback reads, client location, and API-triggering actions.

```mermaid
flowchart LR
  Launcher["system_launcher.py / batch files"] --> API["FastAPI api.py"]
  Launcher --> Dash["Dash dashboard.py"]
  API --> Model["Final_Project/pipeline/predict.py"]
  Model --> Engine["attack_engine.py"]
  API --> State["RealtimeState in memory"]
  State --> Persist["persistence/realtime_state.json"]
  API --> Reports["reports/*.pdf + reports_index.json"]
  API --> Redis["Redis Pub/Sub medashield.alerts"]
  API --> Broker["LocalEventBroker queues"]
  API --> Firebase["Firebase RTDB publisher"]
  API --> External["Splunk / FCM / OPNsense / AbuseIPDB / VirusTotal / GeoIP"]
  Redis --> WS["/ws/alerts"]
  Broker --> WS
  WS --> Browser["dash_extensions.WebSocket"]
  Browser --> DashCallbacks["Dash callbacks + dcc.Store"]
  Firebase --> FirebaseListener["Dashboard Firebase listener"]
  FirebaseListener --> DashCallbacks
```

ASCII flow:

```text
HTTP/Splunk/Mobile input
  -> FastAPI middleware
  -> endpoint-specific normalization
  -> ML queue or ingest queue
  -> pandas/sklearn + attack_engine
  -> RealtimeState
  -> persistence snapshot
  -> publish_event
  -> Redis Pub/Sub + local broker + Firebase
  -> /ws/alerts
  -> browser WebSocket
  -> Dash callback buffer
  -> live-data-store
  -> charts, tables, counters, maps, toasts
```

## 4. Architecture Problems

### A1. Oversized application modules

`api.py` and `dashboard.py` are each larger than many small services. This creates high coupling and poor change safety:

- `api.py` has 172 functions, 4 classes, and 24 endpoint decorators.
- `dashboard.py` has 123 functions and 36 Dash callbacks.
- Business logic, integration IO, state management, serialization, and observability are interleaved.

Impact: fixes are risky because the same file owns unrelated responsibilities. Test isolation is poor. Production incident triage is hard because there are few subsystem boundaries.

Severity: High.

### A2. Two realtime paths with partial authority

The dashboard can receive updates through WebSocket-derived `live-data-store` and Firebase fallback callbacks. Current source mitigates some duplicate-output races by disabling Firebase polling when WebSocket is open, but the architecture still has two state channels with different freshness, transport semantics, and failure modes.

Impact: state convergence is timing-dependent when WebSocket is unhealthy or flapping.

Severity: Medium-high.

### A3. Workload isolation is improved but incomplete

Current source includes `ML_INFERENCE_QUEUE`, `_INFERENCE_EXECUTOR`, `ARTIFACT_QUEUE`, and `_ARTIFACT_EXECUTOR`. This is a real improvement over prior executor fanout. However:

- expensive external threat intel still affects request latency for attack paths;
- report listing scans/loads file metadata synchronously;
- dashboard callback execution remains tied to Waitress/Dash request workers;
- ingest queue for auth events is single-worker.

Impact: one hot path can still delay unrelated operator workflows.

Severity: High.

### A4. File-backed operational state is a scalability ceiling

The system treats JSON files and report directories as database-equivalent storage. This is acceptable for demos and small installations, but it creates read/write contention, slow list operations, and corruption risk.

Evidence:

- `persistence/realtime_state.json`: 678.83 KB
- `reports/reports_index.json`: 578.18 KB
- generated report files: 7,465 files, 36.94 MB
- `engine_debug.jsonl`: 33.51 MB
- runtime logs include persistence permission failures around `realtime_state.json.tmp`

Severity: Critical for production scale.

## 5. Dashboard Problems

### Current dashboard shape

Dash is server-rendered Python callback architecture. The browser opens `dash_extensions.WebSocket(id="alerts-ws")`, receives messages from `/ws/alerts`, and sends them back to Dash callbacks. `consume_stream()` normalizes and buffers events. `sync_store_from_buffer()` drains on `global-timer` every 500 ms and mutates `live-data-store`. UI callbacks rebuild figures/tables/cards from the store. Firebase fallback callbacks are attached to a 150 ms `firebase-timer` but return `no_update` while WebSocket is open.

### Fresh dashboard validation

`e2e_dashboard_validation.py` was run against a live API and dashboard on 2026-05-16. Result: 20 passed, 5 failed, 80 percent score, verdict FAIL.

Failures:

- single attack counter increased but attack IP was not visible in DOM;
- burst attack counters increased but 0 of 8 injected IPs were visible in DOM;
- post-reconnect attack visibility failed;
- WebSocket component presence check failed;
- multi-tab navigation timed out after 30 seconds.

Passed:

- API and dashboard were reachable;
- WebSocket snapshot was received;
- counters incremented;
- WebSocket stream received `report_ready` and `threat`;
- page stayed non-empty and responsive during a flood;
- API state and WebSocket snapshot counts matched.

Interpretation: backend state and WebSocket transport can work, but dashboard rendering/state visibility is unreliable. This is an operator trust issue: the system can detect and count a threat while failing to make the event visible where the operator expects it.

### Dashboard bottlenecks

- `dashboard.py` has 36 callbacks and several interval drivers: `global-timer` at 500 ms, `firebase-timer` at 150 ms, and `geo-interval` at 1 second.
- Large Python objects are repeatedly converted into pandas DataFrames and Plotly figures.
- `get_threat_map()` and table rendering paths are heavy for repeated updates.
- Logs show dashboard task queue depth rising to 16 during the E2E stress window.
- The dashboard imports and initializes many heavy dependencies before serving its first HTTP response.
- Dashboard startup often races the launcher's 120 second timeout.

### Why loading is heavy

1. Python imports: Dash, Plotly, pandas, numpy, Firebase bridge, SNMP, Waitress, and diagnostic loggers all initialize before serving.
2. Firebase listener startup subscribes to six RTDB paths.
3. Fallback geolocation calls are made at startup.
4. Large layout construction happens in one file with many embedded components.
5. Browser-side Dash assets and callback graph are substantial.

### Dashboard risks

- UI can show stale or incomplete incident visibility.
- Multi-tab usage is not reliable.
- Heavy callbacks can queue behind each other.
- Large stores can grow browser memory and server callback payload sizes.
- The dashboard has no production-grade browser performance budget, bundle budget, or callback latency SLO.

## 6. API Problems

### Fresh API validation

An isolated API runtime was started on port 8000 after the launcher failure. Key results:

| Test | Result | Latency |
|---|---:|---:|
| `/health/live` | 200 OK | 33.9 ms |
| `/health/diag` | 200 OK | 21.9 ms |
| `/metrics/ws` | 200 OK | 15.0 ms |
| malformed `/predict` payload | 400 | 68.8 ms |
| live attack `/predict` with external enrichment | 200 OK | 5,635.1 ms |
| small `/predict_batch` | 200 OK | 561.6 ms |
| `/splunk-alert` brute force payload | 200 OK | 85.4 ms |
| 20 concurrent `/user_login` requests | all OK | 170.2 ms avg, 213.5 ms max |
| `/mobile/alerts` | 200 OK | 44.9 ms |
| `/mobile/logs` | 200 OK | 30.9 ms |
| `/mobile/stats` | 200 OK | 28.9 ms |
| `/mobile/reports` | 200 OK | 13,720.6 ms |

### API bottlenecks

- `/predict` still depends on pandas DataFrame creation, sklearn/XGBoost inference surface, attack rule evaluation, external enrichment, state writes, and publish/report side effects.
- Threat intelligence calls can take many seconds. Recent logs show `fetch_threat_intelligence` at 6.7-17.4 seconds.
- During dashboard E2E stress, multiple `/predict` calls logged at 109-115 seconds.
- `/mobile/reports` is slow because it traverses/report-indexes a large generated report directory and metadata set.
- Middleware logs request bodies for POST diagnostics, increasing IO and sensitive-data exposure risk.
- Most endpoints are unauthenticated and have no rate limiting.

### API stability risks

- External dependency latency leaks into request latency.
- Artifact workers can build a backlog under attack storms.
- Request logs and report generation can amplify disk IO.
- Long request latency can cause client retry storms.
- Health endpoints being fast does not imply ingestion or dashboard freshness is healthy.

## 7. Realtime Problems

### Current realtime state

The WebSocket architecture has improved since earlier audit reports:

- `WS_SNAPSHOT_MAX_*` limits exist.
- `WS_SNAPSHOT_MAX_BYTES` defaults to 950,000 bytes.
- `no_snapshot=1` and launcher probe mode exist.
- Snapshot caching exists with a 3 second TTL.
- WebSocket send timeouts and metrics are tracked.

Fresh API-only realtime validation:

| Scenario | Result |
|---|---|
| Normal snapshot connect | OK, first message 405,405 bytes, 876.9 ms |
| No-snapshot connect | OK, first message 1,035 bytes, 13.0 ms |
| 5 no-snapshot clients | 5/5 connected, 58.9 ms total |
| 15 no-snapshot clients | 15/15 connected, 203.3 ms total |
| Event latency for normal event | matched in 643.9 ms |
| Post-test WS metrics | 23 connections, 23 disconnects, 0 send timeouts, 0 send errors |

### Historical stress evidence

Existing audit summaries show severe pre-fix realtime collapse:

- 9-11 MB snapshots were observed in prior runs.
- `ws-fanout` with 15 clients had 13/15 clients time out during handshake and one snapshot delayed about 169 seconds.
- `predict-batch` flood had API ok rate 5 percent and 2,134 missing WebSocket matches.
- `auth-storm` had API ok 100 percent but WebSocket average latency around 11.3 seconds.

### Current realtime risks

- Normal snapshot is now much smaller but still 405 KB in the fresh run; it can grow as retained data grows unless limits remain strict.
- Dashboard multi-tab still failed even though API no-snapshot fanout succeeded. This points to dashboard load/render pressure, not pure WebSocket transport.
- Redis is optional and local. There is no durable stream, replay cursor, consumer group, or exactly-once/at-least-once delivery contract.
- Local broker queues drop oldest messages when saturated.
- Event ordering across Redis, local broker, Firebase, report updates, and dashboard callbacks is not formally guaranteed.

## 8. Database and Persistence Problems

There is no production database. Persistence is implemented with JSON files, append logs, generated PDF/JSON reports, and Redis Pub/Sub for ephemeral realtime transport.

Key stores:

- `persistence/realtime_state.json`
- `reports/reports_index.json`
- `reports/MedaShield_Incident_*.pdf`
- `reports/MedaShield_Incident_*.json`
- `Final_Project/data/engine_debug.jsonl`
- `dashboard_system.log`, `performance_audit.log`, `errors/*.log`

Problems:

- JSON file writes are not safe for multi-process or crash-heavy workloads.
- Report index reads are slow at current volume.
- No schema migrations exist for state/report metadata evolution.
- No backups, compaction, retention enforcement, or integrity checks exist.
- No query indexes exist because the storage layer is the filesystem.
- Persistence permission failures were observed in logs.

Production database recommendation: introduce PostgreSQL for durable operational entities and Redis Streams or NATS JetStream for event delivery. Keep filesystem PDFs as artifacts, but index them in the database and store metadata transactionally.

## 9. Security Problems

### Critical risks

- API binds to `0.0.0.0` and most ingest endpoints are unauthenticated.
- No rate limiting, WAF, request body size limit, or per-client quota is enforced.
- `api.py` contains hardcoded default third-party API keys for AbuseIPDB and VirusTotal. Values are not repeated here.
- `serviceAccountKey.json` exists in the project root. `.gitignore` lists it, but git was not available in the environment to verify tracking status.
- `.env` exists locally with integration keys. Values were not copied into this report.
- CORS allows credentials and broad methods/headers for local dashboard origins.
- POST middleware logs request payloads to diagnostic files, which can leak credentials, IP addresses, users, or forensic details.
- Firebase verification exists for secure mobile block approval, but not for the majority of ingest/read endpoints.

### Medium risks

- No TLS termination or reverse proxy config exists.
- No structured secret rotation process is documented.
- Generated reports are statically served under `/reports`.
- There is no audit-grade authorization model for operator actions.
- External HTTP calls rely on process-level secrets and ad hoc timeout behavior.

## 10. Performance Problems

Performance degradation comes from multiple compounding factors:

- Cold starts: API model/Firebase import path took 151 seconds in the fresh launcher run; older runs ranged 72-177 seconds. Dashboard startup can exceed 120 seconds.
- ML path: pandas DataFrame construction and model inference are CPU/memory heavy per request.
- Rule path: `attack_engine.py` appends debug lines to `engine_debug.jsonl`, which is now 33.51 MB.
- Enrichment path: AbuseIPDB, VirusTotal, and GeoIP calls can take seconds.
- Report path: PDF generation, report metadata writes, FCM, Splunk, and action publish can backlog.
- Dashboard render path: frequent callbacks rebuild DataFrames, figures, and DOM structures.
- Mobile report list path: `/mobile/reports` took 13.7 seconds fresh.
- Logging path: 97.81 MB of error/runtime logs exist; high-volume logs add IO pressure.

## 11. Scalability Problems

The current system scales vertically only, and only to a modest point:

- API in-memory `RealtimeState` cannot be horizontally scaled without external state.
- WebSocket clients depend on a single API process and Redis/local broker semantics.
- Dashboard is server callback heavy; every session creates server workload.
- Filesystem report scans do not scale to high report counts.
- No load balancer, sticky session strategy, or WebSocket-aware reverse proxy config exists.
- No backpressure policy decides which work is shed first under overload.
- No SLOs exist for detection latency, dashboard freshness, or notification latency.

## 12. DevOps and Infrastructure Problems

- No Dockerfile, Compose, Kubernetes, Terraform, or reverse proxy config was found.
- No CI/CD configuration was found.
- Runtime scripts are Windows-specific and hardcode a local Windows Store Python path.
- Root `venv` is broken (`No pyvenv.cfg file` during earlier parser attempt).
- `Final_Project/venv` points to a stale original-store Python path.
- Git was not available in the shell, blocking normal status/diff verification.
- PyInstaller spec packages only the launcher, not the API/dashboard dependency graph.
- No production logging/monitoring/alerting stack is configured.
- No backup/restore procedure exists for persistence, reports, Firebase, or Redis state.

## 13. Observability and Logging Gaps

What exists:

- `/health/live`, `/health/diag`, `/metrics/ws`
- `performance_audit.log`
- many `errors/*.log` diagnostic files
- dashboard task queue warnings
- runtime launcher logs

What is missing:

- Prometheus metrics endpoint with stable names
- dashboards for latency, queue depth, dropped events, and WebSocket health
- trace IDs across HTTP -> inference -> publish -> dashboard render
- structured integration success/failure counters
- alerting on queue depth, startup time, report latency, WebSocket missing events
- log rotation and retention enforcement
- synthetic canaries for API, dashboard, and realtime freshness

## 14. Root Cause Analysis

### Why the dashboard is slow

The dashboard combines heavy import time, Firebase listener startup, large layout construction, interval-driven callbacks, pandas/Plotly rebuilds, WebSocket buffering, and server-side Dash callback execution. It starts slowly and degrades under multi-tab/render pressure.

### Why loading is heavy

Both services initialize large dependency graphs. API loads model artifacts and Firebase. Dashboard loads Dash/Plotly/pandas/Firebase/SNMP/Waitress and builds a large UI in a single module.

### Why dashboard/API connection is unstable

Launcher readiness has a hard dashboard timeout that can be lower than real dashboard startup time. WebSocket transport is improved, but dashboard DOM convergence still fails after events and reconnects.

### Why some features fail

Fresh E2E proves state counters update while DOM visibility fails. This means data reaches API/WebSocket/state but does not reliably render into the expected operator surface.

### Why requests hang or fail

External enrichment, artifact/report generation, thread/executor queues, and large report scans create long tail latency. Prior runs show request timeouts under bursts.

### Why realtime synchronization fails

Earlier: snapshot amplification and unbounded work queues. Current: dashboard callback/render path and multi-source state convergence remain weak even after WebSocket transport improvements.

### Why memory and CPU grow

In-memory deques, pandas/Plotly objects, large dashboard stores, generated logs, report metadata parsing, and repeated callback work allocate heavily. Prior runs saw API CPU peaks above 700 percent and hundreds of threads.

## 15. File-by-File Critical Issues

| File | Critical issues |
|---|---|
| `api.py` | Oversized service; unauthenticated public ingest; hardcoded third-party key defaults; external IO in request path; file-backed state/report operations; broad responsibilities; diagnostic payload logging; no rate limits |
| `dashboard.py` | Oversized UI module; 36 callbacks; interval pressure; slow startup; DOM visibility failures; multi-tab timeout; large state stores; fallback Firebase logic adds complexity |
| `firebase_realtime_bridge.py` | RTDB bridge is best-effort, not durable; listener thread lifecycle and callback consistency are hard to verify; throttling/dedupe is local-process only |
| `system_launcher.py` | Windows-specific; hardcoded process model; dashboard timeout too close to real startup; readiness is binary but startup can be degraded/slow |
| `Final_Project/pipeline/predict.py` | Per-call pandas DataFrame creation; model loaded at import; batch path still CPU-heavy; no model warmup SLO |
| `Final_Project/pipeline/attack_engine.py` | Per-classification debug append to `engine_debug.jsonl`; performance risk, but not modified per constraint |
| `Final_Project/api/main.py` | Duplicate smaller API surface creates maintenance drift from root `api.py` |
| `Final_Project/utils/logger.py` | Complex custom JSON handlers without centralized retention/rotation policy |
| `requirements.txt` | Mixed lower bounds and pins; not a lockfile; differs from `Final_Project/requirements.txt` |
| Batch scripts | Hardcoded Python path and Windows-only operational model |

## 16. Bottleneck Mapping

```mermaid
flowchart TD
  B1["Cold start"] --> B1a["ML model load"]
  B1 --> B1b["Firebase init"]
  B1 --> B1c["Dashboard imports/layout"]
  B2["/predict attack"] --> B2a["pandas/sklearn"]
  B2 --> B2b["attack_engine debug file append"]
  B2 --> B2c["GeoIP/AbuseIPDB/VirusTotal"]
  B2 --> B2d["state save"]
  B2 --> B2e["report/FCM/Splunk/artifacts"]
  B3["Realtime"] --> B3a["snapshot serialization"]
  B3 --> B3b["Redis/local broker"]
  B3 --> B3c["Dash consume_stream"]
  B3 --> B3d["sync_store_from_buffer"]
  B3 --> B3e["Plotly/table DOM rendering"]
  B4["Mobile reports"] --> B4a["large report index"]
  B4 --> B4b["metadata parse failures"]
  B4 --> B4c["filesystem scan"]
```

Performance heatmap:

| Path | Heat | Evidence |
|---|---:|---|
| Dashboard startup | Critical | launcher timeout at 120 seconds; standalone start needed longer |
| API cold start | Critical | 151 seconds fresh |
| `/mobile/reports` | Critical | 13.7 seconds fresh |
| Attack `/predict` under load | Critical | 109-115 seconds in logs |
| API-only no-snapshot WebSocket | Healthy | 15 clients in 203 ms |
| Normal WebSocket snapshot | Medium | 405 KB, 876.9 ms |
| Dashboard DOM convergence | Critical | E2E visibility failures |
| Report/artifact generation | Medium-high | FCM/report operations and backlog observed |
| File persistence | High | permission failures and large files |

## 17. Dependency and Technology Review

| Technology | Keep/Replace | Assessment |
|---|---|---|
| FastAPI/Uvicorn | Keep | Good API base. Needs auth, rate limits, lifespan modernization, metrics, and queue isolation. |
| Dash/Plotly | Keep short-term | Preserves current UI. Needs callback budget, state compaction, virtualization, and clientside rendering for hot paths. |
| Waitress | Keep short-term | Simple Windows serving. Not ideal for high concurrency or containerized Linux production. |
| Redis Pub/Sub | Upgrade | Useful but not durable. Move critical events to Redis Streams, NATS JetStream, or Kafka. |
| Firebase RTDB | Keep as mobile/live mirror | Not authoritative production event backbone. Use as secondary projection. |
| pandas/sklearn/XGBoost/joblib | Keep model stack | Move inference into bounded service/process, warm model, and reduce per-event DataFrame cost. |
| requests | Keep with wrapper | Needs shared sessions, circuit breakers, retry/backoff policy, and metrics. |
| FPDF/reportlab | Keep for artifacts | Move PDF generation to worker and index metadata in DB. |
| psutil | Keep for launcher diagnostics | Good local process visibility. |
| PyInstaller launcher | Keep for demo packaging | Not sufficient as production deployment story. |
| Windows batch scripts | Replace for production | Keep for local demo; add service manager/container path. |
| File-backed persistence | Replace | Use PostgreSQL plus object/file artifact store. |

## 18. Production Readiness Scores

| Dimension | Score | Justification |
|---|---:|---|
| Production readiness | 35/100 | Works in demo mode; fails startup readiness; lacks auth/rate limits/CI/deploy/observability |
| System stability | 45/100 | API warm state can serve; dashboard and report paths unstable |
| Dashboard health | 40/100 | E2E 80 percent but critical operator visibility failures |
| API health | 55/100 | Health is fast and batch improved, but attack path and reports have severe tail latency |
| Realtime reliability | 60/100 | Transport improved greatly; dashboard convergence remains weak |
| Security | 25/100 | Public unauthenticated ingest, local secrets, hardcoded key defaults, no rate limits |
| Scalability | 30/100 | In-memory/file-backed monolith with no horizontal state model |
| Observability | 45/100 | Many logs and health endpoints, but no production metrics/tracing/alerting |

### Individual score checklist

- Production Readiness Score: 35/100.
- System Stability Score: 45/100.
- Dashboard Health Score: 40/100.
- API Health Score: 55/100.
- Realtime Reliability Score: 60/100.
- Security Score: 25/100.
- Scalability Score: 30/100.

## 19. Production Risks

- The platform can fail to become ready through its official launcher even when individual services can eventually start.
- Detection can occur without reliable dashboard visibility, creating an operator blind spot.
- Public unauthenticated ingest endpoints can be abused for denial of service or false telemetry injection.
- File-backed persistence can lose, corrupt, or slow operational state under concurrent writes and report growth.
- External dependency slowness can turn into API tail latency, retries, and alert delivery delays.
- Generated reports and logs can grow until local disk IO becomes the bottleneck.

## 20. Technical Debt Analysis

- Large procedural modules make safe change difficult and increase regression risk.
- Duplicate API surfaces in root `api.py` and `Final_Project/api/main.py` create contract drift.
- Runtime state, business rules, dashboard projection, and integration side effects are coupled.
- There is no durable event contract, schema versioning policy, or migration strategy for JSON state.
- Test scripts exist, but they are not integrated into CI and they do not define enforceable release gates.

## 21. Dependency Problems

- Root `requirements.txt` uses a mix of pins and lower bounds, while `Final_Project/requirements.txt` pins a much larger notebook-oriented environment.
- Vendored virtual environments are present but not portable; the root environment is broken and the nested environment points to a stale Python location.
- Heavy packages such as pandas, Plotly, XGBoost, Jupyter, and matplotlib increase cold start and packaging complexity.
- Dependency vulnerability scanning and lockfile generation are absent.

## 22. Infrastructure Problems

- No Docker, Compose, Kubernetes, systemd, Windows service, or cloud deployment definition exists.
- No reverse proxy, TLS, load balancing, CDN, or WebSocket proxy configuration exists.
- No CI/CD, release artifact verification, or rollback automation exists.
- No backup, restore, or disaster recovery automation exists for state, reports, logs, or Firebase/Redis data.

## 23. Monitoring and Logging Gaps

- Logs exist, but high-volume diagnostic files are not an observability system.
- There are no metrics for dashboard callback duration, browser memory, event gap count, report index scan time, or threat-intel latency buckets.
- There is no alerting on startup duration, queue depth, WebSocket send failures, dropped broker events, report latency, or auth/rate-limit anomalies.
- There is no trace ID propagated from API ingestion to dashboard rendering.

## 24. Realtime Flow Mapping

Authoritative hot path:

```text
API endpoint -> RealtimeState -> publish_event -> Redis Pub/Sub -> /ws/alerts -> dash_extensions.WebSocket -> consume_stream -> sync_store_from_buffer -> live-data-store -> dashboard callbacks
```

Fallback and side paths:

```text
API endpoint -> publish_event -> LocalEventBroker -> /ws/alerts
API endpoint -> publish_event -> Firebase RTDB -> FirebaseDashboardListener -> firebase_update_* callbacks
Threat event -> ARTIFACT_QUEUE -> report_ready -> publish_event -> WebSocket/dashboard
```

Known congestion points: snapshot build/send, Redis/local queue saturation, dashboard session buffer, `global-timer` drain, table/chart rebuilds, and multi-tab page load.

## 25. Scaling Failure Scenarios

- Multiple API processes would each hold separate `RealtimeState`, causing inconsistent mobile reads and snapshots.
- Multiple dashboard users multiply server callback load and WebSocket/session buffers.
- Redis Pub/Sub cannot replay events after a dashboard reconnect.
- Report directory scans become slower as artifact count grows.
- External API limits from AbuseIPDB, VirusTotal, FCM, Splunk, or Firebase can throttle the whole detection flow.
- Local disk saturation can delay logs, persistence snapshots, and report generation at the same time.

## 26. Hard Testing Results

### Fresh tests, 2026-05-16

Runtime baseline:

- Before launch: only Redis was listening on port 6379.
- Launcher start: API healthy after 151 seconds; WebSocket probe immediate; dashboard timed out at 120 seconds; launcher stopped both services.
- Standalone API: healthy on port 8000.
- Standalone dashboard: later reached HTTP 200 with `MediShield` content.
- Cleanup: API and dashboard stopped; Redis remained listening.

API/realtime:

- Health endpoints passed.
- Malformed `/predict` returned 400.
- Live attack `/predict` passed but took 5.6 seconds and triggered live integration side effects.
- Small `/predict_batch` passed in 561.6 ms.
- Splunk brute-force route passed in 85.4 ms.
- 20 login events all accepted.
- `/mobile/reports` took 13.7 seconds.
- No-snapshot WebSocket fanout passed for 15 clients.
- Event latency matched in 643.9 ms.

Dashboard:

- E2E validation failed with 20 pass, 5 fail.
- Counter/state sync works.
- DOM/operator visibility does not reliably work.
- Multi-tab dashboard load timed out.

Live integration side effects observed:

- FCM sends succeeded in logs.
- PDF report generation occurred.
- Splunk send functions executed.
- OPNsense block function returned quickly, likely no-op when credentials are absent.
- External enrichment calls executed and sometimes took seconds.

## 27. Stress Testing Results

Existing audit runs under `audit/out/*` remain important because they cover higher load than the fresh bounded validation:

- `predict-burst`, 80 events, concurrency 10: API ok 100 percent, WebSocket missing 0, API avg about 4.5 seconds.
- `predict-batch`, 2,200 events, concurrency 40: API ok 5 percent, avg about 59-60 seconds, WebSocket missing 2,134.
- `auth-storm`, 1,200 events, concurrency 60: API ok 100 percent but WebSocket avg latency about 11.3 seconds.
- `ws-fanout`, 15 clients: API ok 0 percent, WebSocket clients largely failed with snapshot delay up to 169 seconds.

Current source has mitigations for some historical failures. The report treats historical results as evidence of the architecture's failure modes and fresh results as evidence of current partial improvement.

## 28. Data Flow Documentation

### Detection flow

```mermaid
sequenceDiagram
  participant Client
  participant API as FastAPI api.py
  participant ML as ML Queue + predict.py
  participant Engine as attack_engine.py
  participant State as RealtimeState
  participant Pub as Redis/Local/Firebase
  participant Dash as Dashboard
  Client->>API: POST /predict or /predict_batch
  API->>ML: enqueue inference
  ML->>Engine: classify_attack
  Engine-->>ML: attack type/reasons/confidence
  ML-->>API: prediction
  API->>State: record_event
  State->>State: debounced JSON persistence
  API->>Pub: publish_event
  Pub->>Dash: WebSocket/Firebase update
  Dash->>Dash: consume_stream -> buffer -> live-data-store -> render
```

### Authentication telemetry flow

```text
Splunk/auth source
  -> /user_login or /login_failure
  -> INGEST_QUEUE
  -> _process_user_login or _process_login_failure
  -> RealtimeState record_login / record_login_failure
  -> publish_event
  -> Redis/local broker/WebSocket
  -> dashboard buffer
  -> login panels and tables
```

### Report flow

```text
Threat event
  -> _enqueue_artifact_job
  -> ARTIFACT_QUEUE
  -> process_alert_artifacts
  -> optional firewall block
  -> Splunk action event
  -> PDF generation
  -> reports_index.json update
  -> FCM notification
  -> report_ready publish_event
  -> dashboard/mobile report views
```

### WebSocket flow

```text
Dashboard browser
  -> /ws/alerts?dash_session=<id>
  -> accept
  -> compact snapshot or no-snapshot snapshot
  -> Redis Pub/Sub stream preferred
  -> local broker fallback
  -> dash_extensions.WebSocket message
  -> consume_stream callback
  -> session event buffer
  -> sync_store_from_buffer on global timer
  -> live-data-store
  -> UI callbacks
```

## 29. Critical Failure Scenarios

1. Cold start outage: API takes minutes, dashboard exceeds launcher timeout, launcher stops both services.
2. Operator blind spot: API counts and WebSocket delivers attacks, but dashboard DOM does not show the source IP.
3. Report list degradation: mobile app requests `/mobile/reports`, which blocks for many seconds as report volume grows.
4. Threat intel brownout: external enrichment slows or times out, inflating `/predict` latency and causing retries.
5. Multi-tab dashboard collapse: multiple dashboard sessions overload server-side callbacks.
6. File persistence race: state snapshot write fails or corrupts during concurrent mutation/shutdown.
7. Unauthenticated ingest abuse: any network peer can post high-rate payloads to detection endpoints.
8. Integration storm: FCM/Splunk/report generation queues grow during an attack flood.

## 30. Infrastructure Weakness Mapping

```mermaid
flowchart LR
  NoCI["No CI/CD"] --> Risk["Manual deployment risk"]
  NoDocker["No container/runtime spec"] --> Drift["Environment drift"]
  HardPython["Hardcoded Python path"] --> Startup["Startup fragility"]
  NoTLS["No TLS/reverse proxy"] --> Exposure["Network exposure"]
  NoSecrets["Local secrets + hardcoded defaults"] --> CredentialRisk["Credential leakage"]
  NoDB["File persistence"] --> DataRisk["Corruption/slow reads"]
  NoMetrics["No metrics stack"] --> BlindOps["Slow incident response"]
  NoRateLimit["No rate limits"] --> Abuse["DoS and cost amplification"]
```

## 31. Complete Production Transformation Plan

### Phase 1: Critical fixes

- Problems addressed: startup false failures, unauthenticated exposure, report latency, dashboard visibility failures, unsafe hardcoded secrets.
- Files/modules: `system_launcher.py`, `api.py`, `dashboard.py`, `.env`/secret handling, report index logic.
- Risk: medium.
- Impact: immediate stability and security gain.
- Complexity: 3-5 days.
- Order:
  1. Increase/configure dashboard startup timeout and expose degraded startup status.
  2. Remove hardcoded third-party API key defaults from source; require env configuration.
  3. Add request body size limits and basic per-IP rate limiting.
  4. Add authentication requirement or shared secret to external ingest endpoints.
  5. Fix dashboard DOM visibility path for new threat events.
  6. Optimize `/mobile/reports` with cached index reads and corruption quarantine.
- Migration: keep endpoints and response schemas unchanged; enforce auth through opt-in staging flag first.
- Rollback: disable auth/rate limiting flags; restore previous timeout values.
- Validation: launcher start, E2E dashboard visibility, `/mobile/reports` under 1 second, auth negative tests.

### Phase 2: Architecture stabilization

- Problems addressed: oversized modules and mixed responsibilities.
- Files/modules: split around API services, dashboard state helpers, integration clients.
- Risk: medium-high.
- Impact: safer changes and clearer ownership.
- Complexity: 1-2 weeks.
- Order:
  1. Extract integration clients for Splunk, FCM, Firebase, threat intel, OPNsense.
  2. Extract report service and realtime state service.
  3. Add explicit internal interfaces while preserving public endpoints.
  4. Add tests around extracted behavior before moving code.
- Migration: strangler extraction with same imports re-exported where needed.
- Rollback: revert extraction module by module.
- Validation: endpoint contract tests, dashboard E2E, static import audit.

### Phase 3: Performance optimization

- Problems addressed: long `/predict`, `/mobile/reports`, startup, DataFrame/rebuild overhead.
- Files/modules: `api.py`, `Final_Project/pipeline/predict.py`, report index service, dashboard chart/table callbacks.
- Risk: medium.
- Impact: lower p95/p99 latency.
- Complexity: 2-3 weeks.
- Order:
  1. Warm model and prebuild feature templates.
  2. Cache and async-refresh report index.
  3. Move external enrichment to post-response worker for non-critical fields.
  4. Add dashboard change detection for map/table/chart rebuilds.
  5. Reduce Firebase fallback interval to 500-1000 ms and only when WebSocket is unhealthy.
- Migration: feature flags for async enrichment and cached reports.
- Rollback: return to synchronous enrichment and direct report scan.
- Validation: p95 `/predict`, p95 `/mobile/reports`, dashboard callback timing.

### Phase 4: Realtime stabilization

- Problems addressed: event loss, multi-tab failures, weak replay semantics.
- Files/modules: WebSocket handler, local broker, Redis transport, dashboard WebSocket callbacks.
- Risk: medium-high.
- Impact: reliable operator updates.
- Complexity: 2-4 weeks.
- Order:
  1. Define compact event schema and version.
  2. Add sequence numbers and last-seen cursors.
  3. Move from Redis Pub/Sub to Redis Streams or NATS JetStream.
  4. Add dashboard reconnect replay.
  5. Add WebSocket freshness indicator and event gap warnings.
- Migration: dual-publish Pub/Sub and stream during rollout.
- Rollback: keep current Pub/Sub path until stream consumers pass.
- Validation: 1/5/15/50 client fanout, reconnect replay, zero missing events within SLA.

### Phase 5: Production infrastructure

- Problems addressed: Windows-only manual runtime, no reverse proxy, no deployment reproducibility.
- Files/modules: new Dockerfile/Compose or service manifests, deployment docs, reverse proxy config.
- Risk: medium.
- Impact: repeatable deployment.
- Complexity: 1-2 weeks.
- Order:
  1. Define Python runtime and lock dependencies.
  2. Containerize API, dashboard, Redis, worker processes.
  3. Add Nginx/Caddy reverse proxy with TLS and WebSocket support.
  4. Add environment-specific config.
- Migration: run containers in staging beside current Windows launcher.
- Rollback: keep batch launcher path for local/demo.
- Validation: clean machine deploy and restart test.

### Phase 6: Security hardening

- Problems addressed: unauthenticated ingest, exposed reports, secrets, abuse risk.
- Files/modules: API middleware, auth verification, secret config, report serving.
- Risk: high if deployed abruptly.
- Impact: production-grade access control.
- Complexity: 2-3 weeks.
- Order:
  1. Centralize auth middleware and operator roles.
  2. Protect ingest endpoints with tokens/mTLS or signed webhooks.
  3. Protect report downloads.
  4. Add rate limits and audit logs.
  5. Rotate all exposed/default credentials.
- Migration: staged enforcement with warn-only logs first.
- Rollback: per-endpoint enforcement flags.
- Validation: positive/negative auth tests, rate-limit tests, secret scanning.

### Phase 7: Observability and monitoring

- Problems addressed: lack of actionable metrics and traces.
- Files/modules: API middleware, queues, WebSocket metrics, dashboard callback timing, integration clients.
- Risk: low-medium.
- Impact: faster diagnosis and capacity planning.
- Complexity: 1-2 weeks.
- Order:
  1. Add Prometheus metrics.
  2. Add per-stage timing: ingest, inference, enrichment, publish, dashboard receive.
  3. Add queue depth and dropped event counters.
  4. Add structured JSON logs and rotation.
  5. Add Grafana dashboards and alerts.
- Migration: additive metrics endpoints.
- Rollback: disable metrics exporter.
- Validation: dashboards show live events and alert thresholds fire.

### Phase 8: Scaling strategy

- Problems addressed: single-process state, file storage, dashboard session scaling.
- Files/modules: persistence layer, event stream, workers, dashboard.
- Risk: high.
- Impact: horizontal scaling.
- Complexity: 1-2 months.
- Order:
  1. Introduce PostgreSQL for operational state.
  2. Move event transport to durable stream.
  3. Split API, worker, dashboard, and report services.
  4. Add load balancer with WebSocket routing strategy.
  5. Add browser-side virtualization for large lists/tables.
- Migration: dual-write state to DB and JSON until verified.
- Rollback: read from JSON fallback during migration window.
- Validation: load test with target concurrency and failover.

### Phase 9: Final production deployment

- Problems addressed: controlled release and operational readiness.
- Files/modules: deployment pipeline, runbooks, monitoring, backup/restore.
- Risk: medium.
- Impact: safe go-live.
- Complexity: 1-2 weeks after prior phases.
- Order:
  1. Freeze API/dashboard contracts.
  2. Run full regression and load suite.
  3. Validate backup/restore and disaster recovery.
  4. Run staged pilot with real operators.
  5. Cut over behind reverse proxy.
- Migration: blue/green or canary deployment.
- Rollback: revert traffic to previous environment and preserve event stream for replay.
- Validation: SLO burn rates, operator acceptance, incident drill.

## 32. Acceptance Criteria Status

- One Markdown report file exists: yes, this file.
- No secrets copied: yes. Secret names and risks are documented; values are omitted.
- Findings tied to evidence: yes, source paths, logs, fresh tests, and prior audit runs are referenced.
- Historical vs current state separated: yes.
- Diagrams included: yes, Mermaid and ASCII.
- Scores justified: yes.
- Plan is incremental and preserves current UI/API behavior: yes.
- `attack_engine.py` not modified: yes.

## 33. Appendix: Current Evidence

Fresh evidence captured on 2026-05-16:

- Launcher start: API healthy after 151 seconds; dashboard timed out at 120 seconds.
- Isolated API health: `/health/live` 33.9 ms, `/health/diag` 21.9 ms, `/metrics/ws` 15.0 ms.
- Attack `/predict`: 5,635.1 ms.
- `/predict_batch` small: 561.6 ms.
- `/mobile/reports`: 13,720.6 ms.
- Normal WebSocket snapshot: 405,405 bytes.
- No-snapshot WebSocket snapshot: 1,035 bytes.
- 15 no-snapshot WebSocket clients: all connected.
- Dashboard E2E: 20 passed, 5 failed.
- Runtime cleanup: API and dashboard stopped; Redis remained listening.

Important prior evidence:

- `audit/reports/00_run_summary.md`
- `audit/reports/01_full_architecture_report.md`
- `audit/reports/03_dashboard_performance_report.md`
- `audit/reports/04_api_bottleneck_report.md`
- `audit/reports/06_websocket_stability_report.md`
- `audit/reports/10_root_cause_analysis_report.md`
- `audit/reports/11_safe_fix_recommendations.md`
- `audit/reports/12_enterprise_improvement_plan.md`

Known fixes already present in current source:

- Compact WebSocket snapshots with byte caps.
- `no_snapshot` probe support.
- Dashboard raw WebSocket dump disabled by default.
- Bounded ML inference queue and dedicated executor.
- Artifact queue and dedicated executor.
- Firebase dashboard listener default app initialization.
- Launcher WebSocket probe variable issue repaired.

Residual highest-priority risks:

1. Dashboard startup/readiness and DOM visibility.
2. API security and rate limiting.
3. `/mobile/reports` latency and report index health.
4. Long-tail `/predict` latency under live enrichment and stress.
5. File-backed persistence and generated artifact volume.
6. Lack of CI/CD, deployment reproducibility, and production observability.
