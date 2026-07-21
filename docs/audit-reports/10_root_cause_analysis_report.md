# 10) Root Cause Analysis Report (Evidence-Based)

This section answers “WHY” for the key symptoms observed in production-like behavior.

## A) Dashboard misses attacks / missing incidents

### Root cause A1: WS connectivity is not stable under load (handshake delays + timeouts)
Evidence:
- `ws-fanout` run `20260515_210501` (15 WS clients):
  - 13/15 clients timed out during opening handshake
  - one client needed ~169s to receive snapshot after connect

Why it happens:
- `/ws/alerts` sends a **multi-megabyte snapshot** to every client on connect.
- Under concurrent ingestion, the event loop spends time on sync work and snapshot send, delaying new WS accepts.

Severity:
- Critical. If the dashboard cannot connect reliably, it cannot receive attacks at all.

### Root cause A2: Snapshot amplification delays time-to-first-live-update
Evidence:
- Snapshot sizes recorded by the harness are ~9–11MB.

Why it happens:
- Snapshot includes all retained alerts/logs/splunk alerts/blocked IPs/logins, bounded but large.

Severity:
- High. Causes “blackout window” after dashboard reload/reconnect.

### Root cause A3: Dashboard buffer can drop events during bursts
Evidence:
- `dashboard.py` session buffer uses `WS_BUFFER_MAX` and drops oldest when full (logs “[WS] Session buffer full; dropped oldest event”).

Why it happens:
- WS delivery can exceed the drain rate or callback processing rate.
- When buffer max is reached, events are truncated.

Severity:
- Medium to high depending on burst rate and session uptime.

## B) Mobile notifications arrive before dashboard updates

### Root cause B1: Alert artifacts include FCM send, dashboard UI depends on WS + Dash callbacks
Why it happens:
- Threat path schedules `process_alert_artifacts()` which sends FCM.
- Dashboard update requires:
  1) WS event delivery
  2) `consume_stream()` callback execution
  3) `sync_store_from_buffer()` drain on next tick
  4) UI callbacks and browser rendering

If any of those steps lag (common under burst load), push notifications can precede UI state changes.

Severity:
- High (operator trust issue).

### Root cause B2: Auth ingestion is queued (INGEST_QUEUE)
Evidence:
- `auth-storm` run `20260515_210219`:
  - API ok 100% but WS latency ~11s avg

Why it happens:
- `/user_login` enqueues work to a single ingest worker; publishing happens later.
- UI depends on publish → WS; thus UI updates lag even though API returned.

Severity:
- Medium (telemetry lag, not threat loss).

## C) Counters lag / maps & panels desync

### Root cause C1: Multiple update sources can target same outputs (WS vs Firebase)
Why it happens:
- Dashboard defines Firebase callbacks with `allow_duplicate=True` to outputs that are also updated via store-driven callbacks.
- Under load, callback completion order is non-deterministic → last writer wins.

Severity:
- Medium to high (state coherence).

### Root cause C2: Firebase acceleration is not active (listener init failure)
Evidence:
- `dashboard_system.log` shows Firebase listener subscription failures (no default app).

Why it happens:
- Firebase Admin SDK isn’t initialized in dashboard process.

Severity:
- High: “acceleration” architecture provides no benefit; UI remains dependent on WS/Dash path.

## D) Logs disappear / inconsistent log views

Potential root causes (multiple):
1) Retention windows (`deque(maxlen=...)`) overwrite older events under sustained load.
2) Session buffer truncation (`WS_BUFFER_MAX`) drops oldest under bursts.
3) WS connection instability causes gaps for a session.

Severity:
- Medium (investigation accuracy risk).

## E) Startup sometimes fails / system reports ready but UI is stale

### Root cause E1: Launcher WS readiness probe is broken
Evidence:
- `system_launcher.py` logs “name 'start' is not defined” and skips WS validation.

Why it happens:
- Bug in `wait_for_websocket` implementation.

Severity:
- High: false-positive readiness.

### Root cause E2: Long cold start (ML + imports)
Evidence:
- Multiple restarts during audit required ~110–120s to reach API health.

Severity:
- Medium (operational delay, but predictable once known).

