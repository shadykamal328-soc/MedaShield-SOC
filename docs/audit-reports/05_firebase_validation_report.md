# 5) Firebase Acceleration Validation Report

## Intended design

The Firebase bridge is “additive”:
- API publishes live-state to RTDB (`firebase_realtime_bridge.FirebaseRealtimePublisher`)
- Dashboard subscribes via `FirebaseDashboardListener` and drives faster UI updates on a `firebase-timer` (150ms)

Targeted accelerated components:
- TOTAL / NORMAL / THREATS / INCIDENTS counters
- System Status
- AI Decision gauge
- Live threat map markers
- Live incidents feed
- Blocked IPs panel

## Actual behavior (current build)

### Dashboard listener fails to subscribe (functional break)
Evidence:
- `SentraIQ_SOC/dashboard_system.log` contains repeated errors:
  - “The default Firebase app does not exist. Make sure to initialize the SDK by calling initialize_app().”

Root cause:
- Dashboard runs in a separate process from API, but does not initialize `firebase_admin` itself.
- `firebase_realtime_bridge.initialize_listener()` relies on `firebase_admin._apps` existing, which is false in the dashboard process by default.

Result:
- The Firebase acceleration architecture is **not actually active** on the dashboard.

## Performance + correctness risks if Firebase is enabled/fixed without redesign

### 1) Publish calls are synchronous at the bridge layer
`firebase_realtime_bridge.FirebaseRealtimePublisher._safe_publish()` calls:
- `ref.set(...)`, `ref.update(...)`, `ref.push(...)` directly

Implication:
- If called on a request path (and it is called from `api.py::publish_event()`), RTDB write latency can add directly to ingestion latency.

### 2) Throttle/dedup may hide state transitions
The bridge uses:
- `PublishThrottle` (min interval per path)
- `EventDeduplicator` (sliding window)

Implication:
- Under bursts, RTDB updates may be intentionally skipped to prevent write storms.
- This can cause UI to “jump” rather than reflect intermediate states.

### 3) Dashboard still uses Dash callbacks (no true bypass)
Even with Firebase listener working:
- RTDB updates flow into Dash callbacks that still rebuild UI components.
- `firebase-timer` is set to 150ms and updates several heavy components.

Implication:
- Firebase does not eliminate Dash callback bottlenecks; it only changes data source.

### 4) Duplicate-output race conditions
Firebase callbacks use `allow_duplicate=True` on outputs that are also updated from WebSocket/store-driven callbacks.

Implication:
- Two sources can compete; whichever finishes last wins.
- Under load this creates desynchronization potential (counters/maps/feeds diverge).

## Verdict

- **As shipped, Firebase acceleration does not work** (dashboard listener never initializes Firebase).
- If enabled, it introduces new timing hazards (throttle/dedup + duplicate outputs) and can add latency to the ingestion path.

