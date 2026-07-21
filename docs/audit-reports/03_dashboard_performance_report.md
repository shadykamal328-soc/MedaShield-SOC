# 3) Dashboard Performance Report

## Dashboard ingestion model (what actually drives UI updates)

Dashboard data does **not** magically update server-side; it depends on the browser:
- Browser opens WS connection via `dash_extensions.WebSocket` (`id="alerts-ws"`).
- Incoming messages trigger server callback `consume_stream(...)`.
- Buffered events are drained into `live-data-store` by `sync_store_from_buffer(...)` on `global-timer` (500ms).

## Primary performance hotspots (code-level)

### 1) Per-message file I/O in `consume_stream()`
`consume_stream()` appends **every raw WS message** to:
- `SentraIQ_SOC/errors/websocket_raw_dump.log`

Impact:
- Under bursts, this becomes high-frequency disk writes from the Dash server callback worker.
- This increases callback duration and can indirectly cause missed UI updates (callback congestion).

### 2) High-frequency intervals + callback congestion
Intervals in `dashboard.py`:
- `global-timer`: 500ms (drains WS buffer + updates state)
- `firebase-timer`: 150ms (updates multiple UI panels)
- `geo-interval`: 1000ms (geolocation)

Impact:
- Dash runs callbacks as HTTP requests; too many interval-driven callbacks can:
  - Queue up server-side
  - Increase CPU
  - Delay more important callbacks (like WS drains)

### 3) DataFrame rebuild / figure rebuild on fast ticks
Multiple callbacks create pandas DataFrames and rebuild Plotly figures frequently.
Examples:
- `firebase_update_map()` creates a DataFrame and calls `get_threat_map()` on every 150ms tick when markers exist.

Impact:
- Figure rebuilds trigger browser-side layout/paint and can freeze under frequent updates.

### 4) Duplicate callback outputs (hidden race potential)
The “Firebase acceleration” callbacks use `allow_duplicate=True` on outputs that are also updated via the WS path.

Impact:
- If both sources run close together, last-writer wins, causing:
  - Flicker / inconsistent counters
  - Non-deterministic convergence under bursts

## Firebase acceleration (dashboard-side) is currently non-functional

Evidence (from `SentraIQ_SOC/dashboard_system.log`):
- Repeated subscription failures:
  - “The default Firebase app does not exist. Make sure to initialize the SDK by calling initialize_app().”

Impact:
- The dashboard does *not* receive RTDB accelerated state.
- All “acceleration” callbacks become either:
  - no-ops (no_update), or
  - redundant/duplicative if RTDB were later fixed without redesign.

## Why UI freezes / counters lag / components desync (dashboard-side)

The dashboard’s update loop is sensitive to:
1) WS snapshot size (multi-megabytes) on connect/reconnect
2) Per-message disk writes (raw dump)
3) Interval callback overload (especially 150ms + heavy figure rebuilds)
4) Duplicate outputs (race) if Firebase is enabled in the future

## Safe dashboard-side mitigations (no UI redesign)

These are *behavioral* mitigations that preserve visuals/layout:
- Gate diagnostic raw-dump logging behind an environment flag (default OFF).
- Add “change detection” so map/feeds only rebuild when the underlying data changed.
- Increase `firebase-timer` from 150ms to a safer cadence (e.g., 500–1000ms) or only tick while page is visible.
- Consolidate duplicate-output sources: pick ONE authoritative update source per component (WS *or* Firebase) and feed everything else through a single store.

All recommendations are enumerated with tradeoffs in `11_safe_fix_recommendations.md`.

