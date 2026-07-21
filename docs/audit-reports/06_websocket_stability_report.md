# 6) WebSocket Stability Report

## WS design in the API

`api.py` exposes:
- `@app.websocket("/ws/alerts")`

Connection sequence:
1) Accept socket
2) Send **full snapshot**:
   - `{"event_type":"snapshot", **realtime_state.snapshot()}`
3) Start streaming events:
   - Prefer Redis Pub/Sub (`redis_async_client`) if enabled
   - Else local broker fallback (`local_event_broker`)

## Measured WS behaviors

### Snapshot size is multi-megabytes and grows with retained history
Evidence (from audit summaries, `websocket.clients.*.snapshot_size_bytes`):
- ~9.1MB (predict-burst baseline)
- ~10.9MB (auth storm)

Impact:
- New dashboard sessions must wait for:
  - WS handshake scheduling
  - snapshot serialization
  - snapshot transmission
  - snapshot parse client-side

This directly increases time-to-first-live-update after reload or reconnect.

### Handshake delays under load
Evidence:
- `auth-storm` run recorded WS readiness wait ~25s before load start.
- Under WS fanout, most clients timed out during opening handshake.

### Fanout fragility (multiple WS clients can destabilize system)
Run: `20260515_210501` (scenario `ws-fanout`, 15 WS clients)
- WS clients:
  - 13/15 timed out during handshake
  - One client took ~169s to receive snapshot after connect
- API requests during this period all timed out (0% ok rate)

Interpretation:
- Snapshot amplification + event loop contention makes multi-client scenarios unstable.

## Root causes (WS-layer)

1) **Snapshot amplification**
- Every client receives the entire retained history on connect.
- Scaling cost is O(snapshot_size * number_of_clients).

2) **Event loop coupling**
- Snapshot serialization and send occur in the WS handler.
- Under concurrent ingestion, WS accept/send is delayed behind other work.

3) **Backpressure & downstream lag**
- Even when WS is connected, the UI can lag due to dashboard callback workload (see dashboard report).

## Safety recommendations (no schema breaks)

- Send a minimal snapshot (stats + recent N events) and allow “history paging” via HTTP if needed.
- Make snapshot size configurable (env var) with a safe default (e.g., 200 alerts/logs, not 5000).
- Ensure WS health is validated during startup (fix launcher WS probe bug).

