# 8) Event Loss Analysis

## Definitions used in this audit

From `audit/realtime_audit.py`:
- “Sent” event key = `src_ip` (deterministic per event index)
- A sent event is “delivered” if a WebSocket client receives at least one event whose `alert.src_ip` or `log.src_ip` matches.
- `missing` in summaries is counted per `(client, src_ip)` pair.

## Evidence from benchmarks

See run table: `audit/reports/00_run_summary.md`.

### No-loss case (light load)
Run `20260515_203622` (`predict-burst`, 80 events):
- WS missing 0 / 80 → 0% loss

### High-loss under burst load
Run `20260515_205036` (`predict-burst`, 300 events @ concurrency 30):
- WS missing 225 with only 10 matches
- Interpreted as severe real-time delivery failure during burst conditions

### Mixed flood (historical run)
Run `20260515_193546` (`mixed`, 1200 events @ concurrency 60):
- WS matches 27, missing 1043
- Shows drop / non-delivery when ingestion is highly concurrent and heterogeneous.

### Fanout-induced total loss
Run `20260515_210501` (`ws-fanout`, 15 WS clients, 120 events):
- WS missing 1800 = 120 events * 15 clients → 100% delivery failure across clients
- Most WS clients never completed handshake.

## Why events are “lost” (root causes)

There are multiple “loss” modes:

1) **WS handshake never completes**
- Client never receives snapshot → never subscribes → sees 0 events.
- Triggered by API saturation and snapshot amplification.

2) **Ingestion succeeds, WS delivery delayed beyond observation window**
- Under backlog, events may arrive minutes later.
- Mitigation: increase drain wait during testing (supported by `--drain-wait`).

3) **Per-client broker queue drops**
- Local broker uses bounded asyncio queues and drops when full.
- Under extreme bursts, oldest events may be dropped to admit latest.

4) **Dashboard-side “loss” (not visible to WS collectors)**
- Even if WS receives, Dash callbacks can lag and render stale state.
- The dashboard also performs per-message disk logging and high-frequency callback ticks.

