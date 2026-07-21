# 7) Memory & CPU Analysis

## Data sources

- `audit/out/*/process_metrics.jsonl` (per-run samples)
- `audit/out/*/summary.json` → `process_peaks`
- API/dash runtime logs:
  - `SentraIQ_SOC/runtime/logs/api_runtime.log`
  - `SentraIQ_SOC/runtime/logs/dashboard_runtime.log`

## Key findings

### 1) CPU spikes under batch load (executor pressure)
Evidence:
- `predict-batch` run `20260515_204305` recorded API CPU peak ~688% and thread peak ~140.

Interpretation:
- Batch mode fans out many executor tasks → CPU scheduling overhead + context switching.
- When threads exceed core count significantly, latency variance increases sharply.

### 2) RSS growth under WS fanout / snapshot amplification
Evidence:
- `ws-fanout` run `20260515_210501` recorded API RSS peak ~435MB.

Interpretation:
- Large snapshot serialization buffers + many concurrent WS connections raise memory pressure.

### 3) Baseline is not cheap
Even at low event counts, `/predict` is expensive due to:
- pandas DataFrame allocation
- sklearn predict_proba
- attack_engine file writes (engine_debug.jsonl)
- publish_event multi-sink fanout

Result:
- Higher “idle” CPU load during steady ingestion compared with a lightweight JSON-only pipeline.

## Risk: “bounded” does not mean “small”

The API uses bounded deques (e.g., `MAX_ALERT_ROWS = 5000`, `MAX_LOG_ROWS = 5000`).
Even bounded retention can produce:
- multi-megabyte WS snapshots
- increased GC pressure and serialization cost
- slower dashboard reconnects

