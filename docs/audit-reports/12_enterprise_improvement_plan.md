# 12) Enterprise-Grade Improvement Plan + Final Verdict

## Final verdict (brutally honest)

### Is this architecture truly real-time?
Not reliably.
- Under light load, WS delivery latency can be ~tens of milliseconds.
- Under burst load, the system exhibits **seconds-to-minutes lag**, WS handshake failures, and event loss.

### Biggest weaknesses
1) **WebSocket snapshot amplification** (multi-MB per client; fanout collapses)
2) **Concurrency model collapse in batch paths** (`/predict_batch` executor fanout)
3) **Queued ingestion without SLA awareness** (`INGEST_QUEUE` serializes auth events)
4) **Dashboard callback + logging congestion** (interval storms + per-message disk writes)
5) **Firebase acceleration is not working as shipped** (listener not initialized)

### Main bottleneck
The combined effect of:
- expensive per-event inference + rule evaluation (pandas + sklearn + attack_engine)
- synchronous publish fanout and unbounded executor usage

### Most dangerous failure point
**WebSocket connect/reconnect path**:
- A dashboard reload can enter a prolonged blackout window due to snapshot + handshake delays.
- Multi-client scenarios can push the platform into global timeouts.

### What must be redesigned in the future
- Snapshot strategy and streaming architecture (compact state stream vs full history dump).
- Background work isolation (reports/FCM/Splunk must not compete with realtime delivery).
- Batch ingestion model (bounded workers + backpressure).

### What can safely stay as-is
- Visual UI layout (with callback scheduling changes only).
- Existing endpoint schemas (with internal decoupling behind them).
- Core detection logic (ML model + attack_engine), assuming performance guardrails are added around it.

### What is production-ready today?
- Basic single-client demo workloads with low event rates.

### What is still fragile?
- Any bursty workload, multi-dashboard sessions, or high-frequency polling/updates.

## Short-term (days)

1) Fix launcher WS readiness probe (stop reporting false “ready”).
2) Cap WS snapshot size and make it configurable.
3) Remove `/predict_batch` prefetch bug and bound executor fanout.
4) Disable or gate dashboard WS raw-dump logging by default.
5) Either fix Firebase listener init properly or disable the firebase-timer callbacks until RTDB subscription is working.

## Mid-term (weeks)

1) Introduce bounded internal queues for:
   - inference
   - publish fanout
   - report generation
2) Separate thread pools/executors:
   - inference executor
   - I/O executor (Splunk, Firebase, FCM)
3) Add hard metrics:
   - per-stage timings (T0–T6)
   - queue depths
   - dropped event counters
   - WS connect success rate and snapshot size

## Long-term (months)

1) Adopt a durable event stream backbone (Kafka/NATS/Redis Streams).
2) Move artifacts (PDF/notifications) into dedicated worker services with retry/backoff.
3) Convert dashboard updates to:
   - compact state replication (counters + last N)
   - optional history paging via APIs
4) Add enterprise reliability controls:
   - circuit breakers for external dependencies
   - admission control / rate limiting
   - load shedding strategy for UI vs persistence vs notifications

