# Audit Run Summary

This table is generated from `audit/out/*/summary.json`.

| Run | Scenario | Events | Concurrency | WS Clients | WS Ready Wait | API ok | API avg/p95/max | WS matches/missing | WS avg/p95/max | WS snapshot max | WS snapshot max delay | CPU% peak (api) | RSS peak (api) |
|---:|---|---:|---:|---:|---:|---:|---|---|---|---:|---:|---:|---:|
| 20260515_193546 | mixed | 1200 | 60 | 1 | 0.0s | 12.8% | 2518ms/3424ms/5322ms | 27/1043 | 30849ms/40300ms/40338ms | 0 | 0.0s | 0.0 | 0.0 |
| 20260515_194018 | predict-burst | 500 | 20 | 1 | 0.0s | 0.0% | 12087ms/12168ms/12236ms | 0/500 | -/-/- | 0 | 0.0s | 0.0 | 0.0 |
| 20260515_194828 | predict-burst | 120 | 10 | 1 | 0.0s | 0.0% | 8072ms/8103ms/8106ms | 30/90 | 57112ms/65174ms/65175ms | 0 | 0.0s | 0.0 | 0.0 |
| 20260515_201628 | mixed | 300 | 40 | 1 | 0.0s | 16.5% | 5102ms/5335ms/5351ms | 0/261 | -/-/- | 0 | 0.0s | 0.0 | 0.0 |
| 20260515_203622 | predict-burst | 80 | 10 | 1 | 0.0s | 100.0% | 4474ms/4842ms/4852ms | 80/0 | 61ms/109ms/113ms | 9163624 | 0.5s | 100.1 | 282.3 |
| 20260515_204305 | predict-batch | 2200 | 40 | 1 | 0.0s | 5.0% | 58952ms/60208ms/60216ms | 1/2134 | 39397ms/39397ms/39397ms | 9148854 | 0.5s | 688.7 | 299.9 |
| 20260515_204629 | predict-batch | 1200 | 10 | 1 | 0.0s | 0.0% | 120520ms/120548ms/120548ms | 0/1131 | -/-/- | 9565789 | 0.9s | 224.1 | 365.6 |
| 20260515_205036 | predict-burst | 300 | 30 | 1 | 74.9s | 0.0% | 20101ms/20303ms/20393ms | 10/225 | 30644ms/123468ms/123468ms | 10052469 | 0.9s | 215.0 | 388.5 |
| 20260515_210219 | auth-storm | 1200 | 60 | 1 | 25.0s | 100.0% | 1579ms/2082ms/2482ms | 1200/0 | 11325ms/15957ms/16964ms | 10925693 | 0.6s | 208.9 | 293.8 |
| 20260515_210501 | ws-fanout | 120 | 10 | 15 | 180.0s | 0.0% | 20047ms/20077ms/20084ms | 0/1800 | -/-/- | 10929138 | 169.4s | 455.1 | 435.2 |

## Notes

- WS `missing` is counted per `(client, src_ip)`; for fanout tests multiply accordingly.

- For detailed metrics, see each run folder under `audit/out/`.
