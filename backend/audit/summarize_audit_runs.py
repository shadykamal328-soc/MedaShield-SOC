"""
Summarize audit/out/*/summary.json runs into a single Markdown table.

Non-destructive: reads only. Intended for forensic reporting.
"""

from __future__ import annotations

import glob
import json
import os
from typing import Any, Dict, List, Tuple


def _safe_float(value: Any) -> float:
    try:
        return float(value)
    except Exception:
        return 0.0


def _safe_int(value: Any) -> int:
    try:
        return int(value)
    except Exception:
        return 0


def _load_json(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    return payload if isinstance(payload, dict) else {}


def _count_ws_connected(clients: Dict[str, Any]) -> int:
    count = 0
    for meta in (clients or {}).values():
        if isinstance(meta, dict) and meta.get("connected_at") is not None:
            count += 1
    return count


def _max_snapshot_bytes(clients: Dict[str, Any]) -> int:
    best = 0
    for meta in (clients or {}).values():
        if not isinstance(meta, dict):
            continue
        size = meta.get("snapshot_size_bytes")
        if isinstance(size, int) and size > best:
            best = size
    return best


def _max_snapshot_delay_s(clients: Dict[str, Any]) -> float:
    best = 0.0
    for meta in (clients or {}).values():
        if not isinstance(meta, dict):
            continue
        c = meta.get("connected_at")
        s = meta.get("snapshot_received_at")
        if isinstance(c, (int, float)) and isinstance(s, (int, float)) and s >= c:
            best = max(best, float(s - c))
    return best


def _fmt_ms(value: Any) -> str:
    v = _safe_float(value)
    return f"{v:.0f}ms" if v else "-"


def _fmt_pct(value: Any) -> str:
    v = _safe_float(value) * 100.0
    return f"{v:.1f}%" if v else "0.0%"


def main() -> int:
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    out_dir = os.path.join(base_dir, "audit", "out")
    report_dir = os.path.join(base_dir, "audit", "reports")
    os.makedirs(report_dir, exist_ok=True)
    report_path = os.path.join(report_dir, "00_run_summary.md")

    summary_paths = sorted(glob.glob(os.path.join(out_dir, "*", "summary.json")))
    runs: List[Tuple[str, str, Dict[str, Any]]] = []
    for p in summary_paths:
        folder = os.path.basename(os.path.dirname(p))
        data = _load_json(p)
        started = str(data.get("started_at_utc") or "")
        runs.append((started, folder, data))
    runs.sort(key=lambda r: r[0])

    lines: List[str] = []
    lines.append("# Audit Run Summary\n")
    lines.append("This table is generated from `audit/out/*/summary.json`.\n")
    lines.append(
        "| Run | Scenario | Events | Concurrency | WS Clients | WS Ready Wait | API ok | API avg/p95/max | WS matches/missing | WS avg/p95/max | WS snapshot max | WS snapshot max delay | CPU% peak (api) | RSS peak (api) |"
    )
    lines.append(
        "|---:|---|---:|---:|---:|---:|---:|---|---|---|---:|---:|---:|---:|"
    )

    for started, folder, data in runs:
        scenario = str(data.get("scenario") or "")
        events = _safe_int(data.get("events_requested"))
        concurrency = _safe_int(data.get("concurrency"))
        ws_clients = _safe_int(data.get("ws_clients"))
        ws_ready_wait_s = _safe_float(data.get("ws_ready_wait_s"))

        api = data.get("api") if isinstance(data.get("api"), dict) else {}
        api_ok = _safe_float(api.get("ok_rate"))
        api_lat = api.get("latency_ms") if isinstance(api.get("latency_ms"), dict) else {}

        ws = data.get("websocket") if isinstance(data.get("websocket"), dict) else {}
        ws_lat = ws.get("latency_ms") if isinstance(ws.get("latency_ms"), dict) else {}
        ws_matches = _safe_int(ws_lat.get("matches"))
        ws_missing = _safe_int(ws_lat.get("missing"))

        ws_clients_meta = ws.get("clients") if isinstance(ws.get("clients"), dict) else {}
        snapshot_max = _max_snapshot_bytes(ws_clients_meta)
        snapshot_delay_max = _max_snapshot_delay_s(ws_clients_meta)

        peaks = data.get("process_peaks") if isinstance(data.get("process_peaks"), dict) else {}
        api_peaks = peaks.get("api") if isinstance(peaks.get("api"), dict) else {}
        api_cpu_peak = _safe_float(api_peaks.get("cpu_percent_peak"))
        api_rss_mb_peak = _safe_float(api_peaks.get("rss_mb_peak"))

        lines.append(
            "| {run} | {scenario} | {events} | {conc} | {wsc} | {wswait:.1f}s | {apiok} | {apiavg}/{apip95}/{apimax} | {wsm}/{wsmiss} | {wsavg}/{wsp95}/{wsmax} | {snap} | {snapd:.1f}s | {cpu:.1f} | {rss:.1f} |".format(
                run=folder,
                scenario=scenario,
                events=events,
                conc=concurrency,
                wsc=ws_clients,
                wswait=ws_ready_wait_s,
                apiok=_fmt_pct(api_ok),
                apiavg=_fmt_ms(api_lat.get("avg")),
                apip95=_fmt_ms(api_lat.get("p95")),
                apimax=_fmt_ms(api_lat.get("max")),
                wsm=ws_matches,
                wsmiss=ws_missing,
                wsavg=_fmt_ms(ws_lat.get("avg")),
                wsp95=_fmt_ms(ws_lat.get("p95")),
                wsmax=_fmt_ms(ws_lat.get("max")),
                snap=snapshot_max,
                snapd=snapshot_delay_max,
                cpu=api_cpu_peak,
                rss=api_rss_mb_peak,
            )
        )

    lines.append("\n## Notes\n")
    lines.append("- WS `missing` is counted per `(client, src_ip)`; for fanout tests multiply accordingly.\n")
    lines.append("- For detailed metrics, see each run folder under `audit/out/`.\n")

    with open(report_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines).strip() + "\n")

    print(f"[audit] wrote -> {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

