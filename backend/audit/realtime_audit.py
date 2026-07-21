"""
MedaShield / SentraIQ SOC - Non-destructive real-time audit harness
===================================================================
Purpose
-------
This script performs stress + trace testing against the running SOC backend
WITHOUT modifying production code, API schemas, or dashboard visuals.

It is designed to answer, with numbers:
- API latency (avg/p95/p99)
- WebSocket delivery latency (T0 -> WS receive)
- Event loss / mismatch (% sent vs % observed)
- Process CPU/RAM peaks for API + Dashboard
- (Optional) dashboard receive timing via websocket_raw_dump.log (T5 proxy)

Safety defaults
--------------
- Uses ONLY private RFC1918 source IPs by default (avoids external GeoIP / TI calls).
- Does NOT interact with Firebase unless explicitly enabled (see flags).
- Does NOT call OPNsense or Splunk unless you explicitly choose those endpoints.

Usage (examples)
---------------
  python audit/realtime_audit.py --scenario mixed --events 1200 --concurrency 60
  python audit/realtime_audit.py --scenario predict-burst --events 1500
  python audit/realtime_audit.py --scenario ws-fanout --ws-clients 25 --events 800

Outputs
-------
Writes a timestamped folder under audit/out/* containing:
- summary.json
- api_latencies_ms.csv
- ws_latencies_ms.csv
- process_metrics.jsonl
- (if available) dashboard_ws_receive_latencies_ms.csv
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import datetime as _dt
import json
import os
import random
import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, Iterable, List, Optional, Tuple

import psutil
import requests
import websockets


def _utc_now() -> _dt.datetime:
    return _dt.datetime.now(tz=_dt.timezone.utc)


def _iso_utc_now() -> str:
    return _utc_now().isoformat().replace("+00:00", "Z")


def _safe_mkdir(path: str) -> None:
    os.makedirs(path, exist_ok=True)


def _p95(values: List[float]) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = int(round(0.95 * (len(s) - 1)))
    return float(s[k])


def _p99(values: List[float]) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = int(round(0.99 * (len(s) - 1)))
    return float(s[k])


def _private_ip_for_index(index: int) -> str:
    # Deterministic, unique across up to 65534 events.
    # 10.1.X.Y where X in [0..255], Y in [1..254]
    x = (index // 254) % 256
    y = (index % 254) + 1
    return f"10.1.{x}.{y}"


def _now_local_readable() -> str:
    # Keep human readable timestamps for payload compatibility.
    return _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


@dataclasses.dataclass(frozen=True)
class SentEvent:
    src_ip: str
    endpoint: str
    expected_event_types: Tuple[str, ...]
    sent_ts: float  # time.time()


@dataclasses.dataclass
class ObservedEvent:
    src_ip: str
    event_type: str
    recv_ts: float  # time.time()


class WsCollector:
    """
    Collects WebSocket events and matches them to sent src_ip markers.

    Matching strategy: src_ip is the stable correlation key across API -> WS.
    """

    def __init__(self, ws_url: str, client_name: str, open_timeout: float = 60.0):
        self.ws_url = ws_url
        self.client_name = client_name
        self.open_timeout = open_timeout
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()

        self._lock = threading.Lock()
        self.connected_at: Optional[float] = None
        self.snapshot_received_at: Optional[float] = None
        self.snapshot_size_bytes: Optional[int] = None
        self.connect_errors: List[str] = []

        self.observed: List[ObservedEvent] = []

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name=f"ws-{self.client_name}", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=10)

    def snapshot(self) -> List[ObservedEvent]:
        with self._lock:
            return list(self.observed)

    def _run(self) -> None:
        try:
            asyncio_run(_ws_loop(self))
        except Exception as exc:
            with self._lock:
                self.connect_errors.append(str(exc))


async def _ws_loop(collector: WsCollector) -> None:
    # Note: open_timeout includes handshake; increase to survive API congestion.
    async with websockets.connect(
        collector.ws_url,
        open_timeout=collector.open_timeout,
        close_timeout=2,
        ping_interval=None,
        max_size=None,
    ) as ws:
        with collector._lock:
            collector.connected_at = time.time()
        # First message is usually a large snapshot; record it but don't parse it (it can be multi-MB).
        try:
            first = await ws.recv()
            with collector._lock:
                collector.snapshot_received_at = time.time()
                if isinstance(first, (bytes, bytearray)):
                    collector.snapshot_size_bytes = int(len(first))
                elif isinstance(first, str):
                    collector.snapshot_size_bytes = int(len(first.encode("utf-8", errors="ignore")))
                else:
                    collector.snapshot_size_bytes = None
        except Exception:
            return
        while not collector._stop.is_set():
            try:
                msg = await ws.recv()
            except Exception:
                break
            recv_ts = time.time()
            try:
                payload = json.loads(msg) if isinstance(msg, str) else json.loads(msg.decode("utf-8"))
            except Exception:
                continue
            if not isinstance(payload, dict):
                continue

            event_type = str(payload.get("event_type", "") or "").strip().lower()
            if not event_type:
                continue

            # Prefer nested alert/log objects (authoritative src_ip for threat/normal events)
            src_ip = ""
            if isinstance(payload.get("alert"), dict):
                src_ip = str(payload["alert"].get("src_ip", "") or "").strip()
            if not src_ip and isinstance(payload.get("log"), dict):
                src_ip = str(payload["log"].get("src_ip", "") or "").strip()
            if not src_ip:
                src_ip = str(payload.get("src_ip", "") or payload.get("Source_IP", "") or "").strip()
            if not src_ip and isinstance(payload.get("data"), dict):
                src_ip = str(payload["data"].get("src_ip", "") or "").strip()

            if not src_ip:
                continue

            with collector._lock:
                collector.observed.append(ObservedEvent(src_ip=src_ip, event_type=event_type, recv_ts=recv_ts))


def asyncio_run(coro):
    # Avoid importing asyncio at module import time in case this file is used as a library.
    import asyncio

    try:
        return asyncio.run(coro)
    except RuntimeError:
        # In case we ever run inside an existing loop (rare on Windows CLI), use a new loop.
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close()


class ProcessMonitor:
    def __init__(self, pid: int, name: str):
        self.pid = int(pid)
        self.name = name
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._records: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    def start(self, interval_s: float = 0.5) -> None:
        self._thread = threading.Thread(target=self._run, args=(interval_s,), daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=10)

    def records(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._records)

    def _run(self, interval_s: float) -> None:
        try:
            proc = psutil.Process(self.pid)
        except Exception:
            return
        # Prime cpu_percent baseline
        try:
            proc.cpu_percent(interval=None)
        except Exception:
            pass

        while not self._stop.is_set():
            ts = time.time()
            rec: Dict[str, Any] = {"ts": ts, "pid": self.pid, "name": self.name}
            try:
                rec["rss_bytes"] = int(proc.memory_info().rss)
            except Exception:
                rec["rss_bytes"] = None
            try:
                rec["cpu_percent"] = float(proc.cpu_percent(interval=None))
            except Exception:
                rec["cpu_percent"] = None
            try:
                rec["num_threads"] = int(proc.num_threads())
            except Exception:
                rec["num_threads"] = None
            with self._lock:
                self._records.append(rec)
            time.sleep(max(0.05, float(interval_s)))


def _read_pid_file(path: str) -> Optional[int]:
    try:
        raw = open(path, "r", encoding="ascii").read().strip()
        return int(raw) if raw else None
    except Exception:
        return None


def _post_json(url: str, payload: Any, timeout_s: float) -> Tuple[bool, float, Optional[int], str]:
    """
    Returns: (ok, latency_ms, status_code, error)
    """
    start = time.time()
    try:
        resp = requests.post(url, json=payload, timeout=timeout_s)
        latency_ms = (time.time() - start) * 1000.0
        return bool(resp.ok), latency_ms, resp.status_code, ""
    except Exception as exc:
        latency_ms = (time.time() - start) * 1000.0
        return False, latency_ms, None, str(exc)


def _choose_scenario_mix(scenario: str) -> List[Tuple[str, float]]:
    # Returns list of (endpoint_key, weight)
    if scenario == "predict-burst":
        return [("predict", 1.0)]
    if scenario == "splunk-storm":
        return [("splunk-alert", 1.0)]
    if scenario == "auth-storm":
        return [("user_login", 0.55), ("login_failure", 0.45)]
    if scenario == "predict-batch":
        return [("predict_batch", 1.0)]
    # Default mixed
    return [
        ("predict", 0.55),
        ("predict_batch", 0.15),
        ("splunk-alert", 0.15),
        ("user_login", 0.10),
        ("login_failure", 0.05),
    ]


def _weighted_choice(items: List[Tuple[str, float]], rnd: random.Random) -> str:
    total = sum(w for _, w in items)
    pick = rnd.random() * total
    cur = 0.0
    for key, weight in items:
        cur += weight
        if pick <= cur:
            return key
    return items[-1][0]


def _build_predict_event(src_ip: str, *, attack: bool) -> Dict[str, Any]:
    # Minimal payload to exercise pipeline + rule engine.
    if attack:
        return {
            "src_ip": src_ip,
            "dest_ip": "10.0.0.5",
            "proto": "TCP",
            "src_port": 45000,
            "dest_port": 80,
            "pkts_per_sec": 2400.0,  # >= SYN Flood threshold
            "avg_pkt_size": 60.0,
            "tcp_syn": 1,
            "tcp_ack": 1,
            "tcp_rst": 1,
            "tcp_fin": 0,
            "tcp_psh": 0,
            "is_realtime_rule": 1,
        }
    return {
        "src_ip": src_ip,
        "dest_ip": "10.0.0.5",
        "proto": "TCP",
        "src_port": 45001,
        "dest_port": 443,
        "pkts_per_sec": 12.0,
        "avg_pkt_size": 512.0,
        "tcp_syn": 0,
        "tcp_ack": 1,
        "tcp_rst": 0,
        "tcp_fin": 0,
        "tcp_psh": 0,
        "is_realtime_rule": 0,
    }


def _build_predict_batch_payload(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return events


def _build_splunk_alert_payload(src_ip: str) -> Dict[str, Any]:
    # Force brute-force path in /splunk-alert without external enrichment.
    return {
        "result": {
            "_time": _iso_utc_now(),
            "Alert_Type": "Brute Force Detected",
            "target_user": "admin",
            "src_ip": src_ip,
            "dst_ip": "10.0.0.22",
            "Target_System": "srv-auth-01",
            "Failed_Logins": 7,
            "Successful_Logins": 0,
            "host": "splunk-forwarder-01",
            "source": "splunk",
        }
    }


def _build_user_login_payload(src_ip: str) -> Dict[str, Any]:
    return {
        "result": {
            "last_seen": _iso_utc_now(),
            "Target_System": "srv-app-01",
            "target_user": "analyst",
            "src_ip": src_ip,
            "source": "splunk",
        }
    }


def _build_login_failure_payload(src_ip: str) -> Dict[str, Any]:
    return {
        "result": {
            "_time": _iso_utc_now(),
            "host": "srv-auth-01",
            "user": "admin",
            "src_ip": src_ip,
            "Failed_Logins": 3,
            "source": "splunk",
        }
    }


def _try_read_file_tail_since_offset(path: str, offset: int, max_bytes: int = 15_000_000) -> str:
    try:
        with open(path, "rb") as handle:
            handle.seek(offset)
            data = handle.read(max_bytes)
        return data.decode("utf-8", errors="replace")
    except Exception:
        return ""


def _file_size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except Exception:
        return 0


def _parse_dashboard_ws_raw_dump(raw_text: str) -> Dict[str, float]:
    """
    Parse dashboard websocket raw dump lines:
      "[YYYY-MM-DD HH:MM:SS.mmmmmm] RAW MESSAGE RECEIVED: <json...>"
    Returns a mapping: src_ip -> first_receive_ts_epoch_seconds
    """
    results: Dict[str, float] = {}
    for line in raw_text.splitlines():
        if "RAW MESSAGE RECEIVED:" not in line:
            continue
        try:
            # Example prefix: "[2026-05-15 22:19:10.123456] RAW MESSAGE RECEIVED: {...}"
            prefix, rest = line.split("RAW MESSAGE RECEIVED:", 1)
            ts_text = prefix.strip().lstrip("[").rstrip("]").strip()
            # Best-effort parse (local time). We treat it as naive local and convert to epoch via time.mktime.
            # This is good enough for intra-host delta timing.
            dt = _dt.datetime.fromisoformat(ts_text)
            epoch = dt.timestamp()
            payload_text = rest.strip()
            # The payload may be truncated; attempt to locate src_ip substring.
            # Primary patterns: "src_ip": "10.1.0.1"
            marker = '"src_ip"'
            if marker not in payload_text:
                continue
            after = payload_text.split(marker, 1)[1]
            if ":" not in after:
                continue
            after = after.split(":", 1)[1]
            # Find quoted value
            q1 = after.find('"')
            if q1 < 0:
                continue
            q2 = after.find('"', q1 + 1)
            if q2 < 0:
                continue
            src_ip = after[q1 + 1 : q2].strip()
            if src_ip and src_ip not in results:
                results[src_ip] = epoch
        except Exception:
            continue
    return results


def _write_csv(path: str, header: List[str], rows: Iterable[Iterable[Any]]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        for row in rows:
            writer.writerow(list(row))


def main() -> int:
    parser = argparse.ArgumentParser(description="Non-destructive MedaShield SOC realtime audit harness")
    parser.add_argument("--api-base", default="http://127.0.0.1:8000", help="FastAPI base URL")
    parser.add_argument(
        "--ws-url",
        default="ws://127.0.0.1:8000/ws/alerts?dash_session=audit-harness",
        help="WebSocket URL",
    )
    parser.add_argument(
        "--scenario",
        default="mixed",
        choices=["mixed", "predict-burst", "predict-batch", "splunk-storm", "auth-storm", "ws-fanout"],
    )
    parser.add_argument(
        "--fanout-load",
        default="predict-burst",
        choices=["mixed", "predict-burst", "predict-batch", "splunk-storm", "auth-storm"],
        help="When --scenario ws-fanout, which HTTP load mix to generate",
    )
    parser.add_argument("--events", type=int, default=1200)
    parser.add_argument("--concurrency", type=int, default=60)
    parser.add_argument("--ws-clients", type=int, default=1, help="Number of parallel WS collectors (ws-fanout)")
    parser.add_argument("--attack-rate", type=float, default=0.55, help="Fraction of predict events forced to attack-ish")
    parser.add_argument("--request-timeout", type=float, default=3.0, help="HTTP request timeout seconds")
    parser.add_argument("--batch-size", type=int, default=40, help="predict_batch request batch size")
    parser.add_argument("--ws-open-timeout", type=float, default=60.0, help="WebSocket opening handshake timeout seconds")
    parser.add_argument("--ws-ready-timeout", type=float, default=90.0, help="Max seconds to wait for WS snapshot before sending load")
    parser.add_argument("--drain-wait", type=float, default=6.0, help="Seconds to wait after sending load for pipelines to drain before collecting results")
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--out-dir", default="", help="Output directory (default: audit/out/<timestamp>)")
    parser.add_argument("--dashboard-log-base", default="", help="SentraIQ_SOC directory (auto if empty)")
    args = parser.parse_args()

    base_dir = args.dashboard_log_base or os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    out_root = args.out_dir or os.path.join(base_dir, "audit", "out", _utc_now().strftime("%Y%m%d_%H%M%S"))
    _safe_mkdir(out_root)

    # Track appended dashboard logs (optional signals for T5)
    dashboard_ws_dump = os.path.join(base_dir, "errors", "websocket_raw_dump.log")
    dashboard_system_log = os.path.join(base_dir, "dashboard_system.log")
    ws_dump_offset = _file_size(dashboard_ws_dump)
    dashboard_log_offset = _file_size(dashboard_system_log)

    api_pid = _read_pid_file(os.path.join(base_dir, "runtime", "pids", "api.pid"))
    dash_pid = _read_pid_file(os.path.join(base_dir, "runtime", "pids", "dashboard.pid"))

    monitors: List[ProcessMonitor] = []
    if api_pid:
        monitors.append(ProcessMonitor(api_pid, "api"))
    if dash_pid:
        monitors.append(ProcessMonitor(dash_pid, "dashboard"))
    for mon in monitors:
        mon.start(interval_s=0.5)

    rnd = random.Random(args.seed)
    mix = _choose_scenario_mix(args.scenario if args.scenario != "ws-fanout" else str(args.fanout_load))

    # WS collectors (fanout scenario uses multiple)
    ws_collectors: List[WsCollector] = []
    ws_client_count = args.ws_clients if args.scenario == "ws-fanout" else 1
    for idx in range(max(1, int(ws_client_count))):
        c = WsCollector(args.ws_url, client_name=f"c{idx+1}", open_timeout=float(args.ws_open_timeout))
        c.start()
        ws_collectors.append(c)

    # Wait until collectors have completed handshake + received the initial snapshot.
    # This avoids "missing" events that were simply sent before the WS client was ready.
    ws_wait_start = time.time()
    while (time.time() - ws_wait_start) < float(args.ws_ready_timeout):
        ready = True
        for c in ws_collectors:
            with c._lock:
                if c.connected_at is None or c.snapshot_received_at is None:
                    ready = False
                    break
        if ready:
            break
        time.sleep(0.1)
    ws_ready_wait_s = time.time() - ws_wait_start

    sent_events: List[SentEvent] = []
    api_latency_rows: List[Tuple[str, str, float, str]] = []
    errors: List[str] = []

    api_base = str(args.api_base).rstrip("/")
    url_predict = f"{api_base}/predict"
    url_predict_batch = f"{api_base}/predict_batch"
    url_splunk = f"{api_base}/splunk-alert"
    url_user_login = f"{api_base}/user_login"
    url_login_failure = f"{api_base}/login_failure"

    def _submit_one(index: int) -> Tuple[str, str, bool, float, Optional[int], str]:
        # Returns: (src_ip, endpoint_key, ok, latency_ms, status_code, err)
        src_ip = _private_ip_for_index(index)
        endpoint_key = _weighted_choice(mix, rnd)

        if endpoint_key == "predict":
            is_attack = rnd.random() < float(args.attack_rate)
            payload = {"result": _build_predict_event(src_ip, attack=is_attack)}
            ok, latency_ms, status_code, err = _post_json(url_predict, payload, timeout_s=float(args.request_timeout))
            expected = ("threat",) if is_attack else ("normal",)
            sent_events.append(SentEvent(src_ip=src_ip, endpoint="predict", expected_event_types=expected, sent_ts=time.time()))
            return src_ip, "predict", ok, latency_ms, status_code, err

        if endpoint_key == "predict_batch":
            # Batch handling is done in the outer loop for efficiency.
            return src_ip, "predict_batch", True, 0.0, 200, ""

        if endpoint_key == "splunk-alert":
            payload = _build_splunk_alert_payload(src_ip)
            ok, latency_ms, status_code, err = _post_json(url_splunk, payload, timeout_s=float(args.request_timeout))
            sent_events.append(SentEvent(src_ip=src_ip, endpoint="splunk-alert", expected_event_types=("threat",), sent_ts=time.time()))
            return src_ip, "splunk-alert", ok, latency_ms, status_code, err

        if endpoint_key == "user_login":
            payload = _build_user_login_payload(src_ip)
            ok, latency_ms, status_code, err = _post_json(url_user_login, payload, timeout_s=float(args.request_timeout))
            sent_events.append(SentEvent(src_ip=src_ip, endpoint="user_login", expected_event_types=("user_login",), sent_ts=time.time()))
            return src_ip, "user_login", ok, latency_ms, status_code, err

        if endpoint_key == "login_failure":
            payload = _build_login_failure_payload(src_ip)
            ok, latency_ms, status_code, err = _post_json(url_login_failure, payload, timeout_s=float(args.request_timeout))
            sent_events.append(SentEvent(src_ip=src_ip, endpoint="login_failure", expected_event_types=("login_failure",), sent_ts=time.time()))
            return src_ip, "login_failure", ok, latency_ms, status_code, err

        return src_ip, endpoint_key, False, 0.0, None, "unknown endpoint key"

    # Fire events; if predict_batch is in mix, we bundle those into explicit batch requests.
    batch_size = max(1, int(args.batch_size))
    planned_batch_events: List[Dict[str, Any]] = []
    planned_batch_src_ips: List[str] = []

    def _flush_batch() -> None:
        if not planned_batch_events:
            return
        payload = _build_predict_batch_payload(planned_batch_events)
        ok, latency_ms, status_code, err = _post_json(url_predict_batch, payload, timeout_s=float(args.request_timeout))
        # Record per-request latency row (no per-item HTTP latencies)
        api_latency_rows.append(("predict_batch", "BATCH", latency_ms, "" if ok else (err or f"status={status_code}")))
        now_ts = time.time()
        for src_ip in planned_batch_src_ips:
            # batch contains mixed normal/attack-ish; expected type will be unknown. We accept either.
            sent_events.append(
                SentEvent(
                    src_ip=src_ip,
                    endpoint="predict_batch",
                    expected_event_types=("threat", "normal"),
                    sent_ts=now_ts,
                )
            )
        planned_batch_events.clear()
        planned_batch_src_ips.clear()

    start_wall = time.time()
    futures = []
    with ThreadPoolExecutor(max_workers=max(1, int(args.concurrency))) as pool:
        for i in range(int(args.events)):
            # If this index selects predict_batch, build the batch list instead of submitting a thread call.
            endpoint_key = _weighted_choice(mix, rnd)
            src_ip = _private_ip_for_index(i)
            if endpoint_key == "predict_batch":
                # Alternate between attack-ish and normal-ish within the batch.
                is_attack = (i % 2) == 0
                planned_batch_events.append(_build_predict_event(src_ip, attack=is_attack))
                planned_batch_src_ips.append(src_ip)
                if len(planned_batch_events) >= batch_size:
                    futures.append(pool.submit(_flush_batch))
                continue

            # Non-batch endpoints are sent concurrently
            futures.append(pool.submit(_submit_one, i))

        # Flush any remainder batches
        futures.append(pool.submit(_flush_batch))

        for fut in as_completed(futures):
            try:
                result = fut.result()
            except Exception as exc:
                errors.append(str(exc))
                continue
            # _flush_batch returns None; _submit_one returns tuple
            if result is None:
                continue
            src_ip, endpoint_key, ok, latency_ms, status_code, err = result
            api_latency_rows.append((endpoint_key, src_ip, latency_ms, "" if ok else (err or f"status={status_code}")))

    send_duration_s = max(0.001, time.time() - start_wall)

    # Let async pipelines drain (ML worker, dashboard tick, background tasks).
    time.sleep(max(0.0, float(args.drain_wait)))

    for c in ws_collectors:
        c.stop()
    for mon in monitors:
        mon.stop()

    # Collect WS observations
    ws_observed_by_client: Dict[str, List[ObservedEvent]] = {}
    for c in ws_collectors:
        ws_observed_by_client[c.client_name] = c.snapshot()

    # Compute WS latencies per sent src_ip (per client)
    sent_index: Dict[str, SentEvent] = {}
    for ev in sent_events:
        if ev.src_ip not in sent_index:
            sent_index[ev.src_ip] = ev

    ws_latency_rows: List[Tuple[str, str, str, float]] = []  # client, src_ip, event_type, latency_ms
    ws_missed_rows: List[Tuple[str, str, str]] = []  # client, src_ip, expected_types

    for client_name, observations in ws_observed_by_client.items():
        first_seen: Dict[str, ObservedEvent] = {}
        for obs in observations:
            if obs.src_ip in first_seen:
                continue
            first_seen[obs.src_ip] = obs

        for src_ip, sent_ev in sent_index.items():
            obs = first_seen.get(src_ip)
            if obs is None:
                ws_missed_rows.append((client_name, src_ip, "|".join(sent_ev.expected_event_types)))
                continue
            latency_ms = (obs.recv_ts - sent_ev.sent_ts) * 1000.0
            ws_latency_rows.append((client_name, src_ip, obs.event_type, latency_ms))

    # Optional: parse dashboard receive log (T5 proxy)
    ws_dump_text = _try_read_file_tail_since_offset(dashboard_ws_dump, ws_dump_offset)
    dash_first_receive = _parse_dashboard_ws_raw_dump(ws_dump_text) if ws_dump_text else {}
    dashboard_receive_latency_rows: List[Tuple[str, float]] = []
    for src_ip, sent_ev in sent_index.items():
        recv_epoch = dash_first_receive.get(src_ip)
        if recv_epoch is None:
            continue
        dashboard_receive_latency_rows.append((src_ip, (recv_epoch - sent_ev.sent_ts) * 1000.0))

    # Process metrics
    process_rows: List[Dict[str, Any]] = []
    for mon in monitors:
        process_rows.extend(mon.records())

    # Summaries
    api_latencies_ms = [row[2] for row in api_latency_rows if isinstance(row[2], (int, float)) and row[2] > 0]
    ws_latencies_ms = [row[3] for row in ws_latency_rows if row[3] >= 0]
    dash_recv_lat_ms = [row[1] for row in dashboard_receive_latency_rows if row[1] >= 0]

    def _peak(metric_key: str, *, proc_name: str) -> float:
        values = [r.get(metric_key) for r in process_rows if r.get("name") == proc_name]
        values = [v for v in values if isinstance(v, (int, float))]
        return float(max(values)) if values else 0.0

    ws_client_meta: Dict[str, Any] = {}
    for c in ws_collectors:
        with c._lock:
            ws_client_meta[c.client_name] = {
                "connected_at": c.connected_at,
                "snapshot_received_at": c.snapshot_received_at,
                "snapshot_size_bytes": c.snapshot_size_bytes,
                "connect_errors_sample": c.connect_errors[:3],
            }

    summary = {
        "started_at_utc": _iso_utc_now(),
        "scenario": args.scenario,
        "events_requested": int(args.events),
        "concurrency": int(args.concurrency),
        "ws_clients": int(ws_client_count),
        "ws_ready_wait_s": ws_ready_wait_s,
        "send_duration_s": send_duration_s,
        "api": {
            "requests": len(api_latency_rows),
            "ok_rate": float(sum(1 for r in api_latency_rows if not r[3]) / max(1, len(api_latency_rows))),
            "latency_ms": {
                "avg": float(statistics.mean(api_latencies_ms)) if api_latencies_ms else 0.0,
                "p95": _p95(api_latencies_ms),
                "p99": _p99(api_latencies_ms),
                "max": float(max(api_latencies_ms)) if api_latencies_ms else 0.0,
            },
        },
        "websocket": {
            "observed_events_total": {k: len(v) for k, v in ws_observed_by_client.items()},
            "clients": ws_client_meta,
            "latency_ms": {
                "matches": len(ws_latencies_ms),
                "avg": float(statistics.mean(ws_latencies_ms)) if ws_latencies_ms else 0.0,
                "p95": _p95(ws_latencies_ms),
                "p99": _p99(ws_latencies_ms),
                "max": float(max(ws_latencies_ms)) if ws_latencies_ms else 0.0,
                "missing": len(ws_missed_rows),
            },
        },
        "dashboard_ws_receive": {
            "available": bool(dash_first_receive),
            "matches": len(dash_recv_lat_ms),
            "latency_ms": {
                "avg": float(statistics.mean(dash_recv_lat_ms)) if dash_recv_lat_ms else 0.0,
                "p95": _p95(dash_recv_lat_ms),
                "p99": _p99(dash_recv_lat_ms),
                "max": float(max(dash_recv_lat_ms)) if dash_recv_lat_ms else 0.0,
            },
        },
        "process_peaks": {
            "api": {
                "rss_mb_peak": round(_peak("rss_bytes", proc_name="api") / (1024 * 1024), 2),
                "cpu_percent_peak": round(_peak("cpu_percent", proc_name="api"), 2),
                "threads_peak": int(round(_peak("num_threads", proc_name="api"))) if _peak("num_threads", proc_name="api") else 0,
            },
            "dashboard": {
                "rss_mb_peak": round(_peak("rss_bytes", proc_name="dashboard") / (1024 * 1024), 2),
                "cpu_percent_peak": round(_peak("cpu_percent", proc_name="dashboard"), 2),
                "threads_peak": int(round(_peak("num_threads", proc_name="dashboard"))) if _peak("num_threads", proc_name="dashboard") else 0,
            },
        },
        "notes": {
            "dashboard_ws_dump_path": dashboard_ws_dump,
            "dashboard_system_log_path": dashboard_system_log,
            "api_pid": api_pid,
            "dashboard_pid": dash_pid,
            "errors": errors[:25],
        },
    }

    # Write outputs
    with open(os.path.join(out_root, "summary.json"), "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)

    _write_csv(
        os.path.join(out_root, "api_latencies_ms.csv"),
        ["endpoint", "src_ip_or_batch", "latency_ms", "error"],
        api_latency_rows,
    )
    _write_csv(
        os.path.join(out_root, "ws_latencies_ms.csv"),
        ["client", "src_ip", "event_type", "latency_ms"],
        ws_latency_rows,
    )
    _write_csv(
        os.path.join(out_root, "ws_missing.csv"),
        ["client", "src_ip", "expected_event_types"],
        ws_missed_rows,
    )
    with open(os.path.join(out_root, "process_metrics.jsonl"), "w", encoding="utf-8") as handle:
        for row in process_rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")

    if dashboard_receive_latency_rows:
        _write_csv(
            os.path.join(out_root, "dashboard_ws_receive_latencies_ms.csv"),
            ["src_ip", "latency_ms"],
            dashboard_receive_latency_rows,
        )

    print(f"[audit] wrote results -> {out_root}")
    print(json.dumps(summary["api"]["latency_ms"], indent=2))
    print(json.dumps(summary["websocket"]["latency_ms"], indent=2))
    if summary["dashboard_ws_receive"]["available"]:
        print(json.dumps(summary["dashboard_ws_receive"]["latency_ms"], indent=2))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
