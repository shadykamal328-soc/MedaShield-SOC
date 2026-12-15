from __future__ import annotations

import asyncio
import base64
import csv
import hashlib
import hmac
import html
import json
import math
import os
import shutil
import statistics
import subprocess
import time
import zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

import requests
import websockets
from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
from playwright.sync_api import sync_playwright


CLONE_DIR = Path(__file__).resolve().parents[1]
WORKSPACE = CLONE_DIR.parent
BACKEND_DIR = WORKSPACE / "_extracted_backup"
REPORTS_DIR = BACKEND_DIR / "reports"
DATASET_PATH = BACKEND_DIR / "Final_Project" / "data" / "dataset.csv"

BASE_URL = os.getenv("SENTRAIQ_AUDIT_BASE_URL", "http://127.0.0.1:8080").rstrip("/")
WS_URL = os.getenv("SENTRAIQ_AUDIT_WS_URL", "ws://127.0.0.1:8080/ws/alerts")
AUTH_SECRET = os.environ["AUTH_SECRET"]

RUN_ID = datetime.now().strftime("%Y%m%d_%H%M%S")
OUT_DIR = WORKSPACE / "audit_outputs" / f"react_stack_runtime_audit_{RUN_ID}"
SCREENSHOT_DIR = OUT_DIR / "screenshots"
PDF_DIR = OUT_DIR / "pdfs"
RAW_DIR = OUT_DIR / "raw"


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def ensure_dirs() -> None:
    for path in (OUT_DIR, SCREENSHOT_DIR, PDF_DIR, RAW_DIR):
        path.mkdir(parents=True, exist_ok=True)


def run_command(command: list[str], cwd: Path | None = None, timeout: int = 30) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            command,
            cwd=str(cwd) if cwd else None,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        return {
            "command": command,
            "returncode": proc.returncode,
            "duration_ms": round((time.perf_counter() - started) * 1000, 2),
            "stdout": proc.stdout,
            "stderr": proc.stderr,
        }
    except Exception as exc:
        return {
            "command": command,
            "returncode": -1,
            "duration_ms": round((time.perf_counter() - started) * 1000, 2),
            "stdout": "",
            "stderr": repr(exc),
        }


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = math.ceil((pct / 100.0) * len(ordered)) - 1
    return round(ordered[max(0, min(index, len(ordered) - 1))], 2)


def summarize_timings(records: list[dict[str, Any]]) -> dict[str, Any]:
    timings = [float(item["elapsed_ms"]) for item in records if item.get("ok")]
    statuses = Counter(str(item.get("status_code")) for item in records)
    return {
        "count": len(records),
        "success_count": sum(1 for item in records if item.get("ok")),
        "error_count": sum(1 for item in records if not item.get("ok")),
        "status_codes": dict(statuses),
        "min_ms": round(min(timings), 2) if timings else 0.0,
        "avg_ms": round(statistics.mean(timings), 2) if timings else 0.0,
        "median_ms": round(statistics.median(timings), 2) if timings else 0.0,
        "p95_ms": percentile(timings, 95),
        "max_ms": round(max(timings), 2) if timings else 0.0,
    }


def http_request(
    method: str,
    path: str,
    *,
    json_body: Any | None = None,
    timeout: float = 20.0,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    client = session or requests
    url = path if path.startswith("http") else f"{BASE_URL}{path}"
    started = time.perf_counter()
    try:
        response = client.request(method, url, json=json_body, timeout=timeout)
        elapsed = (time.perf_counter() - started) * 1000
        content_type = response.headers.get("content-type", "")
        parsed: Any
        if "application/json" in content_type:
            parsed = response.json()
        else:
            parsed = response.text[:1200]
        return {
            "method": method,
            "path": path,
            "status_code": response.status_code,
            "elapsed_ms": round(elapsed, 2),
            "ok": response.ok,
            "bytes": len(response.content),
            "content_type": content_type,
            "json": parsed if isinstance(parsed, (dict, list)) else None,
            "text_sample": parsed if isinstance(parsed, str) else "",
        }
    except Exception as exc:
        return {
            "method": method,
            "path": path,
            "status_code": 0,
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
            "ok": False,
            "bytes": 0,
            "content_type": "",
            "json": None,
            "text_sample": "",
            "error": repr(exc),
        }


def benchmark_get_endpoints() -> dict[str, Any]:
    endpoints = [
        ("health_live", "/health/live", 60),
        ("health_diag", "/health/diag", 30),
        ("ws_metrics", "/metrics/ws", 40),
        ("mobile_stats", "/mobile/stats", 20),
        ("history_alerts_100", "/history/alerts?limit=100", 15),
        ("history_logs_100", "/history/logs?limit=100", 15),
        ("mobile_reports", "/mobile/reports", 10),
        ("network_devices_proxy", "/api/backend/network/devices", 10),
        ("login_page", "/login", 10),
    ]
    output: dict[str, Any] = {}
    for name, path, count in endpoints:
        records = [http_request("GET", path, timeout=20) for _ in range(count)]
        output[name] = {
            "path": path,
            "summary": summarize_timings(records),
            "samples": records[:5],
        }
    return output


def base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def session_token(username: str = "admin_sentra", role: str = "admin", expires_in: int = 900) -> str:
    payload = {
        "username": username,
        "role": role,
        "displayName": "System Admin",
        "exp": int(time.time()) + expires_in,
    }
    encoded_payload = base64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signature = base64url(
        hmac.new(AUTH_SECRET.encode("utf-8"), encoded_payload.encode("utf-8"), hashlib.sha256).digest()
    )
    return f"{encoded_payload}.{signature}"


async def websocket_probe() -> dict[str, Any]:
    token = session_token()
    valid_url = f"{WS_URL}?dash_session=audit-valid&client=audit-script&token={token}"
    no_token_url = f"{WS_URL}?dash_session=audit-no-token&client=audit-script"
    bad_token_url = f"{WS_URL}?dash_session=audit-bad-token&client=audit-script&token=bad.token"

    async def rejected(url: str) -> bool:
        try:
            async with websockets.connect(url, open_timeout=4) as ws:
                try:
                    await asyncio.wait_for(ws.recv(), timeout=1.5)
                    return False
                except Exception:
                    return True
        except Exception:
            return True

    started = time.perf_counter()
    first_payload: dict[str, Any] | None = None
    first_bytes = 0
    first_message_ms = 0.0
    valid_ok = False
    try:
        async with websockets.connect(valid_url, open_timeout=5, max_size=8_000_000) as ws:
            raw = await asyncio.wait_for(ws.recv(), timeout=8)
            first_message_ms = round((time.perf_counter() - started) * 1000, 2)
            first_bytes = len(raw.encode("utf-8") if isinstance(raw, str) else raw)
            first_payload = json.loads(raw)
            valid_ok = True
    except Exception as exc:
        first_payload = {"error": repr(exc)}

    return {
        "ws_url": WS_URL,
        "auth_required_expected": True,
        "no_token_rejected": await rejected(no_token_url),
        "bad_token_rejected": await rejected(bad_token_url),
        "valid_connection_ok": valid_ok,
        "first_message_ms": first_message_ms,
        "first_message_bytes": first_bytes,
        "first_message_keys": sorted(first_payload.keys()) if isinstance(first_payload, dict) else [],
        "first_message_event": first_payload.get("event") if isinstance(first_payload, dict) else None,
    }


async def websocket_fanout_probe(events: list[dict[str, Any]]) -> dict[str, Any]:
    token = session_token()
    client_count = 5
    received: dict[int, list[dict[str, Any]]] = {idx: [] for idx in range(client_count)}
    connected = 0

    async def listener(idx: int) -> None:
        nonlocal connected
        url = f"{WS_URL}?dash_session=audit-fanout-{idx}&client=audit-script&token={token}"
        try:
            async with websockets.connect(url, open_timeout=5, max_size=8_000_000) as ws:
                connected += 1
                deadline = time.perf_counter() + 7.0
                while time.perf_counter() < deadline:
                    try:
                        raw = await asyncio.wait_for(ws.recv(), timeout=1.0)
                        payload = json.loads(raw)
                        received[idx].append(payload)
                    except asyncio.TimeoutError:
                        continue
                    except Exception:
                        break
        except Exception as exc:
            received[idx].append({"error": repr(exc)})

    tasks = [asyncio.create_task(listener(idx)) for idx in range(client_count)]
    await asyncio.sleep(1.0)
    publish_started = time.perf_counter()
    publish_response = await asyncio.to_thread(
        http_request,
        "POST",
        "/predict_batch",
        json_body=events[:10],
        timeout=30,
    )
    await asyncio.gather(*tasks, return_exceptions=True)
    published_events = len(publish_response.get("json") or []) if isinstance(publish_response.get("json"), list) else 0

    per_client_counts = {idx: len(messages) for idx, messages in received.items()}
    clients_with_stream_after_snapshot = 0
    for messages in received.values():
        non_snapshot = [m for m in messages if m.get("event") not in {"snapshot", "snapshot_minimal"}]
        if non_snapshot:
            clients_with_stream_after_snapshot += 1

    return {
        "clients_requested": client_count,
        "clients_connected": connected,
        "publish_elapsed_ms": round((time.perf_counter() - publish_started) * 1000, 2),
        "publish_status_code": publish_response.get("status_code"),
        "published_events_returned": published_events,
        "messages_per_client": per_client_counts,
        "clients_with_stream_after_snapshot": clients_with_stream_after_snapshot,
        "fanout_delivery_ratio": round(clients_with_stream_after_snapshot / client_count, 3),
    }


def load_labeled_samples(per_class: int = 30) -> list[dict[str, Any]]:
    by_label: dict[str, list[dict[str, Any]]] = {"0": [], "1": []}
    with DATASET_PATH.open(newline="", encoding="utf-8", errors="replace") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            label = str(row.get("label", "")).strip()
            if label not in by_label or len(by_label[label]) >= per_class:
                continue
            event = {k: v for k, v in row.items() if k not in {"label"}}
            idx = len(by_label[label]) + 1
            if label == "1":
                event["src_ip"] = f"198.51.100.{200 + (idx % 40)}"
                event["dest_ip"] = "10.10.6.3"
            else:
                event["src_ip"] = f"10.10.6.{1 + (idx % 8)}"
                event["dest_ip"] = "10.10.6.4"
            event["_expected_status"] = "Attack" if label == "1" else "Normal"
            by_label[label].append(event)
            if all(len(items) >= per_class for items in by_label.values()):
                break
    samples = []
    for idx in range(per_class):
        for label in ("0", "1"):
            if idx < len(by_label[label]):
                samples.append(by_label[label][idx])
    return samples


def prediction_accuracy(samples: list[dict[str, Any]]) -> dict[str, Any]:
    payload = [{k: v for k, v in row.items() if k != "_expected_status"} for row in samples]
    started = time.perf_counter()
    response = http_request("POST", "/predict_batch", json_body=payload, timeout=90)
    elapsed = round((time.perf_counter() - started) * 1000, 2)
    results = response.get("json") if isinstance(response.get("json"), list) else []

    def normalize_status(value: Any) -> str:
        token = str(value or "Unknown").strip().lower()
        if token == "attack":
            return "Attack"
        if token in {"normal", "suppressed"}:
            return "Normal"
        return token.title()

    pairs = []
    for expected, result in zip(samples, results):
        raw_predicted = str(result.get("status", "Unknown"))
        predicted = normalize_status(raw_predicted)
        pairs.append(
            {
                "expected": expected["_expected_status"],
                "predicted": predicted,
                "raw_predicted": raw_predicted,
                "attack_type": result.get("attack_type"),
                "accuracy_field": result.get("accuracy"),
                "src_ip": expected.get("src_ip"),
            }
        )

    tp = sum(1 for row in pairs if row["expected"] == "Attack" and row["predicted"] == "Attack")
    tn = sum(1 for row in pairs if row["expected"] == "Normal" and row["predicted"] == "Normal")
    fp = sum(1 for row in pairs if row["expected"] == "Normal" and row["predicted"] == "Attack")
    fn = sum(1 for row in pairs if row["expected"] == "Attack" and row["predicted"] != "Attack")
    total = len(pairs)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    return {
        "sample_count": len(samples),
        "api_status_code": response.get("status_code"),
        "api_elapsed_ms": elapsed,
        "per_event_ms": round(elapsed / max(1, len(samples)), 2),
        "accuracy": round((tp + tn) / total, 4) if total else 0.0,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "confusion_matrix": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
        "predicted_status_counts": dict(Counter(row["predicted"] for row in pairs)),
        "expected_status_counts": dict(Counter(row["expected"] for row in pairs)),
        "mismatches": [row for row in pairs if row["expected"] != row["predicted"]][:25],
        "sample_predictions": pairs[:15],
    }


def single_predict_latency(samples: list[dict[str, Any]]) -> dict[str, Any]:
    chosen = samples[:12]
    records = []
    for sample in chosen:
        body = {k: v for k, v in sample.items() if k != "_expected_status"}
        record = http_request("POST", "/predict", json_body=body, timeout=45)
        record["expected"] = sample["_expected_status"]
        payload = record.get("json")
        if isinstance(payload, dict):
            record["predicted"] = payload.get("status")
            record["attack_type"] = payload.get("attack_type")
        records.append(record)
    return {"summary": summarize_timings(records), "records": records}


def current_pdf_set() -> set[Path]:
    if not REPORTS_DIR.exists():
        return set()
    return {path for path in REPORTS_DIR.glob("*.pdf")}


def wait_for_new_pdfs(before: set[Path], timeout: float = 15.0) -> list[Path]:
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        after = current_pdf_set()
        created = sorted(after - before, key=lambda p: p.stat().st_mtime)
        if created:
            return created
        time.sleep(0.4)
    return []


def trigger_pdf_flows() -> dict[str, Any]:
    strong_model_attack = {
        "src_ip": "198.51.100.222",
        "dest_ip": "10.10.6.3",
        "src_port": "45092",
        "dest_port": "80",
        "proto_num": "6",
        "app_proto_num": "0",
        "bytes_total": "1500000",
        "pkts_total": "25000",
        "flow_age": "2.5",
        "pkts_per_sec": "10000",
        "bytes_per_sec": "600000",
        "avg_pkt_size": "60",
        "pkt_ratio": "0.0",
        "byte_ratio": "0.0",
        "event_type_num": "1",
        "flow_state_num": "1",
        "flow_reason_num": "1",
        "tcp_syn": "1",
        "tcp_ack": "0",
        "tcp_psh": "0",
        "tcp_fin": "0",
        "tcp_rst": "0",
        "is_realtime_rule": "1",
    }
    flows: list[tuple[str, str, str, Any]] = [
        ("model_red_predict", "POST", "/predict", strong_model_attack),
        (
            "splunk_green_bruteforce",
            "POST",
            "/splunk-alert",
            {
                "result": {
                    "_time": now_iso(),
                    "Alert_Type": "HOSP-001 SSH Brute Force",
                    "target_user": "doctor.audit",
                    "src_ip": "198.51.100.77",
                    "dst_ip": "10.10.4.20",
                    "Target_System": "server-syslog",
                    "Failed_Logins": 18,
                    "Successful_Logins": 0,
                }
            },
        ),
        (
            "human_purple_manual_block",
            "POST",
            "/mobile/approve_block",
            {"ip": "203.0.113.188", "request_source": "audit_manual_block"},
        ),
    ]
    results = []
    for name, method, path, payload in flows:
        before = current_pdf_set()
        started = time.perf_counter()
        response = http_request(method, path, json_body=payload, timeout=45)
        new_pdfs = wait_for_new_pdfs(before, timeout=20)
        results.append(
            {
                "name": name,
                "method": method,
                "path": path,
                "api_status_code": response.get("status_code"),
                "api_elapsed_ms": response.get("elapsed_ms"),
                "pdf_wait_total_ms": round((time.perf_counter() - started) * 1000, 2),
                "new_pdf_count": len(new_pdfs),
                "new_pdfs": [path.name for path in new_pdfs],
            }
        )
    return {"flows": results}


def select_representative_pdfs(new_names: list[str]) -> dict[str, Any]:
    copied: list[dict[str, Any]] = []
    copied_names: set[str] = set()

    def copy_pair(pdf_path: Path, reason: str) -> None:
        if not pdf_path.exists():
            return
        target = PDF_DIR / pdf_path.name
        if not target.exists():
            shutil.copy2(pdf_path, target)
        json_path = pdf_path.with_suffix(".json")
        if json_path.exists():
            json_target = PDF_DIR / json_path.name
            if not json_target.exists():
                shutil.copy2(json_path, json_target)
        if pdf_path.name in copied_names:
            return
        copied_names.add(pdf_path.name)
        copied.append(
            {
                "filename": pdf_path.name,
                "reason": reason,
                "size_bytes": pdf_path.stat().st_size,
                "source": str(pdf_path),
            }
        )

    for name in new_names:
        copy_pair(REPORTS_DIR / name, "freshly generated during this audit")

    latest_by_status: dict[str, Path] = {}
    for metadata_path in REPORTS_DIR.glob("*.json"):
        try:
            data = json.loads(metadata_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        status = str(data.get("status_label") or data.get("status") or "Unknown")
        pdf_path = REPORTS_DIR / str(data.get("filename") or metadata_path.with_suffix(".pdf").name)
        if not pdf_path.exists():
            continue
        previous = latest_by_status.get(status)
        if previous is None or pdf_path.stat().st_mtime > previous.stat().st_mtime:
            latest_by_status[status] = pdf_path

    color_map = {
        "Blocked by model": "red / Type A auto-block",
        "Need Review": "orange / Type C analyst review",
        "Blocked by Human": "purple / Type B manual containment",
        "Blocked by Splunk": "green / Type D Splunk containment",
        "Victim Response": "blue / Type E victim response",
    }
    for status, label in color_map.items():
        if status in latest_by_status:
            copy_pair(latest_by_status[status], f"representative {label}")

    return {
        "copied_count": len(copied),
        "copied": copied,
        "available_statuses": sorted(latest_by_status),
    }


def dashboard_checks() -> dict[str, Any]:
    routes = {
        "overview": ("/dashboard/overview", "[data-testid='soc-ready']"),
        "network": ("/dashboard/network", "[data-testid='network-ready']"),
        "alerts": ("/dashboard/alerts", "[data-testid='alerts-ready']"),
        "analytics": ("/dashboard/analytics", "[data-testid='analytics-ready']"),
        "data": ("/dashboard/data", "[data-testid='data-ready']"),
        "blocked": ("/dashboard/blocked", "[data-testid='blocked-ready']"),
        "reports": ("/dashboard/reports", "[data-testid='reports-ready']"),
        "auth": ("/dashboard/auth-events", "[data-testid='auth-ready']"),
        "splunk": ("/dashboard/splunk", "[data-testid='splunk-ready']"),
        "health": ("/dashboard/health", "[data-testid='health-ready']"),
        "settings": ("/dashboard/settings", "[data-testid='settings-ready']"),
        "profile": ("/dashboard/profile", "[data-testid='profile-ready']"),
    }
    result: dict[str, Any] = {"routes": [], "console_errors": [], "page_errors": [], "bad_statuses": []}
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            headless=True,
            executable_path=os.getenv("CHROMIUM_PATH", "/usr/bin/chromium"),
            args=["--no-sandbox", "--disable-dev-shm-usage"],
        )
        context = browser.new_context(viewport={"width": 1440, "height": 950})
        page = context.new_page()
        page.on("console", lambda msg: result["console_errors"].append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: result["page_errors"].append(str(err)))
        page.on(
            "response",
            lambda response: result["bad_statuses"].append(f"{response.status} {response.url}")
            if response.status >= 400 and "favicon" not in response.url
            else None,
        )

        page.goto(f"{BASE_URL}/login", wait_until="domcontentloaded", timeout=20000)
        page.get_by_label("Username").fill("admin_sentra")
        page.get_by_label("Password").fill(os.environ["MEDASHIELD_ADMIN_PASSWORD"])
        page.get_by_role("button", name="Sign in").click()
        page.wait_for_url("**/dashboard/**", timeout=15000)

        for name, (route, selector) in routes.items():
            started = time.perf_counter()
            status = "ok"
            error = ""
            try:
                page.goto(f"{BASE_URL}{route}", wait_until="domcontentloaded", timeout=25000)
                page.wait_for_selector(selector, timeout=20000)
                page.wait_for_timeout(600)
                if name in {"overview", "health", "reports", "splunk"}:
                    page.screenshot(path=str(SCREENSHOT_DIR / f"{name}.png"), full_page=True)
            except PlaywrightTimeoutError as exc:
                status = "timeout"
                error = str(exc)[:500]
            except Exception as exc:
                status = "error"
                error = repr(exc)
            text = ""
            try:
                text = page.locator("body").inner_text(timeout=2500)
            except Exception:
                pass
            result["routes"].append(
                {
                    "name": name,
                    "route": route,
                    "selector": selector,
                    "status": status,
                    "ready_ms": round((time.perf_counter() - started) * 1000, 2),
                    "table_cells": page.locator("td, .virtual-cell").count(),
                    "text_chars": len(text),
                    "error": error,
                }
            )

        mobile = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True)
        mobile_page = mobile.new_page()
        mobile_page.goto(f"{BASE_URL}/login", wait_until="domcontentloaded", timeout=20000)
        mobile_page.get_by_label("Username").fill("admin_sentra")
        mobile_page.get_by_label("Password").fill(os.environ["MEDASHIELD_ADMIN_PASSWORD"])
        mobile_page.get_by_role("button", name="Sign in").click()
        mobile_page.wait_for_url("**/dashboard/**", timeout=15000)
        mobile_page.goto(f"{BASE_URL}/dashboard/overview", wait_until="domcontentloaded", timeout=25000)
        mobile_page.wait_for_selector("[data-testid='soc-ready']", timeout=20000)
        mobile_page.wait_for_timeout(700)
        mobile_page.screenshot(path=str(SCREENSHOT_DIR / "mobile_overview.png"), full_page=True)
        result["mobile"] = {
            "scroll_width": mobile_page.evaluate("document.documentElement.scrollWidth"),
            "viewport_width": mobile_page.evaluate("window.innerWidth"),
            "horizontal_overflow": mobile_page.evaluate("document.documentElement.scrollWidth") > mobile_page.evaluate("window.innerWidth"),
        }
        mobile.close()
        context.close()
        browser.close()
    return result


def write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")


def markdown_table(rows: list[dict[str, Any]], headers: list[str]) -> str:
    output = ["| " + " | ".join(headers) + " |", "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        output.append("| " + " | ".join(str(row.get(header, "")) for header in headers) + " |")
    return "\n".join(output)


def write_report(data: dict[str, Any]) -> Path:
    endpoint_rows = []
    for name, payload in data["http_benchmarks"].items():
        summary = payload["summary"]
        endpoint_rows.append(
            {
                "Endpoint": name,
                "Count": summary["count"],
                "Success": summary["success_count"],
                "Avg ms": summary["avg_ms"],
                "P95 ms": summary["p95_ms"],
                "Max ms": summary["max_ms"],
                "Status": summary["status_codes"],
            }
        )

    route_rows = [
        {
            "Route": item["name"],
            "Status": item["status"],
            "Ready ms": item["ready_ms"],
            "Cells": item["table_cells"],
            "Text chars": item["text_chars"],
        }
        for item in data["dashboard"]["routes"]
    ]

    pdf_rows = [
        {
            "Flow": item["name"],
            "API ms": item["api_elapsed_ms"],
            "PDF wait ms": item["pdf_wait_total_ms"],
            "PDFs": ", ".join(item["new_pdfs"]) or "none",
        }
        for item in data["pdf_generation"]["flows"]
    ]

    report = f"""# SentraIQ React Stack Runtime Audit

Generated: {data["generated_at"]}

## Scope

- Dashboard tested: `{CLONE_DIR}`
- Backend tested: `{BACKEND_DIR}` as defined by `sentraiq-next-clone/docker-compose.yml`
- Public entrypoint tested: `{BASE_URL}`
- Docker stack: React/Next frontend, FastAPI backend, Redis, nginx
- Duplicated handoff folders were not used.

## Docker State

```text
{data["docker"]["ps"]["stdout"].strip()}
```

## API Response-Time Benchmarks

{markdown_table(endpoint_rows, ["Endpoint", "Count", "Success", "Avg ms", "P95 ms", "Max ms", "Status"])}

## Prediction Accuracy

- Dataset: `{DATASET_PATH}`
- Sample count: {data["prediction_accuracy"]["sample_count"]}
- API endpoint: `/predict_batch`
- API elapsed: {data["prediction_accuracy"]["api_elapsed_ms"]} ms
- Per-event elapsed: {data["prediction_accuracy"]["per_event_ms"]} ms
- Accuracy: {data["prediction_accuracy"]["accuracy"]}
- Precision: {data["prediction_accuracy"]["precision"]}
- Recall: {data["prediction_accuracy"]["recall"]}
- F1: {data["prediction_accuracy"]["f1"]}
- Confusion matrix: `{data["prediction_accuracy"]["confusion_matrix"]}`

## Single Prediction Latency

```json
{json.dumps(data["single_predict_latency"]["summary"], indent=2)}
```

## PDF Generation

{markdown_table(pdf_rows, ["Flow", "API ms", "PDF wait ms", "PDFs"])}

Copied PDF evidence count: {data["pdf_evidence"]["copied_count"]}

Available report status groups found: {", ".join(data["pdf_evidence"]["available_statuses"])}

## WebSocket

```json
{json.dumps(data["websocket"], indent=2)}
```

## WebSocket Fanout Probe

```json
{json.dumps(data["websocket_fanout"], indent=2)}
```

## Dashboard Route Checks

{markdown_table(route_rows, ["Route", "Status", "Ready ms", "Cells", "Text chars"])}

Mobile horizontal overflow: `{data["dashboard"]["mobile"]["horizontal_overflow"]}`

Console errors: `{len(data["dashboard"]["console_errors"])}`

Bad HTTP statuses observed by browser: `{len(data["dashboard"]["bad_statuses"])}`

## Artifacts

- Raw metrics JSON: `raw/metrics.json`
- Dashboard screenshots: `screenshots/`
- Generated and representative incident PDFs: `pdfs/`
- Docker logs: `raw/docker_logs.txt`

## Notes

- The React dashboard authenticated as `admin_sentra` (password from `MEDASHIELD_ADMIN_PASSWORD`).
- WebSocket authentication used the compose `AUTH_SECRET` value.
- Existing report colors are represented by backend status groups:
  red Type A auto-block, orange Type C review, purple Type B human block,
  green Type D Splunk containment, and blue Type E victim response when present.
"""
    path = OUT_DIR / "SentraIQ_React_Runtime_Audit_Report.md"
    path.write_text(report, encoding="utf-8")
    html_report = OUT_DIR / "SentraIQ_React_Runtime_Audit_Report.html"
    html_report.write_text(
        "<!doctype html><meta charset='utf-8'><title>SentraIQ React Runtime Audit</title>"
        "<style>body{font-family:Arial,sans-serif;max-width:980px;margin:32px auto;line-height:1.45}"
        "table{border-collapse:collapse;width:100%;font-size:13px}td,th{border:1px solid #ccc;padding:6px}"
        "pre{background:#f5f5f5;padding:12px;overflow:auto}code{background:#f5f5f5}</style>"
        + "<pre>"
        + html.escape(report)
        + "</pre>",
        encoding="utf-8",
    )
    pdf_report = OUT_DIR / "SentraIQ_React_Runtime_Audit_Report.pdf"
    chromium = shutil.which("chromium") or shutil.which("google-chrome-stable")
    if chromium:
        run_command(
            [
                chromium,
                "--headless",
                "--no-sandbox",
                "--disable-gpu",
                f"--print-to-pdf={pdf_report}",
                str(html_report),
            ],
            timeout=60,
        )
    return path


def zip_output() -> Path:
    archive = OUT_DIR.with_suffix(".zip")
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in OUT_DIR.rglob("*"):
            if path.is_file():
                zf.write(path, path.relative_to(OUT_DIR.parent))
    return archive


def main() -> None:
    ensure_dirs()
    docker_ps = run_command(["docker", "compose", "ps"], cwd=CLONE_DIR)
    docker_logs = run_command(["docker", "compose", "logs", "--no-color", "--tail=250"], cwd=CLONE_DIR, timeout=30)
    (RAW_DIR / "docker_logs.txt").write_text(docker_logs["stdout"] + "\n" + docker_logs["stderr"], encoding="utf-8")

    readiness = {
        "health_live": http_request("GET", "/health/live"),
        "health_diag": http_request("GET", "/health/diag"),
        "metrics_ws": http_request("GET", "/metrics/ws"),
        "api_config": http_request("GET", "/api/config"),
    }

    samples = load_labeled_samples(per_class=30)
    http_benchmarks = benchmark_get_endpoints()
    prediction = prediction_accuracy(samples)
    single_latency = single_predict_latency(samples)
    websocket = asyncio.run(websocket_probe())
    websocket_fanout = asyncio.run(websocket_fanout_probe(samples))
    pdf_generation = trigger_pdf_flows()
    new_pdf_names: list[str] = []
    for flow in pdf_generation["flows"]:
        new_pdf_names.extend(flow["new_pdfs"])
    pdf_evidence = select_representative_pdfs(new_pdf_names)
    dashboard = dashboard_checks()

    data = {
        "generated_at": now_iso(),
        "base_url": BASE_URL,
        "ws_url": WS_URL,
        "paths": {
            "workspace": str(WORKSPACE),
            "clone_dir": str(CLONE_DIR),
            "backend_dir": str(BACKEND_DIR),
            "dataset": str(DATASET_PATH),
            "reports_dir": str(REPORTS_DIR),
            "output_dir": str(OUT_DIR),
        },
        "docker": {"ps": docker_ps, "logs_tail": docker_logs},
        "readiness": readiness,
        "http_benchmarks": http_benchmarks,
        "prediction_accuracy": prediction,
        "single_predict_latency": single_latency,
        "websocket": websocket,
        "websocket_fanout": websocket_fanout,
        "pdf_generation": pdf_generation,
        "pdf_evidence": pdf_evidence,
        "dashboard": dashboard,
    }
    write_json(RAW_DIR / "metrics.json", data)
    write_report(data)
    archive = zip_output()
    print(json.dumps({"output_dir": str(OUT_DIR), "archive": str(archive)}, indent=2))


if __name__ == "__main__":
    main()
