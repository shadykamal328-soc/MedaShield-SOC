import sys
import time

from importlib.metadata import PackageNotFoundError, version

import asyncio
# NOTE: Do not install dependencies at import time (startup stability requirement).
# `aiofiles` is intentionally not imported here; file I/O helpers use a safe threadpool fallback.
import base64
import hashlib
import hmac
import ipaddress

import json

import logging

import os

import threading

import urllib3

import warnings

from collections import deque

from datetime import datetime, timezone

from typing import Any, Dict, List, Optional, Tuple

from urllib.parse import quote

from uuid import uuid4

from zoneinfo import ZoneInfo


import firebase_admin

import pandas as pd

import requests

import uvicorn

from dotenv import load_dotenv

from fastapi.concurrency import run_in_threadpool
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect

from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware

from fastapi.responses import FileResponse, JSONResponse, Response

from fastapi.staticfiles import StaticFiles

from firebase_admin import auth as firebase_auth, credentials, messaging

# â”€â”€ Firebase Realtime Database bridge (additive, non-destructive) â”€â”€
try:
    from firebase_realtime_bridge import (
        publish_attack_event as _fb_publish_attack,
        publish_normal_traffic_update as _fb_publish_normal,
        initialize_publisher as _fb_init_publisher,
        FIREBASE_BRIDGE_ENABLED as _FB_ENABLED,
    )
    _FIREBASE_BRIDGE_LOADED = True
except ImportError:
    _FIREBASE_BRIDGE_LOADED = False
    _FB_ENABLED = False
    def _fb_publish_attack(*a, **kw): pass
    def _fb_publish_normal(*a, **kw): pass
    def _fb_init_publisher(): return False

from fpdf import FPDF


from performance_audit import audit_event, audit_performance, configure_performance_audit


try:

    import orjson

except ModuleNotFoundError:

    class _OrjsonCompat:

        @staticmethod

        def dumps(payload: Any) -> bytes:

            return json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")


        @staticmethod

        def loads(payload: Any) -> Any:

            if isinstance(payload, bytes):

                payload = payload.decode("utf-8")

            return json.loads(payload)


    orjson = _OrjsonCompat()


try:

    import redis

    import redis.asyncio as redis_async

    REDIS_PACKAGE_AVAILABLE = True

except ModuleNotFoundError:

    redis = None

    redis_async = None

    REDIS_PACKAGE_AVAILABLE = False


try:
    from pysnmp.hlapi.v3arch.asyncio import (
        ContextData,
        CommunityData,
        ObjectIdentity,
        ObjectType,
        SnmpEngine,
        UdpTransportTarget,
        get_cmd as getCmd,
    )

    SNMP_AVAILABLE = True
except Exception as exc:
    ContextData = CommunityData = ObjectIdentity = ObjectType = SnmpEngine = UdpTransportTarget = getCmd = None
    SNMP_AVAILABLE = False
    logging.warning("[SNMP] pysnmp unavailable; device telemetry disabled: %s", exc)



REQUIRED_SKLEARN_VERSION = "1.8.0"

try:

    current_sklearn_version = version("scikit-learn")

    if current_sklearn_version != REQUIRED_SKLEARN_VERSION:

        print(

            f"[-] Version mismatch: scikit-learn {current_sklearn_version} found, "

            f"{REQUIRED_SKLEARN_VERSION} required."

        )

except PackageNotFoundError:

    print("[-] Startup aborted: scikit-learn is not installed.")

    raise SystemExit(1)


warnings.filterwarnings("ignore")

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


BASE_DIR = os.path.dirname(os.path.abspath(__file__))

load_dotenv(os.path.join(BASE_DIR, ".env"))

configure_performance_audit(BASE_DIR)


REPORTS_DIR = os.path.join(BASE_DIR, "reports")

os.makedirs(REPORTS_DIR, exist_ok=True)

REPORTS_INDEX_FILE = os.path.join(REPORTS_DIR, "reports_index.json")
REPORTS_INDEX_CACHE_TTL_SECONDS = float(os.getenv("REPORTS_INDEX_CACHE_TTL_SECONDS", "5.0"))
REPORTS_INDEX_REBUILD_MIN_INTERVAL_SECONDS = float(os.getenv("REPORTS_INDEX_REBUILD_MIN_INTERVAL_SECONDS", "60.0"))
REPORTS_INDEX_BACKGROUND_REBUILD = os.getenv("REPORTS_INDEX_BACKGROUND_REBUILD", "true").lower() in ("true", "1", "yes", "on")
REPORTS_INDEX_TRUST_FOR_LISTING = os.getenv("REPORTS_INDEX_TRUST_FOR_LISTING", "true").lower() in ("true", "1", "yes", "on")
REPORTS_INDEX_DIRECT_MIN_ITEMS = int(os.getenv("REPORTS_INDEX_DIRECT_MIN_ITEMS", "1000"))
MOBILE_DEFAULT_ALERT_LIMIT = int(os.getenv("MOBILE_DEFAULT_ALERT_LIMIT", "500"))
MOBILE_DEFAULT_LOG_LIMIT = int(os.getenv("MOBILE_DEFAULT_LOG_LIMIT", "500"))
MOBILE_DEFAULT_REPORT_LIMIT = int(os.getenv("MOBILE_DEFAULT_REPORT_LIMIT", "500"))
MOBILE_MAX_PAGE_LIMIT = int(os.getenv("MOBILE_MAX_PAGE_LIMIT", "2000"))
MOBILE_REPORTS_RESPONSE_CACHE_TTL_SECONDS = float(os.getenv("MOBILE_REPORTS_RESPONSE_CACHE_TTL_SECONDS", "300.0"))
MOBILE_REPORTS_STALE_WHILE_REVALIDATE_SECONDS = float(os.getenv("MOBILE_REPORTS_STALE_WHILE_REVALIDATE_SECONDS", "3600.0"))
MOBILE_REPORTS_REFRESH_DELAY_SECONDS = float(os.getenv("MOBILE_REPORTS_REFRESH_DELAY_SECONDS", "0.0"))
REPORTS_INDEX_LOCK = threading.RLock()
REPORTS_INDEX_REBUILD_LOCK = threading.RLock()
MOBILE_REPORTS_RESPONSE_LOCK = threading.RLock()
MOBILE_REPORTS_REFRESH_LOCK = threading.RLock()
REPORTS_INDEX_CACHE: Dict[str, Any] = {
    "loaded_at": 0.0,
    "mtime": 0.0,
    "size": -1,
    "payload": {},
}
REPORTS_INDEX_REBUILD_STATE: Dict[str, Any] = {
    "running": False,
    "last_started": 0.0,
    "last_finished": 0.0,
    "last_error": "",
}
MOBILE_REPORTS_RESPONSE_CACHE: Dict[str, Any] = {
    "loaded_at": 0.0,
    "signature": None,
    "content": b"",
    "count": 0,
}
MOBILE_REPORTS_REFRESH_STATE: Dict[str, Any] = {
    "running": False,
    "last_started": 0.0,
    "last_finished": 0.0,
    "last_error": "",
}

DIAGNOSTICS_DIR = os.path.join(BASE_DIR, "errors")
try:
    os.makedirs(DIAGNOSTICS_DIR, exist_ok=True)
except Exception as _e:
    logging.error(f"[SYSTEM_HARDENING] Suppressed exception: {_e}", exc_info=True)


def _setup_diagnostics_logger(name: str, filename: str) -> logging.Logger:
    logger = logging.getLogger(name)
    if getattr(logger, "_medashield_diag_ready", False):
        return logger

    logger.setLevel(logging.INFO)
    logger.propagate = False
    try:
        handler = logging.FileHandler(os.path.join(DIAGNOSTICS_DIR, filename))
        handler.setFormatter(
            logging.Formatter(
                "%(asctime)s [%(levelname)s] %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
        )
        logger.addHandler(handler)
    except Exception as _e:
        # Diagnostics are best-effort; never block production flow.
        logging.error(f"[SYSTEM_HARDENING] Suppressed exception: {_e}", exc_info=True)

    logger._medashield_diag_ready = True
    return logger


api_contract_logger = _setup_diagnostics_logger("medashield.api_contract", "api_contract_errors.log")
ws_contract_logger = _setup_diagnostics_logger("medashield.websocket", "websocket_errors.log")
splunk_bruteforce_logger = _setup_diagnostics_logger("medashield.splunk_bruteforce", "splunk_bruteforce_api.log")

splunk_endpoint_logger = _setup_diagnostics_logger("medashield.splunk_endpoint", "splunk_endpoint_trace.log")
splunk_payload_logger = _setup_diagnostics_logger("medashield.splunk_payload", "splunk_payload_trace.log")
delivery_logger = _setup_diagnostics_logger("medashield.delivery", "delivery_trace.log")

FIREBASE_CREDENTIALS_FILE = os.path.join(

    BASE_DIR, os.getenv("FIREBASE_CREDENTIALS_FILE", "serviceAccountKey.json")

)




async def safe_json_dump(filepath: str, data: dict, mode: str = "w"):
    try:
        def _write():
            import json
            with open(filepath, mode) as f:
                if mode == "a":
                    f.write(json.dumps(data) + "\n")
                else:
                    json.dump(data, f, indent=4)
        await run_in_threadpool(_write)
    except Exception as e:
        print(f"safe_json_dump error: {e}")

def _parse_cors_allow_origins(raw_value: str) -> List[str]:

    parsed = [item.strip() for item in str(raw_value).split(",") if item.strip()]

    if not parsed:

        return [

            "http://127.0.0.1:8050",

            "http://localhost:8050",

            "http://0.0.0.0:8050",

        ]

    if "*" in parsed:

        return ["*"]

    return parsed


def _env_bool(name: str, default: bool = False) -> bool:

    raw_value = os.getenv(name)

    if raw_value is None:

        return default

    return str(raw_value).strip().lower() in ("true", "1", "yes", "on")



OPNSENSE_IP = os.getenv("OPNSENSE_IP", "10.10.4.2")

OPNSENSE_API_KEY = os.getenv("OPNSENSE_API_KEY", "")

OPNSENSE_API_SECRET = os.getenv("OPNSENSE_API_SECRET", "")

OPNSENSE_ALIAS_NAME = os.getenv("OPNSENSE_ALIAS_NAME", "Splunk_Blocked_IPs")

ABUSEIPDB_API_KEY = os.getenv(

    "ABUSEIPDB_API_KEY",

    "",

)

VIRUSTOTAL_API_KEY = os.getenv(

    "VIRUSTOTAL_API_KEY",

    "",

)

CORS_ALLOW_ORIGINS = _parse_cors_allow_origins(

    os.getenv(

        "CORS_ALLOW_ORIGINS",

        "http://127.0.0.1:8050,http://localhost:8050,http://0.0.0.0:8050",

    )

)

SPLUNK_TOKEN = os.getenv("SPLUNK_TOKEN", "")

SPLUNK_HEC_URL = os.getenv("SPLUNK_HEC_URL", "http://localhost:8088/services/collector")

SNMP_COMMUNITY = os.getenv("SNMP_COMMUNITY", os.getenv("SENTRAIQ_SNMP_COMMUNITY", ""))
SNMP_TIMEOUT_SECONDS = float(os.getenv("SENTRAIQ_SNMP_TIMEOUT_SECONDS", "0.8"))
SNMP_RETRIES = int(os.getenv("SENTRAIQ_SNMP_RETRIES", "0"))
MONITORED_NETWORK_DEVICES: List[Dict[str, str]] = [
    {"ip": "10.10.4.2", "name": "OPNsense Firewall"},
    {"ip": "10.10.5.1", "name": "Access Switch"},
    {"ip": "10.10.5.2", "name": "Core Switch"},
    {"ip": "10.10.6.3", "name": "Network Monitor"},
    {"ip": "10.10.6.4", "name": "Syslog Server"},
    {"ip": "10.10.7.3", "name": "Doctor Workstation"},
    {"ip": "10.10.8.3", "name": "Heart Monitor (IoT)"},
]
MONITORED_DEVICE_IPS = {device["ip"] for device in MONITORED_NETWORK_DEVICES}
VICTIM_RESPONSE_WHITELIST = {
    item.strip()
    for item in os.getenv("SENTRAIQ_VICTIM_RESPONSE_WHITELIST", "10.10.6.1,10.10.5.3").split(",")
    if item.strip()
}
MONITORED_DEVICE_IPS.update(VICTIM_RESPONSE_WHITELIST)
SILENT_DASHBOARD_IPS = {
    item.strip()
    for item in os.getenv("SENTRAIQ_SILENT_IPS", "10.10.6.1,10.10.5.3").split(",")
    if item.strip()
}

API_PAYLOAD_TRACE_ENABLED = _env_bool("API_PAYLOAD_TRACE_ENABLED", False)
REQUEST_LIMIT_ENABLED = _env_bool("SENTRAIQ_REQUEST_LIMIT_ENABLED", True)
REQUEST_MAX_BODY_BYTES = int(os.getenv("SENTRAIQ_REQUEST_MAX_BODY_BYTES", str(10 * 1024 * 1024)))
RATE_LIMIT_ENABLED = _env_bool("SENTRAIQ_RATE_LIMIT_ENABLED", False)
RATE_LIMIT_PER_MINUTE = int(os.getenv("SENTRAIQ_RATE_LIMIT_PER_MINUTE", "600"))
SPLUNK_ALERT_INLINE_PROCESS_LIMIT_PER_MINUTE = int(os.getenv("SPLUNK_ALERT_INLINE_PROCESS_LIMIT_PER_MINUTE", "80"))
AUTH_REQUIRED = _env_bool("SENTRAIQ_AUTH_REQUIRED", False)
AUTH_TOKEN = os.getenv("SENTRAIQ_API_TOKEN", "").strip()
WS_AUTH_REQUIRED = _env_bool("SENTRAIQ_WS_AUTH_REQUIRED", False)
WS_AUTH_SECRET = os.getenv(
    "SENTRAIQ_WS_AUTH_SECRET",
    os.getenv("AUTH_SECRET", "sentraiq-local-development-secret"),
).strip()
RATE_LIMIT_LOCK = threading.RLock()
RATE_LIMIT_BUCKETS: Dict[str, deque] = {}
SPLUNK_ALERT_INLINE_WINDOW: deque = deque()
SPLUNK_ALERT_BACKPRESSURE_TOTAL = 0

APP_BIND_HOST = os.getenv("API_HOST", "0.0.0.0")
APP_BIND_PORT = int(os.getenv("API_PORT", os.getenv("PORT", "8000")))
API_BASE_URL = (
    os.getenv("API_BASE_URL", "").strip().rstrip("/")
    or f"http://127.0.0.1:{APP_BIND_PORT}"
)

REDIS_HOST = os.getenv("REDIS_HOST", "127.0.0.1")

REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))

REDIS_CHANNEL = os.getenv("REDIS_CHANNEL", "medashield.alerts")
REDIS_SOCKET_TIMEOUT_SECONDS = float(os.getenv("REDIS_SOCKET_TIMEOUT_SECONDS", "0.2"))
REDIS_FAILURE_BACKOFF_SECONDS = float(os.getenv("REDIS_FAILURE_BACKOFF_SECONDS", "10.0"))
REDIS_FAILURE_LOG_INTERVAL_SECONDS = float(os.getenv("REDIS_FAILURE_LOG_INTERVAL_SECONDS", "30.0"))
REDIS_BACKOFF_LOCK = threading.Lock()
REDIS_BACKOFF_STATE = {"until": 0.0, "last_log": 0.0}

POST_IO_TIMEOUT = float(os.getenv("POST_IO_TIMEOUT", "1.5"))

GET_IO_TIMEOUT = float(os.getenv("GET_IO_TIMEOUT", "0.5"))

THREAT_INTEL_TIMEOUT = float(os.getenv("THREAT_INTEL_TIMEOUT", "3.0"))
SPLUNK_GEOIP_INLINE_TIMEOUT_SECONDS = float(os.getenv("SPLUNK_GEOIP_INLINE_TIMEOUT_SECONDS", "0.0"))
SPLUNK_THREAT_INTEL_INLINE_TIMEOUT_SECONDS = float(os.getenv("SPLUNK_THREAT_INTEL_INLINE_TIMEOUT_SECONDS", "0.0"))
THREAT_INTEL_BACKGROUND_MAX_PENDING = int(os.getenv("THREAT_INTEL_BACKGROUND_MAX_PENDING", "50"))

MAX_ALERT_ROWS = 5000

MAX_LOG_ROWS = 5000

MAX_SPLUNK_ALERT_ROWS = int(os.getenv("MAX_SPLUNK_ALERT_ROWS", "400"))

MAX_BLOCKED_ALERT_ROWS = int(os.getenv("MAX_BLOCKED_ALERT_ROWS", "400"))

STATE_SAVE_DEBOUNCE_SECONDS = float(os.getenv("STATE_SAVE_DEBOUNCE_SECONDS", "0.25"))

# WebSocket snapshot + backpressure tuning (additive, backward-compatible)
# These only affect the INITIAL snapshot payload on websocket connect; streaming events remain unchanged.
WS_SNAPSHOT_MAX_ALERTS = int(os.getenv("WS_SNAPSHOT_MAX_ALERTS", "80"))
WS_SNAPSHOT_MAX_LOGS = int(os.getenv("WS_SNAPSHOT_MAX_LOGS", "80"))
WS_SNAPSHOT_MAX_SPLUNK_ALERTS = int(os.getenv("WS_SNAPSHOT_MAX_SPLUNK_ALERTS", "80"))
WS_SNAPSHOT_MAX_BLOCKED_ALERTS = int(os.getenv("WS_SNAPSHOT_MAX_BLOCKED_ALERTS", "80"))
WS_SNAPSHOT_MAX_USER_LOGINS = int(os.getenv("WS_SNAPSHOT_MAX_USER_LOGINS", "40"))
WS_SNAPSHOT_MAX_LOGIN_FAILURES = int(os.getenv("WS_SNAPSHOT_MAX_LOGIN_FAILURES", "40"))

# Local broker queue sizing per websocket client (prevents unbounded buffering on slow clients).
LOCAL_BROKER_QUEUE_MAX = int(os.getenv("LOCAL_BROKER_QUEUE_MAX", "2500"))
LOCAL_BROKER_REPLAY_MAX = int(os.getenv("LOCAL_BROKER_REPLAY_MAX", "1000"))

# Maximum time allowed for websocket send operations before treating the client as unhealthy.
WS_SEND_TIMEOUT_SECONDS = float(os.getenv("WS_SEND_TIMEOUT_SECONDS", "1.5"))
WS_SNAPSHOT_SEND_TIMEOUT_SECONDS = float(os.getenv("WS_SNAPSHOT_SEND_TIMEOUT_SECONDS", "6.0"))
WS_SNAPSHOT_BUILD_TIMEOUT_SECONDS = float(os.getenv("WS_SNAPSHOT_BUILD_TIMEOUT_SECONDS", "3.0"))
WS_SNAPSHOT_CACHE_TTL_SECONDS = float(os.getenv("WS_SNAPSHOT_CACHE_TTL_SECONDS", "3.0"))
WS_SNAPSHOT_FAST_MINIMAL_AFTER_ITEMS = int(os.getenv("WS_SNAPSHOT_FAST_MINIMAL_AFTER_ITEMS", "2500"))
WS_HEARTBEAT_INTERVAL_SECONDS = float(os.getenv("WS_HEARTBEAT_INTERVAL_SECONDS", "15.0"))
# Hard cap for the INITIAL websocket snapshot message size (bytes).
# Many websocket clients default to ~1MiB max incoming message size; keeping below this avoids connect failures.
WS_SNAPSHOT_MAX_BYTES = int(os.getenv("WS_SNAPSHOT_MAX_BYTES", "350000"))

# Normal /predict path guardrails. Enrichment remains best-effort so model inference and
# realtime publication stay inside the operator-facing latency budget.
PREDICT_INFERENCE_TIMEOUT_SECONDS = float(os.getenv("PREDICT_INFERENCE_TIMEOUT_SECONDS", "2.0"))
PREDICT_USE_BATCH_QUEUE = _env_bool("PREDICT_USE_BATCH_QUEUE", True)
PREDICT_GEOIP_INLINE_TIMEOUT_SECONDS = float(os.getenv("PREDICT_GEOIP_INLINE_TIMEOUT_SECONDS", "0.15"))
PREDICT_THREAT_INTEL_INLINE_TIMEOUT_SECONDS = float(os.getenv("PREDICT_THREAT_INTEL_INLINE_TIMEOUT_SECONDS", "0.0"))

# predict_batch hardening (bounded concurrency + adaptive chunking)
PREDICT_BATCH_CHUNK_SIZE = int(os.getenv("PREDICT_BATCH_CHUNK_SIZE", "200"))
PREDICT_BATCH_POST_CONCURRENCY = int(os.getenv("PREDICT_BATCH_POST_CONCURRENCY", "16"))
PREDICT_BATCH_PREFETCH_CHUNK = int(os.getenv("PREDICT_BATCH_PREFETCH_CHUNK", "150"))
PREDICT_BATCH_INFERENCE_TIMEOUT_SECONDS = float(os.getenv("PREDICT_BATCH_INFERENCE_TIMEOUT_SECONDS", "10.0"))

# Workload isolation / bounded execution domains (production hardening)
INFERENCE_WORKERS = int(os.getenv("INFERENCE_WORKERS", "2"))
INFERENCE_BATCH_MAX = int(os.getenv("INFERENCE_BATCH_MAX", "128"))
INFERENCE_BATCH_WAIT_SECONDS = float(os.getenv("INFERENCE_BATCH_WAIT_SECONDS", "0.05"))
INFERENCE_EXECUTOR_MAX_WORKERS = int(os.getenv("INFERENCE_EXECUTOR_MAX_WORKERS", "4"))
PUBLISH_EXECUTOR_MAX_WORKERS = int(os.getenv("PUBLISH_EXECUTOR_MAX_WORKERS", "2"))

ARTIFACT_QUEUE_MAX = int(os.getenv("ARTIFACT_QUEUE_MAX", "5000"))
ARTIFACT_QUEUE_SHED_THRESHOLD = int(os.getenv("ARTIFACT_QUEUE_SHED_THRESHOLD", "1000"))
ARTIFACT_QUEUE_LEGACY_FALLBACK = _env_bool("ARTIFACT_QUEUE_LEGACY_FALLBACK", False)
ARTIFACT_WORKERS = int(os.getenv("ARTIFACT_WORKERS", "2"))
ARTIFACT_EXECUTOR_MAX_WORKERS = int(os.getenv("ARTIFACT_EXECUTOR_MAX_WORKERS", "4"))

# Diagnostics toggles (disk logging is expensive in realtime mode)
API_LOGIN_DIAGNOSTICS_ENABLED = os.getenv("API_LOGIN_DIAGNOSTICS_ENABLED", "false").lower() in ("true", "1", "yes", "on")
SPLUNK_DEBUG_FILE_ENABLED = _env_bool("SPLUNK_DEBUG_FILE_ENABLED", False)


try:

    SOC_TIMEZONE = ZoneInfo(os.getenv("SOC_TIMEZONE", "Africa/Cairo"))

except Exception:

    SOC_TIMEZONE = timezone.utc


CAIRO_GEO = {"city": "Cairo", "country": "Egypt", "location": "Cairo, Egypt", "lat": 30.0444, "lon": 31.2357}

ENTERPRISE_ATTACK_TYPES = [

    "Anomalies Traffic",

    "SYN Flood",

    "ICMP Flood",

    "FIN Flood",

    "RST Flood",

    "PUSH Flood",

    "XMAS Flood",

    "NULL Flood",

    "TCP SYN Scan",

    "TCP Connect Scan",

    "Service/OS Detection Scan",

    "ACK Flood",

    "Slowloris",

    "HTTP GET Flood",

]

ATTACK_STAT_KEYS = {

    "Anomalies Traffic": "anomalies_traffic",

    "SYN Flood": "syn_flood",

    "ICMP Flood": "icmp_flood",

    "FIN Flood": "fin_flood",

    "RST Flood": "rst_flood",

    "PUSH Flood": "push_flood",

    "XMAS Flood": "xmas_flood",

    "NULL Flood": "null_flood",

    "TCP SYN Scan": "tcp_syn_scan",

    "TCP Connect Scan": "tcp_connect_scan",

    "Service/OS Detection Scan": "service_os_detection_scan",

    "ACK Flood": "ack_flood",

    "Slowloris": "slowloris",

    "HTTP GET Flood": "http_get_flood",

}


splunk_session = requests.Session()

if SPLUNK_TOKEN:

    splunk_session.headers.update({"Authorization": f"Splunk {SPLUNK_TOKEN}"})



def _utc_now_iso() -> str:
    return datetime.now(SOC_TIMEZONE).strftime("%Y-%m-%d %H:%M:%S")

def _display_now() -> str:
    return datetime.now(SOC_TIMEZONE).strftime("%Y-%m-%d %I:%M:%S %p")


def _percent_or_none(value: Any) -> Optional[float]:
    try:
        text = "".join(ch for ch in str(value or "") if ch.isdigit() or ch == ".")
        if not text:
            return None
        return max(0.0, min(100.0, float(text)))
    except Exception:
        return None


def _coerce_page_limit(limit: Optional[int], default: int) -> int:
    try:
        parsed = int(limit if limit is not None else default)
    except (TypeError, ValueError):
        parsed = default
    if parsed <= 0:
        parsed = default
    return max(1, min(parsed, max(1, int(MOBILE_MAX_PAGE_LIMIT))))


def _coerce_page_offset(offset: Optional[int]) -> int:
    try:
        parsed = int(offset or 0)
    except (TypeError, ValueError):
        parsed = 0
    return max(0, parsed)


def _mobile_page(items: List[Dict[str, Any]], limit: Optional[int], offset: Optional[int], default_limit: int) -> List[Dict[str, Any]]:
    page_limit = _coerce_page_limit(limit, default_limit)
    page_offset = _coerce_page_offset(offset)
    return items[page_offset : page_offset + page_limit]


def _alert_confidence_percent(alert: Dict[str, Any]) -> float:
    raw_score = _as_float(alert.get("confidence_score"), 0.0)
    if 0 < raw_score <= 1:
        return raw_score * 100.0
    if raw_score > 1:
        return raw_score
    parsed = _percent_or_none(alert.get("confidence"))
    return float(parsed or 0.0)


def _rewrite_public_api_url(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    for marker in ("/mobile/reports/download/", "/reports/"):
        marker_index = text.find(marker)
        if marker_index >= 0:
            return f"{API_BASE_URL}{text[marker_index:]}"
    return text


def _with_mobile_action_fields(alert: Dict[str, Any]) -> Dict[str, Any]:
    enriched = dict(alert)
    confidence_pct = _alert_confidence_percent(enriched)
    status_code = str(enriched.get("status_code", "")).strip().lower()
    status_text = str(enriched.get("status", "")).strip().lower()
    blocked_by = str(enriched.get("blocked_by", "")).strip()
    can_block = confidence_pct > 0 and confidence_pct < 80.0 and not blocked_by and "blocked" not in status_code and "blocked" not in status_text

    enriched["confidence_percent"] = round(confidence_pct, 2)
    enriched["can_block"] = bool(can_block)
    enriched["block_available"] = bool(can_block)
    enriched["show_block_button"] = bool(can_block)
    enriched["requires_manual_block"] = bool(can_block)
    enriched["manual_block_endpoint"] = "/mobile/approve_block"
    enriched["manual_block_method"] = "POST"
    enriched["manual_block_body"] = {"ip": enriched.get("src_ip", "")}
    if enriched.get("report_url"):
        enriched["report_url"] = _rewrite_public_api_url(enriched.get("report_url"))
    return enriched


async def _fetch_snmp_value(ip_address: str, oid: str, engine: Any) -> Optional[str]:
    if not SNMP_AVAILABLE:
        return None

    try:
        transport = await UdpTransportTarget.create(
            (ip_address, 161),
            timeout=max(0.1, float(SNMP_TIMEOUT_SECONDS)),
            retries=max(0, int(SNMP_RETRIES)),
        )
        result = await getCmd(
            engine,
            CommunityData(SNMP_COMMUNITY, mpModel=1),
            transport,
            ContextData(),
            ObjectType(ObjectIdentity(oid)),
        )
        error_indication, error_status, _, var_binds = result
        if error_indication or error_status or not var_binds:
            return None
        value = var_binds[0][1].prettyPrint()
        return None if "No Such" in value else value
    except Exception as exc:
        logging.info("[SNMP] device poll failed ip=%s oid=%s error=%s", ip_address, oid, exc)
        return None


async def _poll_network_device(device: Dict[str, str]) -> Dict[str, Any]:
    ip_address = device["ip"]
    base = {
        "ip": ip_address,
        "name": device["name"],
        "snmp_available": bool(SNMP_AVAILABLE),
        "updated_at": _display_now(),
    }

    if not SNMP_AVAILABLE:
        return {**base, "status": "WAIT", "cpu": None, "ram": None, "disk": None, "uptime": "--"}

    engine = SnmpEngine()
    hostname, cpu_idle, ram_total, ram_free, disk_used, uptime_ticks = await asyncio.gather(
        _fetch_snmp_value(ip_address, "1.3.6.1.2.1.1.5.0", engine),
        _fetch_snmp_value(ip_address, "1.3.6.1.4.1.2021.11.11.0", engine),
        _fetch_snmp_value(ip_address, "1.3.6.1.4.1.2021.4.6.0", engine),
        _fetch_snmp_value(ip_address, "1.3.6.1.4.1.2021.4.11.0", engine),
        _fetch_snmp_value(ip_address, "1.3.6.1.4.1.2021.9.1.9.1", engine),
        _fetch_snmp_value(ip_address, "1.3.6.1.2.1.1.3.0", engine),
        return_exceptions=False,
    )

    if not hostname and not cpu_idle:
        return {**base, "status": "OFFLINE", "cpu": 0.0, "ram": 0.0, "disk": None, "uptime": "--"}

    idle = _percent_or_none(cpu_idle)
    cpu = None if idle is None else max(0.0, min(100.0, 100.0 - idle))

    ram = None
    try:
        total = int("".join(filter(str.isdigit, str(ram_total or ""))) or "0")
        free = int("".join(filter(str.isdigit, str(ram_free or ""))) or "0")
        if total > 0 and free >= 0:
            ram = max(0.0, min(100.0, ((total - free) / total) * 100.0))
    except Exception:
        ram = None

    disk = _percent_or_none(disk_used)
    uptime = "--"
    try:
        ticks = int(str(uptime_ticks or "0"))
        hours, rem = divmod(ticks // 100, 3600)
        minutes, _ = divmod(rem, 60)
        uptime = f"{hours}h {minutes}m"
    except Exception:
        pass

    return {
        **base,
        "status": "ONLINE",
        "hostname": hostname or device["name"],
        "cpu": None if cpu is None else round(cpu, 1),
        "ram": None if ram is None else round(ram, 2),
        "disk": disk,
        "uptime": uptime,
    }


async def _poll_network_devices() -> List[Dict[str, Any]]:
    return await asyncio.gather(*[_poll_network_device(device) for device in MONITORED_NETWORK_DEVICES])


def _is_monitored_device_ip(value: Any) -> bool:
    return str(value or "").strip() in MONITORED_DEVICE_IPS


def _value_has_silent_dashboard_ip(value: Any) -> bool:
    if isinstance(value, dict):
        return any(_value_has_silent_dashboard_ip(item) for item in value.values())
    if isinstance(value, (list, tuple, set)):
        return any(_value_has_silent_dashboard_ip(item) for item in value)

    raw_value = str(value or "").strip()
    if not raw_value:
        return False
    if raw_value in SILENT_DASHBOARD_IPS:
        return True

    normalized = raw_value
    for char in "[]()',;\"":
        normalized = normalized.replace(char, " ")
    return any(part in SILENT_DASHBOARD_IPS for part in normalized.split())


def _event_has_silent_dashboard_ip(event: Dict[str, Any], *values: Any) -> bool:
    if any(_value_has_silent_dashboard_ip(value) for value in values):
        return True
    if not isinstance(event, dict):
        return False

    watched_keys = (
        "src_ip",
        "source_ip",
        "dst_ip",
        "dest_ip",
        "destination_ip",
        "targets",
        "attacker_ip",
        "remote_ip",
    )
    return any(_value_has_silent_dashboard_ip(event.get(key)) for key in watched_keys)


def _silent_dashboard_response(
    *,
    src_ip: str,
    dest_ip: str,
    request_id: Optional[str],
    current_time: str,
    event_ts: str,
) -> Dict[str, Any]:
    return {
        "status": "suppressed",
        "is_attack": False,
        "attack_type": "Suppressed Traffic",
        "suppressed": True,
        "confidence": 0.0,
        "confidence_score": 0.0,
        "attack_probability": 0.0,
        "normal_probability": 1.0,
        "timestamp": current_time,
        "event_ts": event_ts,
        "request_id": request_id,
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "silent_ips": sorted(SILENT_DASHBOARD_IPS),
        "reason": ["Silent IP allowlist"],
    }


SERVICE_RESPONSE_PORTS = {
    20,
    21,
    22,
    25,
    53,
    67,
    68,
    80,
    110,
    123,
    143,
    389,
    443,
    445,
    465,
    587,
    636,
    993,
    995,
    1433,
    1521,
    3306,
    3389,
    5432,
    5900,
    8080,
    8443,
}


def _as_int_port(value: Any) -> Optional[int]:
    try:
        if value in (None, "", "--"):
            return None
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _is_ephemeral_port(value: Optional[int]) -> bool:
    return value is not None and 1024 <= value <= 65535


def _is_truthy_packet_flag(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    try:
        return float(value) > 0
    except (TypeError, ValueError):
        return str(value or "").strip().lower() in {"true", "yes", "on", "set"}


def _is_victim_response_flow(src_ip: str, dest_ip: str, event: Dict[str, Any]) -> bool:
    if not _is_monitored_device_ip(src_ip):
        return False

    explicit_classification = str(event.get("sentraiq_classification", "")).strip().lower()
    if explicit_classification in {"victim_response", "victim response"}:
        return True

    if not dest_ip or dest_ip in {src_ip, "Unknown", "Unknown Splunk Traffic"}:
        return False
    if _is_monitored_device_ip(dest_ip):
        return False

    direction = str(
        event.get("flow_direction")
        or event.get("direction")
        or event.get("sentraiq_direction")
        or ""
    ).strip().lower()
    if direction in {"response", "victim_response", "server_to_client", "outbound_response"}:
        return True

    src_port = _as_int_port(event.get("src_port") or event.get("source_port"))
    dest_port = _as_int_port(event.get("dest_port") or event.get("dst_port") or event.get("destination_port"))
    if src_port in SERVICE_RESPONSE_PORTS and _is_ephemeral_port(dest_port):
        return True

    has_response_flags = any(
        _is_truthy_packet_flag(event.get(flag))
        for flag in ("tcp_ack", "tcp_psh", "tcp_fin", "tcp_rst")
    )
    has_syn = _is_truthy_packet_flag(event.get("tcp_syn"))
    return bool(has_response_flags and not has_syn and _is_ephemeral_port(dest_port))


def _victim_response_attacker_ip(src_ip: str, dest_ip: str, event: Dict[str, Any]) -> str:
    explicit = str(event.get("attacker_ip") or event.get("remote_ip") or "").strip()
    if explicit and not _is_monitored_device_ip(explicit):
        return explicit
    candidate = str(dest_ip or "").strip()
    if candidate and candidate not in {"Unknown", "Unknown Splunk Traffic"} and candidate != src_ip and not _is_monitored_device_ip(candidate):
        return candidate
    return ""



def _dt_to_iso_utc_z(value: datetime) -> str:
    dt = value
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(timezone.utc).replace(microsecond=0)
    return dt.isoformat().replace("+00:00", "Z")


def _parse_timestamp_to_utc(value: Any) -> Optional[datetime]:
    """
    Best-effort timestamp parser for legacy payloads:
    - Accepts ISO8601 (with or without TZ) and legacy "%Y-%m-%d %H:%M:%S".
    - If input is naive (no TZ metadata), assume SOC_TIMEZONE.
    Always returns a timezone-aware UTC datetime, or None.
    """
    if value is None:
        return None

    try:
        parsed = pd.to_datetime(value, errors="coerce")
        if pd.isna(parsed):
            return None
        dt = parsed.to_pydatetime() if hasattr(parsed, "to_pydatetime") else parsed
        if getattr(dt, "tzinfo", None) is None:
            dt = dt.replace(tzinfo=SOC_TIMEZONE)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _normalize_confidence_score_0_1(value: Any) -> float:
    try:
        raw = value
        if isinstance(raw, str):
            raw = raw.strip().replace("%", "")
            if raw == "":
                return 0.0
        score = float(raw)
        if score != score:  # NaN
            return 0.0
    except Exception:
        return 0.0

    if score < 0:
        return 0.0
    if score > 1.0:
        if score <= 100.0:
            score = score / 100.0
        else:
            score = 1.0
    return max(0.0, min(1.0, score))


def _is_normal_attack_type(value: Any) -> bool:
    label = str(value or "").strip().lower()
    return label in {"", "normal", "normal traffic", "benign"}


def _ws_is_attack_event(payload: Dict[str, Any]) -> bool:
    # Required logic: status == "Attack" OR is_attack == true OR attack_type != "Normal Traffic"
    status = str(payload.get("status", "") or "").strip().lower()
    if status == "attack":
        return True
    if payload.get("is_attack") is True:
        return True

    attack_type = payload.get("attack_type")
    if not attack_type and isinstance(payload.get("alert"), dict):
        attack_type = payload["alert"].get("attack_type")
    if attack_type and not _is_normal_attack_type(attack_type):
        return True
    return False


def _normalize_ws_object_timestamps(obj: Dict[str, Any], default_dt: datetime) -> Tuple[Dict[str, Any], datetime]:
    legacy_time = obj.get("time")
    legacy_event_ts = obj.get("event_ts")
    legacy_timestamp = obj.get("timestamp")

    base_value = legacy_event_ts or legacy_timestamp or legacy_time
    dt = _parse_timestamp_to_utc(base_value) or default_dt
    iso = _dt_to_iso_utc_z(dt)

    updated = dict(obj)
    updated["time"] = iso
    updated["event_ts"] = iso
    updated["timestamp"] = iso
    try:
        updated["time_display"] = _format_local_timestamp(dt.astimezone(SOC_TIMEZONE))
    except Exception:
        updated["time_display"] = str(legacy_time or "")

    if legacy_time and legacy_time != updated.get("time_display"):
        updated["time_legacy"] = legacy_time
    if legacy_event_ts and legacy_event_ts != iso:
        updated["event_ts_legacy"] = legacy_event_ts
    if legacy_timestamp and legacy_timestamp != iso:
        updated["timestamp_legacy"] = legacy_timestamp

    return updated, dt


def _normalize_ws_alert(alert: Dict[str, Any], default_dt: datetime) -> Dict[str, Any]:
    updated, _ = _normalize_ws_object_timestamps(alert, default_dt)

    score = _normalize_confidence_score_0_1(updated.get("confidence_score", updated.get("confidence", 0.0)))
    updated["confidence_score"] = score
    updated["confidence_score_pct"] = round(score * 100.0, 2)

    if not isinstance(updated.get("confidence"), str) or "%" not in str(updated.get("confidence")):
        updated["confidence"] = f"{updated['confidence_score_pct']:.2f}%"

    sev = str(updated.get("severity", "") or "").title()
    if sev not in {"Low", "Medium", "High", "Critical"}:
        if score >= 0.86:
            sev = "Critical"
        elif score >= 0.61:
            sev = "High"
        elif score >= 0.31:
            sev = "Medium"
        else:
            sev = "Low"
    updated["severity"] = sev

    try:
        updated["lat"] = float(updated.get("lat", 0) or 0)
        updated["lon"] = float(updated.get("lon", 0) or 0)
    except Exception:
        updated["lat"], updated["lon"] = 0.0, 0.0

    updated["country"] = str(updated.get("country", "") or "Unknown")
    updated["src_ip"] = str(updated.get("src_ip", "") or "Unknown")
    updated["attack_type"] = str(updated.get("attack_type", "") or "Unknown")
    return updated


def _normalize_ws_log(log_entry: Dict[str, Any], default_dt: datetime) -> Dict[str, Any]:
    updated, _ = _normalize_ws_object_timestamps(log_entry, default_dt)

    log_type = str(updated.get("type", "") or "").strip().lower()
    is_threat = log_type == "threat" or (log_type == "" and not _is_normal_attack_type(updated.get("attack_type")))

    if not is_threat:
        updated["confidence_score"] = 0.0
        updated["confidence_score_pct"] = 0.0
        updated["confidence"] = "0.00%"
        return updated

    score = _normalize_confidence_score_0_1(updated.get("confidence_score", updated.get("confidence", 0.0)))
    updated["confidence_score"] = score
    updated["confidence_score_pct"] = round(score * 100.0, 2)
    if not isinstance(updated.get("confidence"), str) or "%" not in str(updated.get("confidence")):
        updated["confidence"] = f"{updated['confidence_score_pct']:.2f}%"
    return updated


def _normalize_ws_stats(stats: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(stats, dict):
        return {}
    updated = dict(stats)
    updated["last_ai_confidence"] = _normalize_confidence_score_0_1(updated.get("last_ai_confidence", 0.0))
    updated["last_ai_confidence_pct"] = round(updated["last_ai_confidence"] * 100.0, 2)
    return updated


def normalize_ws_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    WebSocket contract normalizer (non-intrusive):
    - Timestamps: ISO8601 UTC "Z" for time/event_ts/timestamp (+ *_legacy + time_display).
    - Confidence: 0.0-1.0 floats across alerts/logs/stats; normal traffic confidence is scrubbed to 0.
    - Severity: always present for alerts.
    Never raises; returns best-effort normalized payload.
    """
    if not isinstance(payload, dict):
        return payload

    try:
        default_dt = datetime.now(timezone.utc)
        normalized, base_dt = _normalize_ws_object_timestamps(payload, default_dt)

        ev_type = str(normalized.get("event_type", "") or "").strip().lower()
        is_attack_event = _ws_is_attack_event(normalized) or ev_type == "threat"

        if ev_type == "snapshot":
            alerts = normalized.get("alerts", [])
            logs = normalized.get("logs", [])
            normalized["alerts"] = [
                _normalize_ws_alert(item, base_dt) for item in alerts if isinstance(item, dict)
            ]
            normalized["logs"] = [
                _normalize_ws_log(item, base_dt) for item in logs if isinstance(item, dict)
            ]
            normalized["splunk_alerts"] = [
                _normalize_ws_alert(item, base_dt)
                for item in normalized.get("splunk_alerts", [])
                if isinstance(item, dict)
            ]
            normalized["blocked_alerts"] = [
                _normalize_ws_alert(item, base_dt)
                for item in normalized.get("blocked_alerts", [])
                if isinstance(item, dict)
            ]
            normalized["stats"] = _normalize_ws_stats(normalized.get("stats", {}) or {})
            return normalized

        if isinstance(normalized.get("alert"), dict):
            normalized["alert"] = _normalize_ws_alert(normalized["alert"], base_dt)

        if isinstance(normalized.get("log"), dict):
            normalized["log"] = _normalize_ws_log(normalized["log"], base_dt)

        if "last_ai_confidence" in normalized:
            if is_attack_event:
                normalized["last_ai_confidence"] = _normalize_confidence_score_0_1(normalized.get("last_ai_confidence"))
            else:
                normalized["last_ai_confidence"] = 0.0
            normalized["last_ai_confidence_pct"] = round(float(normalized["last_ai_confidence"]) * 100.0, 2)

        if not is_attack_event:
            if isinstance(normalized.get("alert"), dict):
                normalized["alert"]["confidence_score"] = 0.0
                normalized["alert"]["confidence_score_pct"] = 0.0
                normalized["alert"]["confidence"] = "0.00%"
            if isinstance(normalized.get("log"), dict):
                normalized["log"]["confidence_score"] = 0.0
                normalized["log"]["confidence_score_pct"] = 0.0
                normalized["log"]["confidence"] = "0.00%"

        return normalized
    except Exception as exc:
        try:
            api_contract_logger.info("ws payload normalization failed: %s", exc)
        except Exception as _e:
            logging.error(f"[SYSTEM_HARDENING] Suppressed exception: {_e}", exc_info=True)
        return payload


def _format_local_timestamp(value: Optional[datetime] = None) -> str:

    dt = value or datetime.now(SOC_TIMEZONE)

    if dt.tzinfo is None:

        dt = dt.replace(tzinfo=SOC_TIMEZONE)

    return dt.astimezone(SOC_TIMEZONE).strftime("%Y-%m-%d %H:%M:%S")



def _pdf_safe(value: Any) -> str:

    return str(value or "").encode("latin-1", "replace").decode("latin-1")



def _build_threat_map_url(latitude: Any, longitude: Any) -> str:

    try:

        lat_value = float(latitude)

        lon_value = float(longitude)

    except (TypeError, ValueError):

        return ""

    return f"https://www.openstreetmap.org/?mlat={lat_value:.4f}&mlon={lon_value:.4f}#map=5/{lat_value:.4f}/{lon_value:.4f}"



def _report_metadata_path(filename: str) -> str:

    stem, _ = os.path.splitext(filename)

    return os.path.join(REPORTS_DIR, f"{stem}.json")



def _report_public_url(filename: str) -> str:

    return f"{API_BASE_URL}/reports/{quote(filename)}"



def _report_download_url(filename: str) -> str:

    return f"{API_BASE_URL}/mobile/reports/download/{quote(filename)}"



def _report_file_path(filename: str) -> str:

    safe_name = os.path.basename(filename)

    return os.path.join(REPORTS_DIR, safe_name)



def _derive_report_source_ip(filename: str) -> str:

    stem = os.path.splitext(filename)[0]

    parts = stem.split("_")

    if len(parts) >= 8:

        return ".".join(parts[4:])

    return ""



def _write_report_metadata(filename: str, metadata: Dict[str, Any]) -> None:

    metadata_path = _report_metadata_path(filename)

    tmp_file = f"{metadata_path}.tmp"
    with open(tmp_file, "wb") as handle:
        handle.write(orjson.dumps(metadata))
    os.replace(tmp_file, metadata_path)

    _update_reports_index(metadata)



def _clone_reports_index(payload: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:

    return {
        str(filename): dict(metadata)
        for filename, metadata in (payload or {}).items()
        if isinstance(metadata, dict)
    }


def _read_reports_index(use_cache: bool = True) -> Dict[str, Dict[str, Any]]:

    now = time.time()

    with REPORTS_INDEX_LOCK:

        try:

            stat = os.stat(REPORTS_INDEX_FILE)

        except FileNotFoundError:

            REPORTS_INDEX_CACHE.update({
                "loaded_at": now,
                "mtime": 0.0,
                "size": -1,
                "payload": {},
            })
            return {}

        except Exception as exc:

            audit_event(f"reports index stat failed: {exc}", level="warning")

            return _clone_reports_index(REPORTS_INDEX_CACHE.get("payload", {}))


        if use_cache:

            cache_fresh = (
                (now - float(REPORTS_INDEX_CACHE.get("loaded_at", 0.0) or 0.0)) <= REPORTS_INDEX_CACHE_TTL_SECONDS
                and float(REPORTS_INDEX_CACHE.get("mtime", 0.0) or 0.0) == float(stat.st_mtime)
                and int(REPORTS_INDEX_CACHE.get("size", -1) or -1) == int(stat.st_size)
            )

            if cache_fresh:

                return _clone_reports_index(REPORTS_INDEX_CACHE.get("payload", {}))


        try:

            with open(REPORTS_INDEX_FILE, "rb") as handle:

                payload = orjson.loads(handle.read())

            payload = payload if isinstance(payload, dict) else {}

            REPORTS_INDEX_CACHE.update({
                "loaded_at": now,
                "mtime": float(stat.st_mtime),
                "size": int(stat.st_size),
                "payload": _clone_reports_index(payload),
            })

            return _clone_reports_index(payload)

        except Exception as exc:

            audit_event(f"reports index read failed: {exc}", level="warning")

            return _clone_reports_index(REPORTS_INDEX_CACHE.get("payload", {}))



def _replace_reports_index(index_payload: Dict[str, Dict[str, Any]]) -> None:

    tmp_file = f"{REPORTS_INDEX_FILE}.tmp"
    with open(tmp_file, "wb") as handle:
        handle.write(orjson.dumps(index_payload))
    os.replace(tmp_file, REPORTS_INDEX_FILE)

    try:
        stat = os.stat(REPORTS_INDEX_FILE)
        REPORTS_INDEX_CACHE.update({
            "loaded_at": time.time(),
            "mtime": float(stat.st_mtime),
            "size": int(stat.st_size),
            "payload": _clone_reports_index(index_payload),
        })
    except Exception:
        REPORTS_INDEX_CACHE.update({
            "loaded_at": time.time(),
            "payload": _clone_reports_index(index_payload),
        })



def _update_reports_index(metadata: Dict[str, Any]) -> None:

    filename = str(metadata.get("filename", "") or "").strip()

    if not filename:

        return

    with REPORTS_INDEX_LOCK:

        index_payload = _read_reports_index(use_cache=False)

        index_payload[filename] = dict(metadata)

        _replace_reports_index(index_payload)



def _build_report_metadata(

    *,

    filename: str,

    report_id: str,

    src_ip: str,

    dest_ip: str,

    attack_type: str,

    confidence: str,

    severity: str,

    status: str,

    report_type: str,

    created_at: str,

    confidence_score: float,

    threat_intelligence: Optional[Dict[str, Any]] = None,

    protocol: str = "",

    event_data: Optional[Dict[str, Any]] = None,

    status_profile: Optional[Dict[str, Any]] = None,

) -> Dict[str, Any]:

    file_path = _report_file_path(filename)

    intel_payload = threat_intelligence or {}
    resolved_status = status_profile or _resolve_operational_status(confidence_score, raw_status=status)
    packet_details = _extract_packet_details(event_data)
    splunk_correlation = _extract_splunk_correlation(event_data)

    return {

        "report_id": report_id,

        "filename": filename,

        "source_ip": src_ip,

        "destination_ip": dest_ip,

        "attack_type": attack_type,

        "confidence": confidence,

        "confidence_score": round(confidence_score * 100, 2) if confidence_score <= 1 else round(confidence_score, 2),

        "severity": severity,

        "status": resolved_status["status"],

        "status_code": resolved_status["status_code"],

        "status_label": resolved_status["status_label"],

        "status_legacy": resolved_status.get("status_legacy", ""),

        "report_type": report_type,

        "created_at": created_at,

        "timestamp": created_at,

        "protocol": protocol or str(event_data.get("proto") if isinstance(event_data, dict) else ""),

        "src_port": packet_details.get("src_port", "--"),

        "dest_port": packet_details.get("dest_port", "--"),

        "packet_details": packet_details,

        "splunk_correlation": splunk_correlation,

        "public_url": _report_public_url(filename),

        "download_url": _report_download_url(filename),

        "public_path": f"/reports/{quote(filename)}",

        "absolute_path": file_path,

        "file_size_bytes": os.path.getsize(file_path) if os.path.exists(file_path) else 0,

        "threat_intelligence": intel_payload,

        "threat_location": intel_payload.get("location", ""),

        "threat_city": intel_payload.get("city", ""),

        "threat_country": intel_payload.get("country", ""),

        "threat_isp": intel_payload.get("isp", ""),

        "threat_usage_type": intel_payload.get("usage_type", ""),

        "threat_abuse_score": intel_payload.get("abuse_score"),

        "threat_reputation": intel_payload.get("vt_reputation"),

        "threat_tags": intel_payload.get("malicious_tags", []),

        "threat_latitude": intel_payload.get("latitude"),

        "threat_longitude": intel_payload.get("longitude"),

        "threat_map_url": intel_payload.get("map_url", ""),

        "threat_reputation_summary": intel_payload.get("reputation_summary", ""),

    }



def _load_report_metadata(filename: str, latest_alert_by_ip: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, Any]:

    file_path = _report_file_path(filename)

    metadata_path = _report_metadata_path(filename)


    if os.path.exists(metadata_path):

        try:

            with open(metadata_path, "rb") as handle:

                raw_metadata = orjson.loads(handle.read())

            raw_metadata["filename"] = filename

            raw_metadata["absolute_path"] = file_path

            raw_metadata["public_url"] = _report_public_url(filename)

            raw_metadata["download_url"] = _report_download_url(filename)

            raw_metadata["public_path"] = f"/reports/{quote(filename)}"

            raw_metadata["file_size_bytes"] = (

                os.path.getsize(file_path) if os.path.exists(file_path) else raw_metadata.get("file_size_bytes", 0)

            )

            threat_intelligence = raw_metadata.get("threat_intelligence", {})

            raw_metadata["threat_intelligence"] = threat_intelligence

            raw_metadata["threat_location"] = raw_metadata.get("threat_location", threat_intelligence.get("location", ""))

            raw_metadata["threat_city"] = raw_metadata.get("threat_city", threat_intelligence.get("city", ""))

            raw_metadata["threat_country"] = raw_metadata.get("threat_country", threat_intelligence.get("country", ""))

            raw_metadata["threat_isp"] = raw_metadata.get("threat_isp", threat_intelligence.get("isp", ""))

            raw_metadata["threat_usage_type"] = raw_metadata.get(

                "threat_usage_type", threat_intelligence.get("usage_type", "")

            )

            raw_metadata["threat_abuse_score"] = raw_metadata.get(

                "threat_abuse_score", threat_intelligence.get("abuse_score")

            )

            raw_metadata["threat_reputation"] = raw_metadata.get(

                "threat_reputation", threat_intelligence.get("vt_reputation")

            )

            raw_metadata["threat_tags"] = raw_metadata.get(

                "threat_tags", threat_intelligence.get("malicious_tags", [])

            )

            raw_metadata["threat_latitude"] = raw_metadata.get(

                "threat_latitude", threat_intelligence.get("latitude")

            )

            raw_metadata["threat_longitude"] = raw_metadata.get(

                "threat_longitude", threat_intelligence.get("longitude")

            )

            raw_metadata["threat_map_url"] = raw_metadata.get(

                "threat_map_url", threat_intelligence.get("map_url", "")

            )

            raw_metadata["threat_reputation_summary"] = raw_metadata.get(

                "threat_reputation_summary", threat_intelligence.get("reputation_summary", "")

            )

            status_profile = _resolve_operational_status(
                _as_float(raw_metadata.get("confidence_score"), 0.0),
                raw_status=str(raw_metadata.get("status", "")),
                blocked_by=str(raw_metadata.get("blocked_by", "")),
                source=str(raw_metadata.get("source", "")),
            )
            raw_metadata["status_code"] = raw_metadata.get("status_code", status_profile["status_code"])
            raw_metadata["status_label"] = raw_metadata.get("status_label", status_profile["status_label"])
            raw_metadata["status_legacy"] = raw_metadata.get("status_legacy", status_profile.get("status_legacy", ""))
            raw_metadata["protocol"] = raw_metadata.get("protocol", "")
            raw_metadata["src_port"] = raw_metadata.get("src_port", "--")
            raw_metadata["dest_port"] = raw_metadata.get("dest_port", "--")
            raw_metadata["packet_details"] = raw_metadata.get("packet_details", {})
            raw_metadata["splunk_correlation"] = raw_metadata.get("splunk_correlation", {})

            if not raw_metadata.get("report_type"):

                raw_metadata["report_type"] = _resolve_report_status(

                    _as_float(raw_metadata.get("confidence_score"), 0.0),

                    str(raw_metadata.get("status", "")).strip().lower() == "blocked by human",

                )["report_type"]

            return raw_metadata

        except Exception as exc:

            audit_event(f"report metadata read failed for {filename}: {exc}", level="warning")


    source_ip = _derive_report_source_ip(filename)

    matching_alert = (latest_alert_by_ip or {}).get(source_ip, {})

    created_at = _format_local_timestamp(datetime.fromtimestamp(os.path.getmtime(file_path), tz=timezone.utc))

    confidence = matching_alert.get("confidence", "")

    confidence_score = _as_float(matching_alert.get("confidence_score"), _as_float(str(confidence).replace("%", ""), 0.0))

    if confidence_score <= 1 and confidence_score > 0:

        confidence_score *= 100


    return {

        "report_id": os.path.splitext(filename)[0][-12:],

        "filename": filename,

        "source_ip": source_ip,

        "destination_ip": matching_alert.get("dest_ip", ""),

        "attack_type": matching_alert.get("attack_type", "Incident Report"),

        "confidence": confidence,

        "confidence_score": round(confidence_score, 2) if confidence_score else 0.0,

        "severity": matching_alert.get("severity", ""),

        "status": matching_alert.get("status", "Pending"),

        "status_code": matching_alert.get("status_code", ""),

        "status_label": matching_alert.get("status_label", ""),

        "status_legacy": matching_alert.get("status_legacy", ""),

        "report_type": _resolve_report_status(

            confidence_score,

            str(matching_alert.get("status", "")).strip().lower() == "blocked by human",

        )["report_type"],

        "created_at": created_at,

        "timestamp": created_at,

        "protocol": matching_alert.get("protocol", ""),

        "src_port": matching_alert.get("src_port", "--"),

        "dest_port": matching_alert.get("dest_port", matching_alert.get("port", "--")),

        "packet_details": matching_alert.get("packet_details", {}),

        "splunk_correlation": matching_alert.get("splunk_correlation", {}),

        "public_url": _report_public_url(filename),

        "download_url": _report_download_url(filename),

        "public_path": f"/reports/{quote(filename)}",

        "absolute_path": file_path,

        "file_size_bytes": os.path.getsize(file_path) if os.path.exists(file_path) else 0,

    }


def _build_lightweight_report_metadata(
    filename: str,
    file_stat: Optional[os.stat_result] = None,
    latest_alert_by_ip: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:

    file_path = _report_file_path(filename)
    source_ip = _derive_report_source_ip(filename)
    matching_alert = (latest_alert_by_ip or {}).get(source_ip, {})
    mtime = float(getattr(file_stat, "st_mtime", 0.0) or 0.0)
    if not mtime and os.path.exists(file_path):
        try:
            mtime = os.path.getmtime(file_path)
        except OSError:
            mtime = time.time()

    created_at = _format_local_timestamp(datetime.fromtimestamp(mtime or time.time(), tz=timezone.utc))
    confidence = matching_alert.get("confidence", "")
    confidence_score = _as_float(
        matching_alert.get("confidence_score"),
        _as_float(str(confidence).replace("%", ""), 0.0),
    )
    if 0 < confidence_score <= 1:
        confidence_score *= 100

    status_profile = _resolve_operational_status(
        confidence_score,
        raw_status=str(matching_alert.get("status", "Pending")),
        blocked_by=str(matching_alert.get("blocked_by", "")),
        source=str(matching_alert.get("source", "")),
    )

    return {
        "report_id": os.path.splitext(filename)[0][-12:],
        "filename": filename,
        "source_ip": source_ip,
        "destination_ip": matching_alert.get("dest_ip", ""),
        "attack_type": matching_alert.get("attack_type", "Incident Report"),
        "confidence": confidence,
        "confidence_score": round(confidence_score, 2) if confidence_score else 0.0,
        "severity": matching_alert.get("severity", ""),
        "status": status_profile["status"],
        "status_code": status_profile["status_code"],
        "status_label": status_profile["status_label"],
        "status_legacy": status_profile.get("status_legacy", ""),
        "report_type": _resolve_report_status(
            confidence_score,
            str(matching_alert.get("status", "")).strip().lower() == "blocked by human",
        )["report_type"],
        "created_at": created_at,
        "timestamp": created_at,
        "protocol": matching_alert.get("protocol", ""),
        "src_port": matching_alert.get("src_port", "--"),
        "dest_port": matching_alert.get("dest_port", matching_alert.get("port", "--")),
        "packet_details": matching_alert.get("packet_details", {}),
        "splunk_correlation": matching_alert.get("splunk_correlation", {}),
        "public_url": _report_public_url(filename),
        "download_url": _report_download_url(filename),
        "public_path": f"/reports/{quote(filename)}",
        "absolute_path": file_path,
        "file_size_bytes": int(getattr(file_stat, "st_size", 0) or 0),
        "mtime": mtime,
    }


def _normalize_report_listing_metadata(
    filename: str,
    metadata: Optional[Dict[str, Any]],
    file_stat: Optional[os.stat_result] = None,
    latest_alert_by_ip: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:

    if not isinstance(metadata, dict):

        return _build_lightweight_report_metadata(filename, file_stat, latest_alert_by_ip)

    file_path = _report_file_path(filename)
    normalized = dict(metadata)
    normalized["filename"] = filename
    normalized["absolute_path"] = file_path
    normalized["public_url"] = _report_public_url(filename)
    normalized["download_url"] = _report_download_url(filename)
    normalized["public_path"] = f"/reports/{quote(filename)}"
    normalized["file_size_bytes"] = int(
        getattr(file_stat, "st_size", normalized.get("file_size_bytes", 0)) or 0
    )
    normalized["mtime"] = float(getattr(file_stat, "st_mtime", normalized.get("mtime", 0.0)) or 0.0)

    if not normalized.get("source_ip"):
        normalized["source_ip"] = _derive_report_source_ip(filename)

    threat_intelligence = normalized.get("threat_intelligence", {}) or {}
    normalized["threat_intelligence"] = threat_intelligence
    normalized["threat_location"] = normalized.get("threat_location", threat_intelligence.get("location", ""))
    normalized["threat_city"] = normalized.get("threat_city", threat_intelligence.get("city", ""))
    normalized["threat_country"] = normalized.get("threat_country", threat_intelligence.get("country", ""))
    normalized["threat_isp"] = normalized.get("threat_isp", threat_intelligence.get("isp", ""))
    normalized["threat_usage_type"] = normalized.get("threat_usage_type", threat_intelligence.get("usage_type", ""))
    normalized["threat_abuse_score"] = normalized.get("threat_abuse_score", threat_intelligence.get("abuse_score"))
    normalized["threat_reputation"] = normalized.get("threat_reputation", threat_intelligence.get("vt_reputation"))
    normalized["threat_tags"] = normalized.get("threat_tags", threat_intelligence.get("malicious_tags", []))
    normalized["threat_latitude"] = normalized.get("threat_latitude", threat_intelligence.get("latitude"))
    normalized["threat_longitude"] = normalized.get("threat_longitude", threat_intelligence.get("longitude"))
    normalized["threat_map_url"] = normalized.get("threat_map_url", threat_intelligence.get("map_url", ""))
    normalized["threat_reputation_summary"] = normalized.get(
        "threat_reputation_summary",
        threat_intelligence.get("reputation_summary", ""),
    )

    status_profile = _resolve_operational_status(
        _as_float(normalized.get("confidence_score"), 0.0),
        raw_status=str(normalized.get("status", "")),
        blocked_by=str(normalized.get("blocked_by", "")),
        source=str(normalized.get("source", "")),
    )
    normalized["status"] = normalized.get("status", status_profile["status"])
    normalized["status_code"] = normalized.get("status_code", status_profile["status_code"])
    normalized["status_label"] = normalized.get("status_label", status_profile["status_label"])
    normalized["status_legacy"] = normalized.get("status_legacy", status_profile.get("status_legacy", ""))
    normalized["protocol"] = normalized.get("protocol", "")
    normalized["src_port"] = normalized.get("src_port", "--")
    normalized["dest_port"] = normalized.get("dest_port", "--")
    normalized["packet_details"] = normalized.get("packet_details", {})
    normalized["splunk_correlation"] = normalized.get("splunk_correlation", {})

    return normalized


def _rebuild_reports_index_snapshot(reason: str = "background") -> None:

    latest_alert_by_ip = {alert["src_ip"]: alert for alert in realtime_state.get_alerts()}
    rebuilt_payload: Dict[str, Dict[str, Any]] = {}
    existing_files = set()

    try:
        with os.scandir(REPORTS_DIR) as entries:
            for entry in entries:
                if not entry.is_file() or not entry.name.lower().endswith(".pdf"):
                    continue
                existing_files.add(entry.name)
                metadata = _load_report_metadata(entry.name, latest_alert_by_ip)
                try:
                    file_stat = entry.stat()
                    metadata["mtime"] = float(file_stat.st_mtime)
                    metadata["file_size_bytes"] = int(file_stat.st_size)
                except OSError:
                    metadata["mtime"] = float(metadata.get("mtime", 0.0) or 0.0)
                rebuilt_payload[entry.name] = metadata

        with REPORTS_INDEX_LOCK:
            current_payload = _read_reports_index(use_cache=False)
            merged_payload = {}
            for filename, metadata in current_payload.items():
                if filename in existing_files or os.path.exists(_report_file_path(filename)):
                    merged_payload[filename] = metadata
            merged_payload.update(rebuilt_payload)
            _replace_reports_index(merged_payload)

        with REPORTS_INDEX_REBUILD_LOCK:
            REPORTS_INDEX_REBUILD_STATE.update({
                "running": False,
                "last_finished": time.time(),
                "last_error": "",
                "last_reason": reason,
                "last_count": len(rebuilt_payload),
            })

    except Exception as exc:
        audit_event(f"reports index rebuild failed: {exc}", level="warning")
        with REPORTS_INDEX_REBUILD_LOCK:
            REPORTS_INDEX_REBUILD_STATE.update({
                "running": False,
                "last_finished": time.time(),
                "last_error": str(exc),
                "last_reason": reason,
            })


def _maybe_start_reports_index_rebuild(reason: str = "mobile-reports") -> None:

    if not REPORTS_INDEX_BACKGROUND_REBUILD:

        return

    now = time.time()
    with REPORTS_INDEX_REBUILD_LOCK:
        if REPORTS_INDEX_REBUILD_STATE.get("running"):
            return
        if (now - float(REPORTS_INDEX_REBUILD_STATE.get("last_started", 0.0) or 0.0)) < REPORTS_INDEX_REBUILD_MIN_INTERVAL_SECONDS:
            return
        REPORTS_INDEX_REBUILD_STATE.update({
            "running": True,
            "last_started": now,
            "last_error": "",
            "last_reason": reason,
        })

    threading.Thread(
        target=_rebuild_reports_index_snapshot,
        kwargs={"reason": reason},
        name="reports-index-rebuild",
        daemon=True,
    ).start()


def _collect_mobile_report_records(latest_alert_by_ip: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:

    index_payload = _read_reports_index()
    files_data: List[Dict[str, Any]] = []
    indexed_hits = 0
    pdf_count = 0

    if REPORTS_INDEX_TRUST_FOR_LISTING and len(index_payload) >= REPORTS_INDEX_DIRECT_MIN_ITEMS:
        for filename, indexed_metadata in index_payload.items():
            if not str(filename).lower().endswith(".pdf"):
                continue
            files_data.append(
                _normalize_report_listing_metadata(
                    filename,
                    indexed_metadata,
                    file_stat=None,
                    latest_alert_by_ip=latest_alert_by_ip,
                )
            )
        files_data.sort(key=lambda item: float(item.get("mtime", 0.0) or 0.0), reverse=True)
        return files_data

    with os.scandir(REPORTS_DIR) as entries:
        for entry in entries:
            if not entry.is_file() or not entry.name.lower().endswith(".pdf"):
                continue
            pdf_count += 1
            try:
                file_stat = entry.stat()
            except OSError:
                file_stat = None

            indexed_metadata = index_payload.get(entry.name)
            if indexed_metadata:
                indexed_hits += 1

            files_data.append(
                _normalize_report_listing_metadata(
                    entry.name,
                    indexed_metadata,
                    file_stat=file_stat,
                    latest_alert_by_ip=latest_alert_by_ip,
                )
            )

    if pdf_count and indexed_hits < pdf_count:
        _maybe_start_reports_index_rebuild(
            reason=f"mobile-reports-missing-indexed-metadata:{indexed_hits}/{pdf_count}"
        )

    files_data.sort(key=lambda item: float(item.get("mtime", 0.0) or 0.0), reverse=True)
    return files_data


def _mobile_reports_signature(limit: Optional[int] = None, offset: Optional[int] = None) -> Tuple[Any, ...]:

    try:
        index_stat = os.stat(REPORTS_INDEX_FILE)
        index_mtime = float(index_stat.st_mtime)
        index_size = int(index_stat.st_size)
    except OSError:
        index_mtime = 0.0
        index_size = -1

    try:
        reports_mtime = float(os.stat(REPORTS_DIR).st_mtime)
    except OSError:
        reports_mtime = 0.0

    page_limit = _coerce_page_limit(limit, MOBILE_DEFAULT_REPORT_LIMIT)
    page_offset = _coerce_page_offset(offset)
    return index_mtime, index_size, reports_mtime, page_limit, page_offset


def _format_mobile_reports_payload(files_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:

    return [
        {
            "report_id": item.get("report_id", ""),
            "filename": item["filename"],
            "url": item.get("public_url", ""),
            "download_url": item.get("download_url", ""),
            "public_path": item.get("public_path", ""),
            "confidence": item.get("confidence", ""),
            "confidence_score": item.get("confidence_score", 0.0),
            "status": item.get("status", ""),
            "status_code": item.get("status_code", ""),
            "status_label": item.get("status_label", ""),
            "status_legacy": item.get("status_legacy", ""),
            "report_type": item.get("report_type", ""),
            "severity": item.get("severity", ""),
            "attack_type": item.get("attack_type", ""),
            "source_ip": item.get("source_ip", ""),
            "destination_ip": item.get("destination_ip", ""),
            "created_at": item.get("created_at", ""),
            "timestamp": item.get("timestamp", item.get("created_at", "")),
            "protocol": item.get("protocol", ""),
            "src_port": item.get("src_port", "--"),
            "dest_port": item.get("dest_port", "--"),
            "packet_details": item.get("packet_details", {}),
            "splunk_correlation": item.get("splunk_correlation", {}),
            "file_size_bytes": item.get("file_size_bytes", 0),
            "threat_location": item.get("threat_location", ""),
            "threat_city": item.get("threat_city", ""),
            "threat_country": item.get("threat_country", ""),
            "threat_isp": item.get("threat_isp", ""),
            "threat_usage_type": item.get("threat_usage_type", ""),
            "threat_abuse_score": item.get("threat_abuse_score"),
            "threat_reputation": item.get("threat_reputation"),
            "threat_tags": item.get("threat_tags", []),
            "threat_latitude": item.get("threat_latitude"),
            "threat_longitude": item.get("threat_longitude"),
            "threat_map_url": item.get("threat_map_url", ""),
            "threat_reputation_summary": item.get("threat_reputation_summary", ""),
        }
        for item in files_data
    ]


def _get_mobile_reports_cached_response(signature: Tuple[Any, ...]) -> Optional[bytes]:

    now = time.time()
    with MOBILE_REPORTS_RESPONSE_LOCK:
        if (
            MOBILE_REPORTS_RESPONSE_CACHE.get("signature") == signature
            and (now - float(MOBILE_REPORTS_RESPONSE_CACHE.get("loaded_at", 0.0) or 0.0)) <= MOBILE_REPORTS_RESPONSE_CACHE_TTL_SECONDS
        ):
            content = MOBILE_REPORTS_RESPONSE_CACHE.get("content", b"")
            if isinstance(content, bytes) and content:
                return content
    return None


def _get_mobile_reports_stale_response(signature: Tuple[Any, ...]) -> Optional[bytes]:

    if MOBILE_REPORTS_STALE_WHILE_REVALIDATE_SECONDS <= 0:

        return None

    now = time.time()
    with MOBILE_REPORTS_RESPONSE_LOCK:
        cached_signature = MOBILE_REPORTS_RESPONSE_CACHE.get("signature")
        if not isinstance(cached_signature, tuple) or tuple(cached_signature[-2:]) != tuple(signature[-2:]):
            return None
        loaded_at = float(MOBILE_REPORTS_RESPONSE_CACHE.get("loaded_at", 0.0) or 0.0)
        if loaded_at <= 0:
            return None
        if (now - loaded_at) > MOBILE_REPORTS_STALE_WHILE_REVALIDATE_SECONDS:
            return None
        content = MOBILE_REPORTS_RESPONSE_CACHE.get("content", b"")
        if isinstance(content, bytes) and content:
            return content
    return None


def _set_mobile_reports_cached_response(signature: Tuple[Any, ...], content: bytes, count: int) -> None:

    with MOBILE_REPORTS_RESPONSE_LOCK:
        MOBILE_REPORTS_RESPONSE_CACHE.update({
            "loaded_at": time.time(),
            "signature": signature,
            "content": bytes(content),
            "count": int(count),
        })


def _refresh_mobile_reports_cache_sync(
    signature: Tuple[Any, ...],
    reason: str = "background",
    limit: Optional[int] = None,
    offset: Optional[int] = None,
) -> None:

    try:
        latest_alert_by_ip = {alert["src_ip"]: alert for alert in realtime_state.get_alerts()}
        files_data = _collect_mobile_report_records(latest_alert_by_ip)
        files_data = _mobile_page(files_data, limit, offset, MOBILE_DEFAULT_REPORT_LIMIT)
        payload = _format_mobile_reports_payload(files_data)
        content = orjson.dumps(payload)
        _set_mobile_reports_cached_response(signature, content, len(payload))
        with MOBILE_REPORTS_REFRESH_LOCK:
            MOBILE_REPORTS_REFRESH_STATE.update({
                "running": False,
                "last_finished": time.time(),
                "last_error": "",
            })
        audit_event(f"mobile reports cache refreshed: reason={reason} count={len(payload)} bytes={len(content)}", level="info")
    except Exception as exc:
        with MOBILE_REPORTS_REFRESH_LOCK:
            MOBILE_REPORTS_REFRESH_STATE.update({
                "running": False,
                "last_finished": time.time(),
                "last_error": str(exc),
            })
        audit_event(f"mobile reports cache refresh failed: {exc}", level="warning")


def _maybe_start_mobile_reports_cache_refresh(
    signature: Tuple[Any, ...],
    reason: str = "stale-revalidate",
    limit: Optional[int] = None,
    offset: Optional[int] = None,
) -> None:

    with MOBILE_REPORTS_REFRESH_LOCK:
        if MOBILE_REPORTS_REFRESH_STATE.get("running"):
            return
        MOBILE_REPORTS_REFRESH_STATE.update({
            "running": True,
            "last_started": time.time(),
            "last_error": "",
        })

    delay = max(0.0, float(MOBILE_REPORTS_REFRESH_DELAY_SECONDS))

    def _start_refresh() -> None:
        _refresh_mobile_reports_cache_sync(signature, reason=reason, limit=limit, offset=offset)

    if delay > 0:
        timer = threading.Timer(delay, _start_refresh)
        timer.daemon = True
        timer.name = "mobile-reports-cache-refresh-delay"
        timer.start()
        return

    threading.Thread(
        target=_start_refresh,
        name="mobile-reports-cache-refresh",
        daemon=True,
    ).start()



class LocalEventBroker:

    def __init__(self) -> None:

        self._lock = threading.RLock()

        self._queues: set[asyncio.Queue[str]] = set()

        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._dropped_events_total = 0
        self._published_events_total = 0
        self._history: deque[str] = deque(maxlen=max(0, int(LOCAL_BROKER_REPLAY_MAX)))


    def attach_loop(self, loop: asyncio.AbstractEventLoop) -> None:

        self._loop = loop


    def subscribe(self, *, replay_recent: bool = True) -> asyncio.Queue[str]:

        queue_obj: asyncio.Queue[str] = asyncio.Queue(maxsize=max(10, int(LOCAL_BROKER_QUEUE_MAX)))

        with self._lock:

            self._queues.add(queue_obj)
            history = tuple(self._history) if replay_recent else ()

        for payload_text in history[-queue_obj.maxsize:]:
            try:
                queue_obj.put_nowait(payload_text)
            except asyncio.QueueFull:
                break

        return queue_obj


    def unsubscribe(self, queue_obj: asyncio.Queue[str]) -> None:

        with self._lock:

            self._queues.discard(queue_obj)


    def publish(self, payload_text: str) -> None:

        with self._lock:

            queues = tuple(self._queues)

            loop = self._loop
            self._published_events_total += 1
            if self._history.maxlen:
                self._history.append(payload_text)


        if not queues or loop is None or loop.is_closed():

            return


        def _dispatch() -> None:
            dropped = 0
            for queue_obj in queues:
                while queue_obj.full():
                    try:
                        queue_obj.get_nowait()
                        dropped += 1
                    except asyncio.QueueEmpty:
                        break

                try:
                    queue_obj.put_nowait(payload_text)
                except asyncio.QueueFull:
                    audit_event("local event broker queue full; latest event dropped", level="warning")
                    dropped += 1

            if dropped:
                with self._lock:
                    self._dropped_events_total += dropped


        loop.call_soon_threadsafe(_dispatch)


    def metrics(self) -> Dict[str, Any]:
        with self._lock:
            queues = tuple(self._queues)
            depths = [q.qsize() for q in queues] if queues else []
            return {
                "subscribers": len(queues),
                "queue_max": int(getattr(next(iter(queues), None), "maxsize", 0) or LOCAL_BROKER_QUEUE_MAX) if queues else int(LOCAL_BROKER_QUEUE_MAX),
                "queue_depth_max_current": max(depths) if depths else 0,
                "queue_depth_sum": sum(depths) if depths else 0,
                "published_events_total": int(self._published_events_total),
                "dropped_events_total": int(self._dropped_events_total),
                "replay_depth": len(self._history),
                "replay_max": int(self._history.maxlen or 0),
            }



local_event_broker = LocalEventBroker()


class WebSocketMetrics:
    """Lightweight, thread-safe websocket metrics (additive)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active_clients = 0
        self._connections_total = 0
        self._disconnects_total = 0
        self._reconnects_total = 0
        self._client_seen_counts: Dict[str, int] = {}

        self._snapshot_bytes_last = 0
        self._snapshot_send_ms_last = 0.0

        self._send_count = 0
        self._send_ms_total = 0.0
        self._send_ms_last = 0.0
        self._send_ms_max = 0.0
        self._send_timeouts_total = 0
        self._send_errors_total = 0

    def on_connect(self, client_key: str) -> None:
        with self._lock:
            self._connections_total += 1
            self._active_clients += 1
            count = int(self._client_seen_counts.get(client_key, 0) or 0) + 1
            self._client_seen_counts[client_key] = count
            if count > 1:
                self._reconnects_total += 1

    def on_disconnect(self, client_key: str) -> None:
        with self._lock:
            self._disconnects_total += 1
            self._active_clients = max(0, self._active_clients - 1)

    def on_snapshot_sent(self, snapshot_bytes: int, send_ms: float) -> None:
        with self._lock:
            self._snapshot_bytes_last = int(snapshot_bytes)
            self._snapshot_send_ms_last = float(send_ms)

    def on_send_ok(self, send_ms: float) -> None:
        with self._lock:
            self._send_count += 1
            self._send_ms_last = float(send_ms)
            self._send_ms_total += float(send_ms)
            if send_ms > self._send_ms_max:
                self._send_ms_max = float(send_ms)

    def on_send_timeout(self) -> None:
        with self._lock:
            self._send_timeouts_total += 1

    def on_send_error(self) -> None:
        with self._lock:
            self._send_errors_total += 1

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            avg_ms = (self._send_ms_total / max(1, self._send_count)) if self._send_count else 0.0
            return {
                "active_clients": int(self._active_clients),
                "connections_total": int(self._connections_total),
                "disconnects_total": int(self._disconnects_total),
                "reconnects_total": int(self._reconnects_total),
                "snapshot_last_bytes": int(self._snapshot_bytes_last),
                "snapshot_send_ms_last": float(self._snapshot_send_ms_last),
                "send_latency_ms": {
                    "last": float(self._send_ms_last),
                    "avg": float(avg_ms),
                    "max": float(self._send_ms_max),
                    "count": int(self._send_count),
                },
                "send_timeouts_total": int(self._send_timeouts_total),
                "send_errors_total": int(self._send_errors_total),
            }


ws_metrics = WebSocketMetrics()

# Cache the websocket snapshot payload for a short TTL to prevent "snapshot stampedes"
# during multi-client connect storms (keeps the event loop responsive).
_ws_snapshot_cache_lock = threading.Lock()
_ws_snapshot_cache: Dict[str, Any] = {
    "built_at": 0.0,
    "text": "",
    "bytes": 0,
    "limits": None,
    "effective_limits": None,
}



if REDIS_PACKAGE_AVAILABLE:

    redis_client = redis.Redis(
        host=REDIS_HOST,
        port=REDIS_PORT,
        decode_responses=True,
        socket_timeout=max(0.05, float(REDIS_SOCKET_TIMEOUT_SECONDS)),
        socket_connect_timeout=max(0.05, float(REDIS_SOCKET_TIMEOUT_SECONDS)),
    )

    redis_async_client = redis_async.Redis(
        host=REDIS_HOST,
        port=REDIS_PORT,
        decode_responses=True,
        socket_timeout=max(0.05, float(REDIS_SOCKET_TIMEOUT_SECONDS)),
        socket_connect_timeout=max(0.05, float(REDIS_SOCKET_TIMEOUT_SECONDS)),
    )

else:

    redis_client = None

    redis_async_client = None

    audit_event("redis package not installed; using local event broker fallback only", level="warning")


def _redis_backoff_active() -> bool:
    now = time.monotonic()
    with REDIS_BACKOFF_LOCK:
        return now < float(REDIS_BACKOFF_STATE.get("until", 0.0) or 0.0)


def _mark_redis_unavailable(reason: Any, context: str = "redis") -> None:
    now = time.monotonic()
    with REDIS_BACKOFF_LOCK:
        REDIS_BACKOFF_STATE["until"] = now + REDIS_FAILURE_BACKOFF_SECONDS
        last_log = float(REDIS_BACKOFF_STATE.get("last_log", 0.0) or 0.0)
        should_log = (now - last_log) >= REDIS_FAILURE_LOG_INTERVAL_SECONDS
        if should_log:
            REDIS_BACKOFF_STATE["last_log"] = now
    if should_log:
        audit_event(
            f"{context} unavailable; local websocket broker active during redis backoff: {reason}",
            level="warning",
        )


def _mark_redis_available() -> None:
    with REDIS_BACKOFF_LOCK:
        REDIS_BACKOFF_STATE["until"] = 0.0



def _default_stats() -> Dict[str, Any]:

    stats = {

        "total_requests": 0,

        "normal_requests": 0,

        "threat_requests": 0,

        "total": 0,

        "normal": 0,

        "threats": 0,

        "last_ai_confidence": 0.0,

        "last_attack_detected_at": None,

        "attack_breakdown": {attack_type: 0 for attack_type in ENTERPRISE_ATTACK_TYPES},

    }

    for stat_key in ATTACK_STAT_KEYS.values():

        stats[stat_key] = 0

    return stats


def _retained_alert_key(alert: Dict[str, Any]) -> str:
    alert_id = str(alert.get("alert_id", "") or "").strip()
    if alert_id:
        return alert_id
    return "|".join(
        [
            str(alert.get("src_ip", "") or "").strip(),
            str(alert.get("event_ts", alert.get("time", "")) or "").strip(),
            str(alert.get("attack_type", "") or "").strip(),
            str(alert.get("source", "") or "").strip(),
        ]
    )


def _is_blocked_status(alert: Dict[str, Any]) -> bool:
    status_code = _normalize_status_token(alert.get("status_code"))
    status = _normalize_status_token(alert.get("status"))
    blocked_by = _normalize_status_token(alert.get("blocked_by"))
    return (
        status_code.startswith("blocked")
        or "blocked" in status
        or "splunk enforcement" in status
        or "splunk" in blocked_by
    )


class RealtimeState:

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._write_lock = threading.Lock()
        self._persistence_dir = os.path.join(BASE_DIR, "persistence")
        self._persistence_file = os.path.join(self._persistence_dir, "realtime_state.json")
        os.makedirs(self._persistence_dir, exist_ok=True)

        self._alerts: deque[Dict[str, Any]] = deque(maxlen=MAX_ALERT_ROWS)
        self._logs: deque[Dict[str, Any]] = deque(maxlen=MAX_LOG_ROWS)
        self._splunk_alerts: deque[Dict[str, Any]] = deque(maxlen=MAX_SPLUNK_ALERT_ROWS)
        self._blocked_alerts: deque[Dict[str, Any]] = deque(maxlen=MAX_BLOCKED_ALERT_ROWS)
        self._user_logins: deque[Dict[str, Any]] = deque(maxlen=100)
        self._login_failures: deque[Dict[str, Any]] = deque(maxlen=100)
        self._stats = _default_stats()
        self._save_timer: Optional[threading.Timer] = None
        self._save_dirty = False
        self._flush_in_progress = False

        self.load_from_disk()

    def _build_persistence_payload_locked(self) -> Dict[str, Any]:
        return {
            "alerts": list(self._alerts),
            "logs": list(self._logs),
            "splunk_alerts": list(self._splunk_alerts),
            "blocked_alerts": list(self._blocked_alerts),
            "user_logins": list(self._user_logins),
            "login_failures": list(self._login_failures),
            "stats": self._stats,
        }

    def _write_persistence_snapshot(self, data: Dict[str, Any]) -> None:
        with self._write_lock:
            tmp_path = f"{self._persistence_file}.tmp"
            try:
                with open(tmp_path, "wb") as handle:
                    handle.write(orjson.dumps(data))
                os.replace(tmp_path, self._persistence_file)
            except Exception as e:
                logging.error(f"[PERSISTENCE] Failed to save state: {e}")
                try:
                    if os.path.exists(tmp_path):
                        os.remove(tmp_path)
                except Exception as _e:
                    logging.error(f"[SYSTEM_HARDENING] Suppressed exception: {_e}", exc_info=True)

    def save_to_disk(self, immediate: bool = False) -> None:
        if immediate:
            with self._lock:
                self._save_dirty = False
                if self._save_timer is not None and self._save_timer.is_alive():
                    try:
                        self._save_timer.cancel()
                    except Exception:
                        pass
                    self._save_timer = None
                payload = self._build_persistence_payload_locked()
            self._write_persistence_snapshot(payload)
            return

        with self._lock:
            # Mark dirty and rely on the debouncer to flush.
            self._save_dirty = True

            # If a flush is already scheduled or running, do not create a new Timer thread.
            if self._flush_in_progress:
                return
            if self._save_timer is not None and self._save_timer.is_alive():
                return

            delay = max(STATE_SAVE_DEBOUNCE_SECONDS, 0.05)
            self._save_timer = threading.Timer(delay, self.flush_to_disk)
            self._save_timer.daemon = True
            self._save_timer.start()

    def flush_to_disk(self) -> None:
        delay = max(STATE_SAVE_DEBOUNCE_SECONDS, 0.05)
        with self._lock:
            if self._flush_in_progress:
                return
            self._flush_in_progress = True
            payload = self._build_persistence_payload_locked()
            # This flush covers all mutations up to the snapshot moment.
            self._save_dirty = False

        try:
            self._write_persistence_snapshot(payload)
        finally:
            with self._lock:
                self._flush_in_progress = False
                self._save_timer = None

                # If more mutations happened during the write, schedule one more debounced flush.
                if self._save_dirty:
                    self._save_timer = threading.Timer(delay, self.flush_to_disk)
                    self._save_timer.daemon = True
                    self._save_timer.start()

    def load_from_disk(self) -> None:
        if not os.path.exists(self._persistence_file):
            return
        try:
            with open(self._persistence_file, "rb") as handle:
                data = orjson.loads(handle.read())
                self._alerts.extend(data.get("alerts", []))
                self._logs.extend(data.get("logs", []))
                self._splunk_alerts.extend(data.get("splunk_alerts", []))
                self._blocked_alerts.extend(data.get("blocked_alerts", []))
                self._user_logins.extend(data.get("user_logins", []))
                self._login_failures.extend(data.get("login_failures", []))
                self._stats.update(data.get("stats", {}))
            logging.info(f"[PERSISTENCE] Loaded state from disk. Logs: {len(self._logs)}, Logins: {len(self._user_logins)}")
        except Exception as e:
            logging.error(f"[PERSISTENCE] Failed to load state: {e}")

    def _upsert_retained_alert_locked(self, bucket: deque[Dict[str, Any]], alert: Dict[str, Any]) -> None:
        candidate = dict(alert)
        candidate_key = _retained_alert_key(candidate)
        for index, existing in enumerate(bucket):
            if _retained_alert_key(existing) == candidate_key:
                bucket[index] = candidate
                return
        bucket.append(candidate)

    def _sync_retained_alert_locked(self, alert: Dict[str, Any]) -> None:
        source = _normalize_status_token(alert.get("source"))
        if "splunk" in source:
            self._upsert_retained_alert_locked(self._splunk_alerts, alert)
        if _is_blocked_status(alert):
            self._upsert_retained_alert_locked(self._blocked_alerts, alert)

    def _append_operational_log_locked(self, log_entry: Dict[str, Any]) -> None:
        if log_entry:
            self._logs.append(dict(log_entry))

    def record_event(

        self,

        *,

        event_type: str,

        log_entry: Dict[str, Any],

        ai_confidence: float,

        attack_detected_at: Optional[str] = None,

        alert: Optional[Dict[str, Any]] = None,

        attack_type: Optional[str] = None,

        return_snapshot: bool = False,

    ) -> Dict[str, Any]:

        with self._lock:

            self._stats["total_requests"] += 1

            self._stats["total"] = self._stats["total_requests"]


            if event_type == "threat":

                self._stats["last_ai_confidence"] = ai_confidence
                self._stats["threat_requests"] += 1

                self._stats["threats"] = self._stats["threat_requests"]

                if attack_detected_at:

                    self._stats["last_attack_detected_at"] = attack_detected_at

                if attack_type:

                    self._stats["attack_breakdown"][attack_type] = (

                        self._stats["attack_breakdown"].get(attack_type, 0) + 1

                    )

                    mapped_key = ATTACK_STAT_KEYS.get(attack_type)

                    if mapped_key:

                        self._stats[mapped_key] = self._stats.get(mapped_key, 0) + 1

                if alert:

                    self._alerts.append(dict(alert))
                    self._sync_retained_alert_locked(alert)

            else:

                self._stats["normal_requests"] += 1

                self._stats["normal"] = self._stats["normal_requests"]


            self._stats["normal"] = self._stats["normal_requests"]

            self._stats["threats"] = self._stats["threat_requests"]

            self._append_operational_log_locked(log_entry)
            self.save_to_disk()
            if return_snapshot:
                # Expensive: builds normalized full-history snapshot. Only do this when explicitly requested.
                return self.snapshot()

            # Cheap return payload (keeps old call sites working without forcing a full snapshot build).
            return {"status": "ok", "stats": dict(self._stats)}


    def record_login(self, login_data: Dict[str, Any]) -> None:
        with self._lock:
            self._user_logins.append(dict(login_data))
            self.save_to_disk()

    def record_login_failure(self, failure_data: Dict[str, Any]) -> None:
        with self._lock:
            self._login_failures.append(dict(failure_data))
            self.save_to_disk()

    def append_operational_log(self, log_entry: Dict[str, Any]) -> None:
        with self._lock:
            self._append_operational_log_locked(log_entry)
            self.save_to_disk()

    def record_response_event(self, alert: Dict[str, Any], log_entry: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._alerts.append(dict(alert))
            self._sync_retained_alert_locked(alert)
            self._append_operational_log_locked(log_entry)
            self._stats["total_requests"] += 1
            self._stats["total"] = self._stats["total_requests"]
            self._stats["threat_requests"] += 1
            self._stats["threats"] = self._stats["threat_requests"]
            attack_type = str(alert.get("attack_type") or "").strip()
            if attack_type:
                self._stats["attack_breakdown"][attack_type] = (
                    self._stats["attack_breakdown"].get(attack_type, 0) + 1
                )
                mapped_key = ATTACK_STAT_KEYS.get(attack_type)
                if mapped_key:
                    self._stats[mapped_key] = self._stats.get(mapped_key, 0) + 1
            self.save_to_disk()
            return {"status": "ok", "stats": dict(self._stats)}

    def record_manual_block(self, alert: Dict[str, Any], log_entry: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._alerts.append(dict(alert))
            self._sync_retained_alert_locked(alert)
            self._append_operational_log_locked(log_entry)
            self.save_to_disk()
            return {"status": "ok", "stats": dict(self._stats)}



    def snapshot(self) -> Dict[str, Any]:

        with self._lock:
            def _normalize_alert_collection(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
                normalized_alerts: List[Dict[str, Any]] = []
                for item in items:
                    alert_copy = dict(item)
                    if alert_copy.get("status"):
                        status_profile = _resolve_operational_status(
                            float(alert_copy.get("confidence_score", 0.0)),
                            raw_status=str(alert_copy.get("status", "")),
                            blocked_by=str(alert_copy.get("blocked_by", "")),
                            source=str(alert_copy.get("source", "")),
                        )
                        alert_copy.setdefault("status_code", status_profile["status_code"])
                        alert_copy.setdefault("status_label", status_profile["status_label"])
                        alert_copy.setdefault("status_legacy", status_profile.get("status_legacy", ""))
                        alert_copy.setdefault("report_type", status_profile.get("report_type", ""))
                    normalized_alerts.append(alert_copy)
                return normalized_alerts

            normalized_alerts = _normalize_alert_collection(list(self._alerts))
            normalized_splunk_alerts = _normalize_alert_collection(list(self._splunk_alerts))
            normalized_blocked_alerts = _normalize_alert_collection(list(self._blocked_alerts))

            normalized_logs: List[Dict[str, Any]] = []
            for item in self._logs:
                alert_copy = dict(item)
                if alert_copy.get("type") == "threat":
                    status_profile = _resolve_operational_status(
                        float(alert_copy.get("confidence_score", 0.0)),
                        raw_status=str(alert_copy.get("status", "")),
                        blocked_by=str(alert_copy.get("blocked_by", "")),
                        source=str(alert_copy.get("source", "")),
                    )
                    alert_copy.setdefault("status_code", status_profile["status_code"])
                    alert_copy.setdefault("status_label", status_profile["status_label"])
                    alert_copy.setdefault("status_legacy", status_profile.get("status_legacy", ""))
                normalized_logs.append(alert_copy)

            last_attack = self._stats.get("last_attack_detected_at")
            if not last_attack:
                for alert_item in reversed(normalized_alerts):
                    last_attack = alert_item.get("time") or alert_item.get("event_ts")
                    if last_attack:
                        break

            if last_attack:

                try:

                    last_dt = _parse_timestamp_to_utc(last_attack)
                    if last_dt is None:
                        raise ValueError("unparseable last_attack_detected_at")
                    last_ts = pd.Timestamp(last_dt)

                    if (pd.Timestamp.now(tz="UTC") - last_ts) > pd.Timedelta(seconds=5):

                        self._stats["last_ai_confidence"] = 0.0

                except Exception as _e:

                    logging.error(f"[SYSTEM_HARDENING] Suppressed exception: {_e}", exc_info=True)


            return {
                "alerts": normalized_alerts,
                "logs": normalized_logs,
                "splunk_alerts": normalized_splunk_alerts,
                "blocked_alerts": normalized_blocked_alerts,
                "user_logins": [dict(item) for item in self._user_logins],
                "login_failures": [dict(item) for item in self._login_failures],
                "stats": {


                    **{key: value for key, value in self._stats.items() if key != "attack_breakdown"},
                    "last_attack_detected_at": last_attack,

                    "attack_breakdown": dict(self._stats["attack_breakdown"]),

                },

            }


    def snapshot_compact(
        self,
        *,
        max_alerts: int = WS_SNAPSHOT_MAX_ALERTS,
        max_logs: int = WS_SNAPSHOT_MAX_LOGS,
        max_splunk_alerts: int = WS_SNAPSHOT_MAX_SPLUNK_ALERTS,
        max_blocked_alerts: int = WS_SNAPSHOT_MAX_BLOCKED_ALERTS,
        max_user_logins: int = WS_SNAPSHOT_MAX_USER_LOGINS,
        max_login_failures: int = WS_SNAPSHOT_MAX_LOGIN_FAILURES,
    ) -> Dict[str, Any]:
        """Produce a compact snapshot for websocket handshakes.

        This avoids sending the full 5000-row history on every websocket connect, which can cause
        handshake timeouts and multi-client collapse. It preserves the existing snapshot schema.
        """
        import itertools

        max_alerts = max(0, min(int(max_alerts), MAX_ALERT_ROWS))
        max_logs = max(0, min(int(max_logs), MAX_LOG_ROWS))
        max_splunk_alerts = max(0, min(int(max_splunk_alerts), MAX_SPLUNK_ALERT_ROWS))
        max_blocked_alerts = max(0, min(int(max_blocked_alerts), MAX_BLOCKED_ALERT_ROWS))
        max_user_logins = max(0, min(int(max_user_logins), 1000))
        max_login_failures = max(0, min(int(max_login_failures), 1000))

        def _tail(items: deque, limit: int) -> List[Dict[str, Any]]:
            if limit <= 0:
                return []
            start = max(0, len(items) - limit)
            return [dict(item) for item in itertools.islice(items, start, None)]

        with self._lock:
            def _normalize_alert_collection(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
                normalized_alerts: List[Dict[str, Any]] = []
                for item in items:
                    alert_copy = dict(item)
                    if alert_copy.get("status"):
                        status_profile = _resolve_operational_status(
                            float(alert_copy.get("confidence_score", 0.0)),
                            raw_status=str(alert_copy.get("status", "")),
                            blocked_by=str(alert_copy.get("blocked_by", "")),
                            source=str(alert_copy.get("source", "")),
                        )
                        alert_copy.setdefault("status_code", status_profile["status_code"])
                        alert_copy.setdefault("status_label", status_profile["status_label"])
                        alert_copy.setdefault("status_legacy", status_profile.get("status_legacy", ""))
                        alert_copy.setdefault("report_type", status_profile.get("report_type", ""))
                    normalized_alerts.append(alert_copy)
                return normalized_alerts

            alerts = _tail(self._alerts, max_alerts)
            logs = _tail(self._logs, max_logs)
            splunk_alerts = _tail(self._splunk_alerts, max_splunk_alerts)
            blocked_alerts = _tail(self._blocked_alerts, max_blocked_alerts)
            user_logins = _tail(self._user_logins, max_user_logins)
            login_failures = _tail(self._login_failures, max_login_failures)

            normalized_alerts = _normalize_alert_collection(alerts)
            normalized_splunk_alerts = _normalize_alert_collection(splunk_alerts)
            normalized_blocked_alerts = _normalize_alert_collection(blocked_alerts)

            normalized_logs: List[Dict[str, Any]] = []
            for item in logs:
                log_copy = dict(item)
                if log_copy.get("type") == "threat":
                    status_profile = _resolve_operational_status(
                        float(log_copy.get("confidence_score", 0.0)),
                        raw_status=str(log_copy.get("status", "")),
                        blocked_by=str(log_copy.get("blocked_by", "")),
                        source=str(log_copy.get("source", "")),
                    )
                    log_copy.setdefault("status_code", status_profile["status_code"])
                    log_copy.setdefault("status_label", status_profile["status_label"])
                    log_copy.setdefault("status_legacy", status_profile.get("status_legacy", ""))
                normalized_logs.append(log_copy)

            last_attack = self._stats.get("last_attack_detected_at")
            if not last_attack:
                for alert_item in reversed(normalized_alerts):
                    last_attack = alert_item.get("time") or alert_item.get("event_ts")
                    if last_attack:
                        break

            return {
                "alerts": normalized_alerts,
                "logs": normalized_logs,
                "splunk_alerts": normalized_splunk_alerts,
                "blocked_alerts": normalized_blocked_alerts,
                "user_logins": user_logins,
                "login_failures": login_failures,
                "stats": {
                    **{key: value for key, value in self._stats.items() if key != "attack_breakdown"},
                    "last_attack_detected_at": last_attack,
                    "attack_breakdown": dict(self._stats["attack_breakdown"]),
                },
            }


    def get_alerts(self) -> List[Dict[str, Any]]:

        return self.snapshot()["alerts"]


    def get_logs(self) -> List[Dict[str, Any]]:

        return self.snapshot()["logs"]


    def get_stats(self) -> Dict[str, Any]:

        return self.snapshot()["stats"]


    def update_alert_report_url(self, alert_id: str, report_url: str) -> Optional[Dict[str, Any]]:

        with self._lock:

            for alert in reversed(self._alerts):

                if alert.get("alert_id") == alert_id:

                    alert["report_url"] = report_url
                    self._sync_retained_alert_locked(alert)
                    self.save_to_disk()

                    return dict(alert)

        return None


    def mark_alert_blocked(self, ip_address: str, status: str, blocked_by: str = "Human") -> List[Dict[str, Any]]:

        updated: List[Dict[str, Any]] = []

        with self._lock:

            for alert in self._alerts:

                if alert.get("src_ip") == ip_address:
                    status_profile = _resolve_operational_status(
                        float(alert.get("confidence_score", 0.0)),
                        raw_status=status,
                        blocked_by=blocked_by,
                        source=str(alert.get("source", "")),
                    )
                    alert["status"] = status_profile["status"]
                    alert["status_code"] = status_profile["status_code"]
                    alert["status_label"] = status_profile["status_label"]
                    alert["status_legacy"] = status_profile.get("status_legacy", "")
                    alert["report_type"] = status_profile.get("report_type", alert.get("report_type", ""))
                    alert["blocked_by"] = status_profile["blocked_by"] or blocked_by

                    self._sync_retained_alert_locked(alert)
                    updated.append(dict(alert))

            if updated:
                self.save_to_disk()

        return updated


    def latest_alert_for_ip(self, ip_address: str) -> Optional[Dict[str, Any]]:

        with self._lock:

            for collection in (self._alerts, self._blocked_alerts, self._splunk_alerts):
                for alert in reversed(collection):

                    if alert.get("src_ip") == ip_address:
                        return dict(alert)

        return None



realtime_state = RealtimeState()


app = FastAPI(

    title="MedaShieldSOC Engine v4.0",

    description="Streaming AI Threat Detection (Redis + WebSockets)",

    version="4.0.0",

)

app.add_middleware(

    CORSMiddleware,

    allow_origins=CORS_ALLOW_ORIGINS,

    allow_credentials=True,

    allow_methods=["*"],

    allow_headers=["*"],

)

app.add_middleware(GZipMiddleware, minimum_size=1024, compresslevel=5)

app.mount("/reports", StaticFiles(directory=REPORTS_DIR), name="reports")

def _client_rate_limit_key(request: Request) -> str:

    forwarded_for = request.headers.get("x-forwarded-for", "")
    client_ip = forwarded_for.split(",", 1)[0].strip() if forwarded_for else ""
    if not client_ip and request.client:
        client_ip = request.client.host
    return f"{client_ip or 'unknown'}:{request.url.path}"


def _is_rate_limit_exempt(path: str) -> bool:

    return (
        path.startswith("/health")
        or path == "/metrics/ws"
        or path.startswith("/reports/")
        or path.startswith("/mobile/reports/download/")
    )


def _check_rate_limit(request: Request) -> Tuple[bool, int]:

    if not RATE_LIMIT_ENABLED or _is_rate_limit_exempt(request.url.path):
        return True, 0

    now = time.time()
    window_start = now - 60.0
    key = _client_rate_limit_key(request)

    with RATE_LIMIT_LOCK:
        bucket = RATE_LIMIT_BUCKETS.setdefault(key, deque())
        while bucket and float(bucket[0]) < window_start:
            bucket.popleft()
        if len(bucket) >= RATE_LIMIT_PER_MINUTE:
            retry_after = max(1, int(60 - (now - float(bucket[0])))) if bucket else 60
            return False, retry_after
        bucket.append(now)

        if len(RATE_LIMIT_BUCKETS) > 2000:
            stale_keys = [
                bucket_key
                for bucket_key, values in RATE_LIMIT_BUCKETS.items()
                if not values or float(values[-1]) < window_start
            ]
            for bucket_key in stale_keys[:500]:
                RATE_LIMIT_BUCKETS.pop(bucket_key, None)

    return True, 0


def _allow_splunk_inline_processing() -> Tuple[bool, int]:

    global SPLUNK_ALERT_BACKPRESSURE_TOTAL

    limit = int(SPLUNK_ALERT_INLINE_PROCESS_LIMIT_PER_MINUTE)
    if limit <= 0:
        return True, int(SPLUNK_ALERT_BACKPRESSURE_TOTAL)

    now = time.time()
    window_start = now - 60.0

    with RATE_LIMIT_LOCK:
        while SPLUNK_ALERT_INLINE_WINDOW and float(SPLUNK_ALERT_INLINE_WINDOW[0]) < window_start:
            SPLUNK_ALERT_INLINE_WINDOW.popleft()
        if len(SPLUNK_ALERT_INLINE_WINDOW) >= limit:
            SPLUNK_ALERT_BACKPRESSURE_TOTAL += 1
            return False, int(SPLUNK_ALERT_BACKPRESSURE_TOTAL)
        SPLUNK_ALERT_INLINE_WINDOW.append(now)
        return True, int(SPLUNK_ALERT_BACKPRESSURE_TOTAL)


def _requires_internal_auth(request: Request) -> bool:

    if not AUTH_REQUIRED:
        return False

    path = request.url.path
    if path.startswith("/health") or path == "/metrics/ws":
        return False

    protected_paths = {
        "/predict",
        "/predict_batch",
        "/splunk-alert",
        "/user_login",
        "/login_failure",
        "/Privilege_Escalation",
        "/privilege-escalation",
    }
    if path in protected_paths:
        return True

    return request.method.upper() not in {"GET", "HEAD", "OPTIONS"}


def _request_has_valid_internal_token(request: Request) -> bool:

    if not AUTH_TOKEN:
        return False

    supplied = request.headers.get("x-sentraiq-token", "").strip()
    auth_header = request.headers.get("authorization", "").strip()
    if auth_header.lower().startswith("bearer "):
        supplied = auth_header[7:].strip()

    return bool(supplied and supplied == AUTH_TOKEN)


def _base64url_decode(value: str) -> bytes:

    padding = "=" * ((4 - (len(value) % 4)) % 4)
    return base64.urlsafe_b64decode((value + padding).encode("ascii"))


def _verify_dashboard_session_token(token: str) -> Optional[Dict[str, Any]]:

    if not token or "." not in token or not WS_AUTH_SECRET:
        return None

    try:
        encoded_payload, supplied_signature = token.rsplit(".", 1)
        expected_signature = base64.urlsafe_b64encode(
            hmac.new(
                WS_AUTH_SECRET.encode("utf-8"),
                encoded_payload.encode("utf-8"),
                hashlib.sha256,
            ).digest()
        ).decode("ascii").rstrip("=")

        if not hmac.compare_digest(expected_signature, supplied_signature):
            return None

        payload = json.loads(_base64url_decode(encoded_payload).decode("utf-8"))
        if not isinstance(payload, dict):
            return None

        exp = int(payload.get("exp", 0) or 0)
        if exp and exp < int(time.time()):
            return None

        role = str(payload.get("role", "") or "").strip()
        if role not in {"admin", "analyst", "viewer"}:
            return None

        username = str(payload.get("username", "") or "").strip()
        if not username:
            return None

        return payload
    except Exception:
        return None


def _websocket_query_token(websocket: WebSocket) -> str:

    token = ""
    try:
        token = str(websocket.query_params.get("token", "") or "").strip()
    except Exception:
        token = ""

    if token:
        return token

    try:
        auth_header = str(websocket.headers.get("authorization", "") or "").strip()
        if auth_header.lower().startswith("bearer "):
            return auth_header[7:].strip()
    except Exception:
        return ""

    return ""


def _verify_websocket_auth(websocket: WebSocket) -> Optional[Dict[str, Any]]:

    token = _websocket_query_token(websocket)
    if not token and not WS_AUTH_REQUIRED:
        return {"username": "legacy-dashboard", "role": "legacy", "displayName": "Legacy Dashboard"}

    verified = _verify_dashboard_session_token(token)
    if verified:
        return verified

    return None


def _redact_for_log(value: Any) -> Any:

    sensitive_fragments = ("token", "secret", "password", "apikey", "api_key", "authorization", "key")
    if isinstance(value, dict):
        redacted = {}
        for key, item in value.items():
            key_text = str(key).lower()
            if any(fragment in key_text for fragment in sensitive_fragments):
                redacted[key] = "[REDACTED]"
            else:
                redacted[key] = _redact_for_log(item)
        return redacted
    if isinstance(value, list):
        return [_redact_for_log(item) for item in value[:50]]
    return value


def _format_payload_for_safe_log(body: bytes) -> str:

    if not API_PAYLOAD_TRACE_ENABLED:
        return f"[payload redacted; bytes={len(body)}]"

    try:
        parsed = orjson.loads(body)
        return orjson.dumps(_redact_for_log(parsed)).decode("utf-8")[:1000]
    except Exception:
        return body.decode("utf-8", errors="replace")[:1000]


@app.middleware("http")
async def production_guardrails(request: Request, call_next):

    if REQUEST_LIMIT_ENABLED:
        content_length = request.headers.get("content-length")
        try:
            if content_length is not None and int(content_length) > REQUEST_MAX_BODY_BYTES:
                return JSONResponse(
                    status_code=413,
                    content={"detail": "Request body too large"},
                )
        except ValueError:
            return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length"})

    rate_ok, retry_after = _check_rate_limit(request)
    if not rate_ok:
        return JSONResponse(
            status_code=429,
            content={"detail": "Rate limit exceeded"},
            headers={"Retry-After": str(retry_after)},
        )

    if _requires_internal_auth(request) and not _request_has_valid_internal_token(request):
        return JSONResponse(status_code=401, content={"detail": "Unauthorized"})

    return await call_next(request)


@app.middleware("http")
async def trace_splunk_requests(request: Request, call_next):
    # Only trace POST requests for Splunk diagnostics
    if request.method == "POST":
        try:
            body = await request.body()
            splunk_endpoint_logger.info(f"Incoming request: {request.method} {request.url.path}")
            if request.url.path in [
                "/predict_batch",
                "/splunk-alert",
                "/predict",
                "/login-failure",
                "/login_failure",
                "/mobile/approve_block",
                "/mobile/approve_block_secure",
                "/Privilege_Escalation",
                "/privilege-escalation",
            ]:
                splunk_payload_logger.info(f"Payload to {request.url.path}: {_format_payload_for_safe_log(body)}")
            
            # Re-inject the body so the endpoint can read it
            async def receive():
                return {"type": "http.request", "body": body}
            request._receive = receive
        except Exception as _e:
            logging.error(f"[SYSTEM_HARDENING] Suppressed exception: {_e}", exc_info=True)
            
    response = await call_next(request)
    
    if request.method == "POST":
        try:
            splunk_endpoint_logger.info(f"Response for {request.url.path}: {response.status_code}")
        except Exception as _e:
            logging.error(f"[SYSTEM_HARDENING] Suppressed exception: {_e}", exc_info=True)
            
    return response


async def _warm_mobile_reports_response_cache() -> None:

    signature = _mobile_reports_signature(MOBILE_DEFAULT_REPORT_LIMIT, 0)
    if _get_mobile_reports_cached_response(signature) is not None:
        return

    latest_alert_by_ip = {alert["src_ip"]: alert for alert in realtime_state.get_alerts()}
    files_data = await run_in_threadpool(_collect_mobile_report_records, latest_alert_by_ip)
    files_data = _mobile_page(files_data, MOBILE_DEFAULT_REPORT_LIMIT, 0, MOBILE_DEFAULT_REPORT_LIMIT)
    payload = _format_mobile_reports_payload(files_data)
    content = orjson.dumps(payload)
    _set_mobile_reports_cached_response(signature, content, len(payload))
    audit_event(f"mobile reports cache warmed: count={len(payload)} bytes={len(content)}", level="info")


@app.on_event("startup")
async def warm_startup_caches() -> None:

    try:
        await _warm_mobile_reports_response_cache()
    except Exception as exc:
        audit_event(f"startup cache warm failed: {exc}", level="warning")


try:

    if os.path.exists(FIREBASE_CREDENTIALS_FILE) and not firebase_admin._apps:

        cred = credentials.Certificate(FIREBASE_CREDENTIALS_FILE)

        firebase_admin.initialize_app(cred)

        print("[+] Firebase Admin SDK Initialized.")

        # â”€â”€ Initialize Firebase RTDB publisher (additive, best-effort) â”€â”€
        if _FIREBASE_BRIDGE_LOADED:
            try:
                _fb_init_result = _fb_init_publisher()
                print(f"[+] Firebase RTDB Bridge: {'ACTIVE' if _fb_init_result else 'STANDBY (will auto-init on first publish)'}")
            except Exception as _fb_exc:
                print(f"[-] Firebase RTDB Bridge init warning (non-fatal): {_fb_exc}")

except Exception as exc:

    print(f"[-] Firebase Init Error: {exc}")


# â”€â”€ NEW PIPELINE INTEGRATION â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Add the organized ML model directory to sys.path so we can import the prediction pipeline
# which uses best_model.pkl + attack_engine.py (NEVER MODIFIED).
_FINAL_PROJECT_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "ml-model"))
if _FINAL_PROJECT_DIR not in sys.path:
    sys.path.insert(0, _FINAL_PROJECT_DIR)

try:
    from pipeline.predict import predict_single as _new_predict_single, predict_batch_logs as _new_predict_batch
    from pipeline.predict import MODEL_LOADED as _NEW_MODEL_LOADED

    if not _NEW_MODEL_LOADED:
        print("[-] New pipeline model files not loaded - check ml-model/model/")
        raise SystemExit(1)

    print("[+] MedaShieldSOC AI Engine Online (New Pipeline: best_model.pkl + attack_engine.py).")

except Exception as exc:
    print(f"[-] Critical Error Loading New AI Pipeline: {exc}")
    raise SystemExit(1)
# â”€â”€ END NEW PIPELINE INTEGRATION â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

import asyncio
from fastapi.concurrency import run_in_threadpool
import logging
from concurrent.futures import ThreadPoolExecutor

INGEST_QUEUE = asyncio.Queue(maxsize=100000)

async def _ingest_worker():
    while True:
        try:
            func, args = await INGEST_QUEUE.get()
            try:
                if asyncio.iscoroutinefunction(func):
                    await func(*args)
                else:
                    await run_in_threadpool(func, *args)
            except Exception as e:
                logging.error(f"[INGEST_WORKER] Task execution error: {e}")
            finally:
                INGEST_QUEUE.task_done()
        except Exception as e:
            logging.error(f"[INGEST_WORKER] Critical loop error: {e}")
            await asyncio.sleep(1)

@app.on_event("startup")
async def start_ingest_worker():
    asyncio.create_task(_ingest_worker())

ML_INFERENCE_QUEUE = asyncio.Queue(maxsize=10000)

# Dedicated executors for workload isolation (prevents anyio/Starlette threadpool starvation).
_INFERENCE_EXECUTOR = ThreadPoolExecutor(
    max_workers=max(1, int(INFERENCE_EXECUTOR_MAX_WORKERS)),
    thread_name_prefix="medashield-infer",
)
_PUBLISH_EXECUTOR = ThreadPoolExecutor(
    max_workers=max(1, int(PUBLISH_EXECUTOR_MAX_WORKERS)),
    thread_name_prefix="medashield-publish",
)
_ARTIFACT_EXECUTOR = ThreadPoolExecutor(
    max_workers=max(1, int(ARTIFACT_EXECUTOR_MAX_WORKERS)),
    thread_name_prefix="medashield-artifact",
)

ARTIFACT_QUEUE: "asyncio.Queue[tuple]" = asyncio.Queue(maxsize=max(100, int(ARTIFACT_QUEUE_MAX)))

def _enqueue_artifact_job(
    bg_tasks: Optional[BackgroundTasks],
    alert: Dict[str, Any],
    event_data: Dict[str, Any],
    notification_title: str,
    notification_body: str,
    should_block: bool,
    is_manual_block: bool = False,
) -> None:
    """Queue artifact generation + integrations without blocking the request path.

    Uses a dedicated bounded queue + executor. During overload it sheds artifact side effects
    instead of allowing report/notification work to starve health and ingest paths.
    """
    job = (
        process_alert_artifacts,
        (alert, event_data, notification_title, notification_body, should_block, is_manual_block),
    )
    try:
        if ARTIFACT_QUEUE.qsize() >= max(1, int(ARTIFACT_QUEUE_SHED_THRESHOLD)):
            audit_event(
                f"artifact job shed under load: depth={ARTIFACT_QUEUE.qsize()} alert_id={alert.get('alert_id', '')}",
                level="warning",
            )
            return
        ARTIFACT_QUEUE.put_nowait(job)
        return
    except Exception:
        pass

    if not ARTIFACT_QUEUE_LEGACY_FALLBACK:
        audit_event(
            f"artifact queue full; job dropped alert_id={alert.get('alert_id', '')}",
            level="warning",
        )
        return

    # Optional legacy fallback for deployments that prefer completeness over overload protection.
    try:
        if bg_tasks is not None:
            bg_tasks.add_task(process_alert_artifacts, *job[1])
    except Exception:
        # Best-effort: do not crash the request if diagnostics/notifications fail.
        logging.error("[ARTIFACT_QUEUE] Failed to enqueue artifact job (suppressed)", exc_info=True)


async def _artifact_worker(worker_id: int) -> None:
    loop = asyncio.get_running_loop()
    while True:
        func, args = await ARTIFACT_QUEUE.get()
        try:
            await loop.run_in_executor(_ARTIFACT_EXECUTOR, func, *args)
        except Exception as e:
            logging.error(f"[ARTIFACT_WORKER:{worker_id}] Job execution error: {e}", exc_info=True)
        finally:
            try:
                ARTIFACT_QUEUE.task_done()
            except Exception:
                pass

async def _ml_inference_worker():
    while True:
        try:
            batch = []
            req = await ML_INFERENCE_QUEUE.get()
            batch.append(req)
            try:
                while len(batch) < max(1, int(INFERENCE_BATCH_MAX)):
                    batch.append(
                        await asyncio.wait_for(
                            ML_INFERENCE_QUEUE.get(),
                            timeout=max(0.01, float(INFERENCE_BATCH_WAIT_SECONDS)),
                        )
                    )
            except asyncio.TimeoutError:
                pass  # expected
            
            try:
                logs = [req[0] for req in batch]
                loop = asyncio.get_running_loop()
                results = await loop.run_in_executor(_INFERENCE_EXECUTOR, _new_predict_batch, logs)
                for i, req in enumerate(batch):
                    fut = req[1]
                    if fut.done() or fut.cancelled():
                        continue
                    try:
                        fut.set_result(results[i])
                    except Exception:
                        # Never allow a single cancelled/invalid future to break the worker loop.
                        pass
            except Exception as e:
                logging.error(f"[ML_WORKER] Batch prediction error: {e}")
                for req in batch:
                    fut = req[1]
                    if fut.done() or fut.cancelled():
                        continue
                    try:
                        fut.set_exception(e)
                    except Exception:
                        pass
            
            for _ in batch:
                ML_INFERENCE_QUEUE.task_done()
        except Exception as e:
            logging.error(f"[ML_WORKER] Critical loop error: {e}")
            await asyncio.sleep(1)

@app.on_event("startup")
async def start_ml_worker():
    for worker_id in range(max(1, int(INFERENCE_WORKERS))):
        asyncio.create_task(_ml_inference_worker())

    for worker_id in range(max(1, int(ARTIFACT_WORKERS))):
        asyncio.create_task(_artifact_worker(worker_id))


@app.on_event("shutdown")
async def _shutdown_executors() -> None:
    try:
        _INFERENCE_EXECUTOR.shutdown(wait=False, cancel_futures=False)
    except Exception:
        pass
    try:
        _PUBLISH_EXECUTOR.shutdown(wait=False, cancel_futures=False)
    except Exception:
        pass
    try:
        _ARTIFACT_EXECUTOR.shutdown(wait=False, cancel_futures=False)
    except Exception:
        pass


_GEO_CACHE: Dict[str, Dict[str, Any]] = {}

_THREAT_INTEL_CACHE: Dict[str, Dict[str, Any]] = {}
import asyncio

_GEO_PENDING = {}
_THREAT_PENDING = {}

async def safe_get_geoip_fast(ip_address: str):
    if not ip_address:
        return dict(CAIRO_GEO)
    if ip_address in _GEO_CACHE:
        return _GEO_CACHE[ip_address]
    # Fast-path for internal/reserved addresses: do not hop to a thread.
    try:
        if not _is_external_ip(ip_address):
            return get_geoip_fast(ip_address)
    except Exception:
        return dict(CAIRO_GEO)
    if ip_address in _GEO_PENDING:
        try: return await asyncio.shield(_GEO_PENDING[ip_address])
        except: pass
    loop = asyncio.get_running_loop()
    fut = loop.create_future()
    _GEO_PENDING[ip_address] = fut
    try:
        res = await asyncio.to_thread(get_geoip_fast, ip_address)
        fut.set_result(res)
        return res
    except Exception:
        # Enrichment must never be a hard dependency for realtime delivery.
        fallback = dict(CAIRO_GEO)
        try:
            fut.set_result(fallback)
        except Exception:
            pass
        return fallback
    finally:
        _GEO_PENDING.pop(ip_address, None)

async def safe_get_geoip_bounded(ip_address: str, timeout_seconds: float) -> Dict[str, Any]:
    if not ip_address:
        return dict(CAIRO_GEO)
    if ip_address in _GEO_CACHE:
        return dict(_GEO_CACHE[ip_address])
    try:
        if not _is_external_ip(ip_address):
            return await safe_get_geoip_fast(ip_address)
    except Exception:
        return dict(CAIRO_GEO)

    if float(timeout_seconds) <= 0:
        return dict(CAIRO_GEO)

    task = asyncio.create_task(safe_get_geoip_fast(ip_address))
    try:
        return await asyncio.wait_for(asyncio.shield(task), timeout=max(0.01, float(timeout_seconds)))
    except asyncio.TimeoutError:
        return dict(CAIRO_GEO)
    except Exception:
        return dict(CAIRO_GEO)

async def safe_fetch_threat_intelligence(ip_address: str):
    if not ip_address:
        return {}
    if ip_address in _THREAT_INTEL_CACHE:
        return _THREAT_INTEL_CACHE[ip_address]
    # Fast-path for internal/reserved addresses: do not hop to a thread.
    try:
        if not _is_external_ip(ip_address):
            return fetch_threat_intelligence(ip_address)
    except Exception:
        return {}
    if ip_address in _THREAT_PENDING:
        try: return await asyncio.shield(_THREAT_PENDING[ip_address])
        except: pass
    loop = asyncio.get_running_loop()
    fut = loop.create_future()
    _THREAT_PENDING[ip_address] = fut
    try:
        res = await asyncio.to_thread(fetch_threat_intelligence, ip_address)
        fut.set_result(res)
        return res
    except Exception:
        fallback = {}
        try:
            fut.set_result(fallback)
        except Exception:
            pass
        return fallback
    finally:
        _THREAT_PENDING.pop(ip_address, None)


async def safe_fetch_threat_intelligence_bounded(ip_address: str, timeout_seconds: float) -> Dict[str, Any]:
    if not ip_address:
        return {}
    if ip_address in _THREAT_INTEL_CACHE:
        return dict(_THREAT_INTEL_CACHE[ip_address])
    try:
        if not _is_external_ip(ip_address):
            return await safe_fetch_threat_intelligence(ip_address)
    except Exception:
        return {}

    def _cache_completed_intel(done_task: asyncio.Task) -> None:
        try:
            result = done_task.result()
            if isinstance(result, dict):
                _THREAT_INTEL_CACHE[ip_address] = dict(result)
        except Exception:
            pass

    if float(timeout_seconds) <= 0:
        if len(_THREAT_PENDING) < max(0, int(THREAT_INTEL_BACKGROUND_MAX_PENDING)):
            task = asyncio.create_task(safe_fetch_threat_intelligence(ip_address))
            task.add_done_callback(_cache_completed_intel)
        return _default_threat_intel(ip_address)

    task = asyncio.create_task(safe_fetch_threat_intelligence(ip_address))

    try:
        return await asyncio.wait_for(asyncio.shield(task), timeout=max(0.01, float(timeout_seconds)))
    except asyncio.TimeoutError:
        task.add_done_callback(_cache_completed_intel)
        return _default_threat_intel(ip_address)
    except Exception:
        return _default_threat_intel(ip_address)


async def _predict_single_bounded(event: Dict[str, Any]) -> Dict[str, Any]:
    """Run the unchanged detection pipeline with a bounded queue wait.

    The first attempt uses the shared ML inference queue for batching. If that queue
    is slow or saturated, the same prediction function is retried on the isolated
    inference executor so one busy batch cannot make `/predict` hang indefinitely.
    """
    loop = asyncio.get_running_loop()

    if not PREDICT_USE_BATCH_QUEUE:
        return await loop.run_in_executor(_INFERENCE_EXECUTOR, _new_predict_single, event)

    future: asyncio.Future = loop.create_future()

    try:
        ML_INFERENCE_QUEUE.put_nowait((event, future))
        return await asyncio.wait_for(
            future,
            timeout=max(0.2, float(PREDICT_INFERENCE_TIMEOUT_SECONDS)),
        )
    except asyncio.QueueFull:
        pass
    except asyncio.TimeoutError:
        try:
            future.cancel()
        except Exception:
            pass
        audit_event(
            f"predict inference queue timeout; using isolated fallback depth={ML_INFERENCE_QUEUE.qsize()}",
            level="warning",
        )
    except Exception:
        try:
            future.cancel()
        except Exception:
            pass
        raise

    return await loop.run_in_executor(_INFERENCE_EXECUTOR, _new_predict_single, event)


def _cached_or_default_threat_intelligence(ip_address: str) -> Dict[str, Any]:

    cached = _THREAT_INTEL_CACHE.get(ip_address)
    if cached is not None:
        return dict(cached)

    try:
        if not _is_external_ip(ip_address):
            return fetch_threat_intelligence(ip_address)
    except Exception:
        pass

    return _default_threat_intel(ip_address)



def _safe_response_json(response: requests.Response) -> Dict[str, Any]:
    try:
        payload = response.json()
        return payload if isinstance(payload, dict) else {}
    except Exception:
        return {}


def _post_splunk_event(payload: Dict[str, Any], *, context_label: str) -> bool:
    if not SPLUNK_TOKEN:
        delivery_logger.info("splunk_%s skipped: token_missing", context_label)
        return False

    try:
        response = splunk_session.post(
            SPLUNK_HEC_URL,
            json=payload,
            timeout=POST_IO_TIMEOUT,
            verify=False,
        )
        response_payload = _safe_response_json(response)
        hec_code = response_payload.get("code")
        if response.status_code != 200 or (hec_code is not None and hec_code != 0):
            audit_event(
                f"splunk {context_label} failed status={response.status_code} code={hec_code}: {response.text}",
                level="warning",
            )
            delivery_logger.info(
                "splunk_%s failed status=%s code=%s body=%s",
                context_label,
                response.status_code,
                hec_code,
                response.text[:500],
            )
            return False

        delivery_logger.info(
            "splunk_%s ok status=%s code=%s",
            context_label,
            response.status_code,
            hec_code if hec_code is not None else "n/a",
        )
        return True
    except Exception as exc:
        audit_event(f"splunk {context_label} failed: {exc}", level="warning")
        delivery_logger.info("splunk_%s exception=%s", context_label, exc)
        return False


@audit_performance()

def publish_event(payload: Dict[str, Any]) -> None:
    payload_text = orjson.dumps(normalize_ws_payload(payload)).decode("utf-8")
    local_event_broker.publish(payload_text)

    def _background_publish():
        if redis_client is not None and not _redis_backoff_active():
            try:
                redis_client.publish(REDIS_CHANNEL, payload_text)
                _mark_redis_available()
            except Exception as exc:
                _mark_redis_unavailable(exc, "redis publish")

        if _FIREBASE_BRIDGE_LOADED and _FB_ENABLED:
            try:
                ev_type = payload.get('event_type', '')
                if ev_type == 'threat' and payload.get('alert'):
                    _fb_publish_attack(
                        alert_data=payload['alert'],
                        stats=payload.get('stats_delta', {}),
                    )
                elif ev_type == 'normal':
                    _fb_publish_normal(
                        stats=payload.get('stats_delta', {}),
                    )
            except Exception:
                pass

    try:
        loop = asyncio.get_running_loop()
        loop.run_in_executor(_PUBLISH_EXECUTOR, _background_publish)
    except RuntimeError:
        _PUBLISH_EXECUTOR.submit(_background_publish)

@audit_performance()
def send_to_splunk(ip_address: str, probability: float, attack_type: str, status: str) -> None:

    if not SPLUNK_TOKEN:

        return


    payload = {

        "event": {

            "src_ip": ip_address,

            "attack_probability": probability,

            "attack_type": attack_type,

            "status": status,

            "timestamp": _utc_now_iso(),

            "source": "MedaShieldSOC_Engine",

        }

    }

    _post_splunk_event(payload, context_label="telemetry")



@audit_performance()

def send_action_to_splunk(src_ip: str, attack_type: str, blocked_by: str, probability: float = 1.0) -> None:

    if not SPLUNK_TOKEN:

        return


    if blocked_by == "human_admin":

        print(f"[TRACE] Forwarding HUMAN BLOCK for {src_ip} to Splunk")

        probability = 1.0


    payload = {

        "index": "main",

        "source": "ai_predictions",

        "event": {

            "src_ip": src_ip,

            "attack_type": attack_type,

            "attack_probability": probability,

            "action": "blocked",

            "blocked_by": blocked_by,

            "timestamp": _utc_now_iso(),

        }

    }

    _post_splunk_event(payload, context_label="block_action")



@audit_performance()

def send_fcm_notification(

    title: str,

    body: str,

    attack_type: str,

    ip_address: str,

    alert_id: str = "",

    accuracy: str = "",

    confidence_score: float = 0.0,

    severity: str = "",

    status: str = "",

    report_filename: str = "",

    report_url: Optional[str] = None,

    channel_id: str = "incident_reports",

    alert: Optional[Dict[str, Any]] = None,

    event_data: Optional[Dict[str, Any]] = None,

) -> None:

    try:
        alert_payload = alert or {}
        packet_details = _extract_packet_details(event_data)
        packet_fragments: List[str] = []
        for key in ("src_port", "dest_port", "bytes_total", "pkts_total", "pkts_per_sec"):
            value = packet_details.get(key)
            if value not in (None, "", [], {}):
                packet_fragments.append(f"{key}={value}")

        splunk_correlation = _extract_splunk_correlation(event_data)
        correlation_fragments: List[str] = []
        for key in ("Alert_Type", "Target_System", "target_user", "Failed_Logins", "attempts"):
            value = splunk_correlation.get(key)
            if value not in (None, "", [], {}):
                correlation_fragments.append(f"{key}={value}")

        data_payload = {

            "attack_type": str(attack_type),

            "src_ip": str(ip_address),

            "alert_id": str(alert_id),

            "attack_id": str(alert_id),

            "accuracy": str(accuracy),

            "confidence_score": f"{confidence_score:.2f}",

            "severity": str(severity),

            "status": str(status),

            "status_code": str(alert_payload.get("status_code", "")),

            "status_label": str(alert_payload.get("status_label", "")),

            "action": "VIEW_REPORT",

            "report_filename": str(report_filename),

            "report_url": str(report_url or ""),

            "channel_id": channel_id,

            "dest_ip": str(alert_payload.get("dest_ip", "")),

            "protocol": str(alert_payload.get("protocol", "")),

            "timestamp": str(alert_payload.get("event_ts") or alert_payload.get("time") or ""),

            "geo_location": str(alert_payload.get("threat_location", "")),

            "geo_city": str(alert_payload.get("threat_city", "")),

            "geo_country": str(alert_payload.get("threat_country", "")),

            "isp_provider": str(alert_payload.get("threat_isp", "")),

            "threat_summary": str(alert_payload.get("threat_reputation_summary", "")),

            "source": str(alert_payload.get("source", "")),

            "target_system": str(alert_payload.get("target_system", "")),

            "packet_summary": "; ".join(packet_fragments[:5]),

            "splunk_correlation": "; ".join(correlation_fragments[:5]),

        }

        message = messaging.Message(

            notification=messaging.Notification(title=title, body=body),

            data=data_payload,

            topic="soc_alerts",

            android=messaging.AndroidConfig(

                priority="high",

                notification=messaging.AndroidNotification(channel_id=channel_id),

            ),

        )

        message_id = messaging.send(message)
        audit_event(f"FCM publish ok: {message_id}", level="info")

    except Exception as exc:

        audit_event(f"FCM publish failed: {exc}", level="warning")



@audit_performance()

def block_ip_firewall(ip_address: str) -> None:

    if not OPNSENSE_API_KEY or not OPNSENSE_API_SECRET:

        return


    url = f"https://{OPNSENSE_IP}/api/firewall/alias_util/add/{OPNSENSE_ALIAS_NAME}"

    try:

        response = requests.post(

            url,

            auth=(OPNSENSE_API_KEY, OPNSENSE_API_SECRET),

            json={"address": ip_address},

            verify=True,

            timeout=POST_IO_TIMEOUT,

        )
        if response.status_code >= 400:
            audit_event(
                f"OPNsense block failed for {ip_address}: {response.status_code} {response.text}",
                level="warning",
            )
            delivery_logger.info(
                "opnsense_block failed ip=%s status=%s body=%s",
                ip_address,
                response.status_code,
                response.text[:500],
            )
            return

        delivery_logger.info("opnsense_block ok ip=%s status=%s", ip_address, response.status_code)

    except Exception as exc:

        audit_event(f"OPNsense block failed for {ip_address}: {exc}", level="warning")
        delivery_logger.info("opnsense_block exception ip=%s error=%s", ip_address, exc)



@audit_performance()

def get_geoip_fast(ip_address: str) -> Dict[str, Any]:

    if ip_address in _GEO_CACHE:

        return _GEO_CACHE[ip_address]


    try:

        ip_obj = ipaddress.ip_address(ip_address)

        if ip_obj.is_private:

            result = {"city": CAIRO_GEO["city"], "country": "Internal Network", "location": "Internal Network", "lat": 30.05, "lon": 31.24}

            _GEO_CACHE[ip_address] = result

            return result


        response = requests.get(

            f"http://ip-api.com/json/{ip_address}",

            timeout=GET_IO_TIMEOUT,

        )

        data = response.json()

        if data.get("status") == "success":

            city = str(data.get("city") or CAIRO_GEO["city"]).strip()

            country = str(data.get("country") or CAIRO_GEO["country"]).strip()

            location_parts = [part for part in (city, country) if part]

            result = {

                "city": city,

                "country": country,

                "location": ", ".join(location_parts) if location_parts else CAIRO_GEO["location"],

                "lat": data.get("lat", CAIRO_GEO["lat"]),

                "lon": data.get("lon", CAIRO_GEO["lon"]),

            }

            _GEO_CACHE[ip_address] = result

            return result

    except Exception as e:


        logging.error(f"Geo lookup failed for {ip_address}: {e}", exc_info=True)


    fallback = dict(CAIRO_GEO)

    _GEO_CACHE[ip_address] = fallback

    return fallback



def _as_float(value: Any, default: float = 0.0) -> float:

    try:

        if value in (None, ""):

            return default

        return float(value)

    except (TypeError, ValueError):

        return default



def _flag_on(value: Any) -> bool:

    if isinstance(value, bool):

        return value

    if value in (None, ""):

        return False

    try:

        return float(value) > 0

    except (TypeError, ValueError):

        return str(value).strip().lower() in {"true", "yes", "on"}



def _is_external_ip(ip_address: str) -> bool:

    try:

        return ipaddress.ip_address(ip_address).is_global

    except ValueError:

        return False



def _default_threat_intel(ip_address: str) -> Dict[str, Any]:

    if not ip_address:

        return {

            "ip_address": "",

            "location": "Unknown",

            "city": "",

            "country": "Unknown",

            "isp": "Unknown",

            "usage_type": "Unknown",

            "abuse_score": None,

            "vt_reputation": None,

            "malicious_tags": [],

            "latitude": None,

            "longitude": None,

            "map_url": "",

            "reputation_summary": "Threat intelligence unavailable",

        }


    if not _is_external_ip(ip_address):

        return {

            "ip_address": ip_address,

            "location": "Internal or reserved network",

            "city": "",

            "country": "Internal or reserved network",

            "isp": "Internal network",

            "usage_type": "Internal",

            "abuse_score": None,

            "vt_reputation": None,

            "malicious_tags": [],

            "latitude": CAIRO_GEO["lat"],

            "longitude": CAIRO_GEO["lon"],

            "map_url": _build_threat_map_url(CAIRO_GEO["lat"], CAIRO_GEO["lon"]),

            "reputation_summary": "Internal or reserved network traffic",

        }


    return {

        "ip_address": ip_address,

        "location": "Unknown",

        "city": "",

        "country": "Unknown",

        "isp": "Unknown",

        "usage_type": "Unknown",

        "abuse_score": None,

        "vt_reputation": None,

        "malicious_tags": [],

        "latitude": None,

        "longitude": None,

        "map_url": "",

        "reputation_summary": "Threat intelligence pending",

    }


def _normalize_status_token(value: Any) -> str:
    return str(value or "").strip().lower()


def _resolve_operational_status(
    confidence_score: float,
    raw_status: str = "",
    blocked_by: str = "",
    source: str = "",
) -> Dict[str, Any]:
    percentage = confidence_score * 100 if 0 < confidence_score <= 1 else confidence_score
    normalized_status = _normalize_status_token(raw_status)
    normalized_blocked_by = _normalize_status_token(blocked_by)
    normalized_source = _normalize_status_token(source)

    is_splunk_enforced = (
        "splunk" in normalized_status
        or "splunk" in normalized_blocked_by
        or "splunk" in normalized_source
    )
    is_human_blocked = (
        "human" in normalized_status
        or "human" in normalized_blocked_by
        or normalized_status == "blocked by admin"
    )
    is_victim_response = (
        "victim response" in normalized_status
        or "victim_response" in normalized_status
        or "victim response" in normalized_source
        or "victim_response" in normalized_source
    )

    if is_victim_response:
        return {
            "status": "Victim Response",
            "status_code": "victim response",
            "status_label": "Victim Response",
            "status_legacy": raw_status if raw_status and raw_status != "Victim Response" else "",
            "report_type": "Type E - Victim Response Evidence",
            "color": (96, 165, 250),
            "rationale_title": "VICTIM RESPONSE RATIONALE",
            "blocked_by": "",
        }

    if is_splunk_enforced:
        return {
            "status": "Blocked by Splunk",
            "status_code": "blocked by splunk",
            "status_label": "Blocked by Splunk",
            "status_legacy": raw_status if raw_status and raw_status != "Blocked by Splunk" else "",
            "report_type": "Type D - Splunk Correlated Containment",
            "color": (34, 197, 94),
            "rationale_title": "SPLUNK CONTAINMENT RATIONALE",
            "blocked_by": "Splunk",
        }

    if is_human_blocked:
        return {
            "status": "Blocked by Human",
            "status_code": "blocked by human",
            "status_label": "Blocked by Human",
            "status_legacy": raw_status if raw_status and raw_status != "Blocked by Human" else "",
            "report_type": "Type B - Human Confirmed Containment",
            "color": (124, 58, 237),
            "rationale_title": "MANUAL INTERVENTION RATIONALE",
            "blocked_by": "Human",
        }

    if percentage >= 80:
        return {
            "status": "Blocked by model",
            "status_code": "blocked by model",
            "status_label": "Blocked by model",
            "status_legacy": raw_status if raw_status and raw_status != "Blocked by model" else "",
            "report_type": "Type A - High Confidence (Auto-Block)",
            "color": (255, 23, 68),
            "rationale_title": "AUTO-BLOCK RATIONALE",
            "blocked_by": "Model",
        }

    return {
        "status": "Pending Review",
        "status_code": "need review",
        "status_label": "Need Review",
        "status_legacy": raw_status if raw_status and raw_status != "Pending Review" else "",
        "report_type": "Type C - Analyst Review Required",
        "color": (255, 138, 0),
        "rationale_title": "MANUAL INTERVENTION RATIONALE",
        "blocked_by": "",
    }


def _resolve_report_status(confidence_score: float, manually_blocked: bool = False) -> Dict[str, Any]:
    return _resolve_operational_status(
        confidence_score,
        raw_status="Blocked by Human" if manually_blocked else "",
        blocked_by="Human" if manually_blocked else "",
    )


def _extract_packet_details(event_data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not isinstance(event_data, dict):
        return {}

    packet_fields = [
        "src_port",
        "dest_port",
        "proto_num",
        "app_proto_num",
        "bytes_total",
        "pkts_total",
        "flow_age",
        "pkts_per_sec",
        "bytes_per_sec",
        "avg_pkt_size",
        "pkt_ratio",
        "byte_ratio",
        "tcp_syn",
        "tcp_ack",
        "tcp_psh",
        "tcp_fin",
        "tcp_rst",
        "alert_signature",
        "signature",
    ]
    return {
        key: event_data.get(key)
        for key in packet_fields
        if event_data.get(key) not in (None, "", [], {})
    }


def _extract_splunk_correlation(event_data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not isinstance(event_data, dict):
        return {}

    correlation_fields = [
        "_time",
        "Alert_Type",
        "alert_name",
        "Target_System",
        "target_user",
        "user",
        "host",
        "Failed_Logins",
        "Successful_Logins",
        "failed_sudo_sessions",
        "ports",
        "attempts",
        "last_seen",
        "source",
    ]
    return {
        key: event_data.get(key)
        for key in correlation_fields
        if event_data.get(key) not in (None, "", [], {})
    }


def _build_artifact_event_context(
    event_data: Optional[Dict[str, Any]],
    *,
    source: str = "",
    event_ts: str = "",
    detected_at: str = "",
    attack_type: str = "",
    model_reason: Optional[List[str]] = None,
    network_features: Optional[Dict[str, Any]] = None,
    features_used_by_model: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    context = dict(event_data or {})
    if source and not context.get("source"):
        context["source"] = source
    if event_ts and not context.get("event_ts"):
        context["event_ts"] = event_ts
    if detected_at and not context.get("detected_at"):
        context["detected_at"] = detected_at
    if attack_type and not context.get("attack_type"):
        context["attack_type"] = attack_type
    if model_reason:
        context["reason"] = list(model_reason)
    if network_features:
        context["network_features"] = dict(network_features)
    if features_used_by_model:
        context["features_used_by_model"] = dict(features_used_by_model)
    return context


def _describe_ip_role(ip_address: str) -> str:
    try:
        parsed_ip = ipaddress.ip_address(str(ip_address).strip())
    except Exception:
        return "Unclassified host reference"

    validation_ranges = (
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
    )

    if any(parsed_ip in network for network in validation_ranges):
        return "Reserved/test address used for controlled validation traffic"
    if parsed_ip.is_loopback:
        return "Loopback address observed inside the monitored host context"
    if parsed_ip.is_reserved:
        return "Reserved/test address used for controlled validation traffic"
    if parsed_ip.is_private:
        return "Private address observed inside the monitored network boundary"
    if parsed_ip.is_multicast:
        return "Multicast destination associated with shared network service discovery"
    if parsed_ip.is_link_local:
        return "Link-local address typically scoped to the local segment"
    return "Externally routable address observed by the SOC pipeline"


def _mitre_attack_mapping(
    attack_type: str,
    protocol: str = "",
    event_data: Optional[Dict[str, Any]] = None,
) -> List[Tuple[str, str, str]]:
    attack_text = str(attack_type or "").strip().lower()
    protocol_text = str(protocol or "").strip().lower()
    correlation = _extract_splunk_correlation(event_data)

    if any(token in attack_text for token in ("brute force", "failed login", "credential")) or correlation.get("Failed_Logins"):
        return [("Credential Access", "T1110", "Brute Force")]
    if any(token in attack_text for token in ("privilege escalation", "sudo")):
        return [("Privilege Escalation", "T1068", "Exploitation for Privilege Escalation")]
    if any(token in attack_text for token in ("scan", "service os detection")):
        return [("Discovery", "T1046", "Network Service Discovery")]
    if any(token in attack_text for token in ("slowloris", "syn flood", "udp flood", "icmp flood", "ack flood", "fin flood", "rst flood", "null flood", "xmas flood", "http get flood", "push flood")):
        return [("Impact", "T1498", "Network Denial of Service")]
    if "lateral movement" in attack_text:
        return [("Lateral Movement", "T1021", "Remote Services")]
    if protocol_text == "splunk" and correlation:
        return [("Collection / Detection", "N/A", "Splunk correlation-driven containment")]
    return [("Assessment", "N/A", "No deterministic ATT&CK mapping assigned")]


def _build_ai_reasoning_lines(
    attack_type: str,
    prob: float,
    status_profile: Dict[str, Any],
    event_data: Optional[Dict[str, Any]] = None,
) -> List[str]:
    context = event_data if isinstance(event_data, dict) else {}
    packet_details = _extract_packet_details(context)
    explicit_reasons = context.get("reason") or context.get("ai_reasoning") or []

    if isinstance(explicit_reasons, str):
        explicit_reasons = [explicit_reasons]

    lines = [str(item).strip() for item in explicit_reasons if str(item).strip()]
    if lines:
        return lines[:6]

    derived_lines: List[str] = [
        f"Model confidence evaluated at {prob * 100:.2f}% for classification {attack_type or 'Unknown Threat'}.",
    ]

    if status_profile["status_code"] == "blocked by splunk":
        derived_lines.append("Final containment decision was supplied by Splunk correlation logic rather than the AI threshold alone.")
    elif status_profile["status_code"] == "blocked by human":
        derived_lines.append("The event remained below or near the automation threshold and was escalated for analyst confirmation before containment.")
    elif status_profile["status_code"] == "blocked by model":
        derived_lines.append("The event crossed the automated 80% containment threshold and was classified for immediate response.")
    else:
        derived_lines.append("The event did not cross the automated containment threshold and was routed for analyst review.")

    if packet_details.get("tcp_syn") == "1" and packet_details.get("tcp_ack") in ("0", 0):
        derived_lines.append("Observed SYN-dominant behavior with limited acknowledgement traffic, which is consistent with scanning or flood-style activity.")

    pkts_per_sec = _as_float(packet_details.get("pkts_per_sec"), 0.0)
    if pkts_per_sec >= 1000:
        derived_lines.append(f"Traffic volume reached approximately {pkts_per_sec:.0f} packets per second during the detection window.")

    bytes_total = _as_float(packet_details.get("bytes_total"), 0.0)
    if bytes_total >= 100000:
        derived_lines.append(f"Total byte count was elevated at roughly {bytes_total:.0f} bytes for the sampled flow.")

    return derived_lines[:6]


@audit_performance()

def fetch_threat_intelligence(ip_address: str) -> Dict[str, Any]:

    cached = _THREAT_INTEL_CACHE.get(ip_address)

    if cached is not None:

        return dict(cached)


    intel = _default_threat_intel(ip_address)

    geo = get_geoip_fast(ip_address) if ip_address else dict(CAIRO_GEO)

    geo_city = str(geo.get("city") or intel["city"]).strip()

    geo_country = str(geo.get("country") or intel["country"]).strip()

    location_parts = [part for part in (geo_city, geo_country) if part]

    intel["city"] = geo_city

    intel["country"] = geo_country or intel["country"]

    intel["location"] = str(geo.get("location") or (", ".join(location_parts) if location_parts else intel["location"]))

    intel["latitude"] = geo.get("lat")

    intel["longitude"] = geo.get("lon")

    intel["map_url"] = _build_threat_map_url(intel["latitude"], intel["longitude"])

    if not ip_address or not _is_external_ip(ip_address):

        _THREAT_INTEL_CACHE[ip_address] = intel

        return dict(intel)


    if ABUSEIPDB_API_KEY:

        try:

            abuse_response = requests.get(

                "https://api.abuseipdb.com/api/v2/check",

                headers={

                    "Accept": "application/json",

                    "Key": ABUSEIPDB_API_KEY,

                },

                params={

                    "ipAddress": ip_address,

                    "maxAgeInDays": 90,

                },

                timeout=THREAT_INTEL_TIMEOUT,

            )

            abuse_response.raise_for_status()

            abuse_data = abuse_response.json().get("data", {})

            city = str(abuse_data.get("city") or "").strip()

            country = str(

                abuse_data.get("countryName")

                or abuse_data.get("countryCode")

                or intel["country"]

            ).strip()

            location_parts = [part for part in (city, country) if part]


            intel.update(

                {

                    "city": city,

                    "country": country or intel["country"],

                    "location": ", ".join(location_parts) if location_parts else intel["location"],

                    "isp": str(abuse_data.get("isp") or intel["isp"]).strip() or intel["isp"],

                    "usage_type": str(abuse_data.get("usageType") or intel["usage_type"]).strip() or intel["usage_type"],

                    "abuse_score": abuse_data.get("abuseConfidenceScore"),

                }

            )

        except Exception as exc:

            audit_event(f"AbuseIPDB lookup failed for {ip_address}: {exc}", level="warning")


    if VIRUSTOTAL_API_KEY:

        try:

            vt_response = requests.get(

                f"https://www.virustotal.com/api/v3/ip_addresses/{quote(ip_address)}",

                headers={"x-apikey": VIRUSTOTAL_API_KEY},

                timeout=THREAT_INTEL_TIMEOUT,

            )

            vt_response.raise_for_status()

            vt_attributes = vt_response.json().get("data", {}).get("attributes", {})

            raw_tags = vt_attributes.get("tags", [])

            intel["vt_reputation"] = vt_attributes.get("reputation")

            intel["malicious_tags"] = [str(tag) for tag in raw_tags if str(tag).strip()]

        except Exception as exc:

            audit_event(f"VirusTotal lookup failed for {ip_address}: {exc}", level="warning")


    abuse_score = intel.get("abuse_score")

    vt_reputation = intel.get("vt_reputation")

    malicious_tags = intel.get("malicious_tags") or []

    risk_fragments: List[str] = []

    if abuse_score is not None:

        risk_fragments.append(f"AbuseIPDB {abuse_score}")

    if vt_reputation is not None:

        risk_fragments.append(f"VirusTotal {vt_reputation}")

    if malicious_tags:

        risk_fragments.append(f"Tags: {', '.join(malicious_tags[:5])}")

    intel["reputation_summary"] = "; ".join(risk_fragments) if risk_fragments else "No external reputation indicators returned"


    _THREAT_INTEL_CACHE[ip_address] = dict(intel)

    return dict(intel)




@audit_performance()

def generate_pdf_report(

    src_ip: str,

    attack_type: str,

    confidence: str,

    severity: str,

    dest_ip: str,

    protocol: str,

    status: str,

    prob: float,

    event_data: Optional[Dict[str, Any]] = None,

    is_manual_block: bool = False,

    threat_intelligence: Optional[Dict[str, Any]] = None,

) -> Tuple[Optional[str], Optional[str]]:

    try:

        generated_at = datetime.now(SOC_TIMEZONE)

        generated_at_text = _format_local_timestamp(generated_at)

        timestamp = generated_at.strftime("%Y%m%d_%H%M%S")

        safe_ip = src_ip.replace(".", "_").replace(":", "_")

        filename = f"MedaShield_Incident_{timestamp}_{safe_ip}.pdf"

        filepath = os.path.join(REPORTS_DIR, filename)

        report_id = str(uuid4())[:12].upper()

        event_context = dict(event_data or {})

        threat_intel = dict(threat_intelligence or fetch_threat_intelligence(src_ip))

        status_profile = _resolve_operational_status(
            prob,
            raw_status=status,
            blocked_by="Human" if is_manual_block else "",
            source=str(event_context.get("source", "")),
        )

        status = status_profile["status_label"]

        report_type = status_profile["report_type"]

        section_color = status_profile["color"]

        rationale_title = status_profile["rationale_title"]

        packet_details = _extract_packet_details(event_context)

        splunk_correlation = _extract_splunk_correlation(event_context)

        mitre_rows = _mitre_attack_mapping(attack_type, protocol, event_context)

        reasoning_lines = _build_ai_reasoning_lines(attack_type, prob, status_profile, event_context)

        location_value = threat_intel.get("location") or threat_intel.get("country") or "Unknown"

        abuse_score = threat_intel.get("abuse_score")

        vt_reputation = threat_intel.get("vt_reputation")

        malicious_tags = threat_intel.get("malicious_tags") or []

        latitude = threat_intel.get("latitude")

        longitude = threat_intel.get("longitude")

        map_url = threat_intel.get("map_url") or _build_threat_map_url(latitude, longitude)

        abuse_score_text = "Unavailable" if abuse_score is None else str(abuse_score)

        vt_reputation_text = "Unavailable" if vt_reputation is None else str(vt_reputation)

        malicious_tags_text = ", ".join(malicious_tags[:5]) if malicious_tags else "No malicious tags returned"

        event_timestamp_text = str(
            event_context.get("event_ts")
            or event_context.get("_time")
            or event_context.get("detected_at")
            or generated_at_text
        )

        detected_at_text = str(event_context.get("detected_at") or generated_at_text)

        source_channel = str(
            event_context.get("source")
            or ("Splunk Enforcement" if status_profile["status_code"] == "blocked by splunk" else "AI Detection Engine")
        )

        target_system = str(
            event_context.get("Target_System")
            or event_context.get("target_system")
            or dest_ip
            or "Internal Network"
        )

        source_context = _describe_ip_role(src_ip)

        destination_context = _describe_ip_role(dest_ip) if dest_ip else "Unknown or logical destination"

        if status_profile["status_code"] == "blocked by splunk":
            rationale_text = (
                "Splunk correlation rules triggered containment before analyst review, and the incident was "
                "documented as an externally enforced containment event."
            )
        elif status_profile["status_code"] == "blocked by human":
            rationale_text = (
                f"An analyst manually confirmed the threat and executed containment after reviewing the event "
                f"at probability {prob:.4f}."
            )
        elif prob >= 0.80:
            rationale_text = (
                f"The model crossed the 80% automatic containment threshold with probability {prob:.4f}, "
                f"which triggered immediate containment and classification as {report_type}."
            )
        else:
            rationale_text = (
                f"The model remained below the 80% automatic containment threshold with probability {prob:.4f}. "
                f"This event therefore required analyst intervention, resulting in the operational state {status}."
            )

        analyst_notes = [
            (
                "Containment was analyst-approved after review of the pending event, and the case now reflects "
                "human-confirmed enforcement."
            )
            if status_profile["status_code"] == "blocked by human"
            else (
                "Containment was triggered by Splunk correlation logic; analysts should confirm scope, user impact, "
                "and whether additional hosts require triage."
            )
            if status_profile["status_code"] == "blocked by splunk"
            else (
                "The event was auto-contained by the AI threshold; analysts should validate blast radius, confirm "
                "false-positive likelihood, and document closure criteria."
            )
            if status_profile["status_code"] == "blocked by model"
            else (
                "The event remains in review posture. Analysts should validate whether the activity merits "
                "manual containment or case dismissal."
            ),
            "Evidence references in this report are generated from the live SOC pipeline and should be correlated with firewall, Splunk, and endpoint telemetry before case closure.",
        ]

        packet_pairs = [
            (key.replace("_", " ").title(), str(value))
            for key, value in packet_details.items()
            if value not in (None, "", [], {})
        ] or [("Packet Details", "No packet-level enrichment supplied for this event")]

        splunk_pairs = [
            (key.replace("_", " ").title(), str(value))
            for key, value in splunk_correlation.items()
            if value not in (None, "", [], {})
        ] or [("Splunk Correlation", "No Splunk correlation fields were supplied for this incident")]

        mitre_pairs = [
            (f"{tactic} ({technique_id})", technique_name)
            for tactic, technique_id, technique_name in mitre_rows
        ]

        classification_pairs = [
            ("Threat Classification", attack_type or "Unknown"),
            ("Severity Classification", severity or "Unknown"),
            ("Operational Status", status),
            ("Report Type", report_type),
            ("MITRE ATT&CK Mapping", "; ".join(f"{tactic} / {technique_name}" for tactic, _, technique_name in mitre_rows)),
        ]

        timeline_pairs = [
            ("Original Event Time", event_timestamp_text),
            ("SOC Detection Recorded", detected_at_text),
            ("Report Generated", generated_at_text),
            ("Operational Status", status),
            ("Realtime Source", source_channel),
        ]

        source_destination_pairs = [
            ("Source IP", src_ip),
            ("Source Context", source_context),
            ("Destination IP", dest_ip or "Unknown"),
            ("Destination Context", destination_context),
            ("Target System", target_system),
            ("Protocol", protocol or "Unknown"),
        ]

        geoip_pairs = [
            ("City", threat_intel.get("city") or "Unknown"),
            ("Country", threat_intel.get("country") or "Unknown"),
            ("Location", location_value),
            ("ISP", threat_intel.get("isp") or "Unknown"),
            ("Usage Type", threat_intel.get("usage_type") or "Unknown"),
            ("Map Coordinates", "Unavailable" if latitude is None or longitude is None else f"{latitude}, {longitude}"),
            ("Location Map", map_url or "Unavailable"),
        ]

        enrichment_pairs = [
            ("AbuseIPDB Score", abuse_score_text),
            ("VirusTotal Reputation", vt_reputation_text),
            ("Threat Tags", malicious_tags_text),
            ("Threat Summary", threat_intel.get("reputation_summary", "Unavailable")),
        ]

        confidence_pairs = [
            ("Displayed Confidence", confidence),
            ("Raw Probability Score", f"{prob * 100:.2f}%"),
            ("Automation Threshold", "80.00%"),
            ("Final Decision", status),
            ("Decision Basis", rationale_text),
        ]

        containment_pairs = [
            ("Final Status", status),
            ("Blocked By", status_profile["blocked_by"] or "Pending Analyst Decision"),
            ("Status Code", status_profile["status_code"]),
            ("Status Alias", status_profile.get("status_legacy") or "N/A"),
            ("Containment Narrative", rationale_text),
        ]

        evidence_pairs = [
            ("Case ID", report_id),
            ("Report File", filename),
            ("Attack Type", attack_type or "Unknown"),
            ("Observed Indicators", f"{src_ip} -> {dest_ip or 'Unknown'} over {protocol or 'Unknown'}"),
            ("Primary Evidence", "Packet features, enrichment data, realtime alert payload, and generated report artifact"),
        ]

        metadata_pairs = [
            ("Event Timestamp", event_timestamp_text),
            ("Report Generated At", generated_at_text),
            ("Source Channel", source_channel),
            ("Target System", target_system),
            ("Realtime Metadata", f"Protocol={protocol or 'Unknown'}; Confidence={confidence}; StatusCode={status_profile['status_code']}"),
        ]

        pdf = FPDF()

        pdf.set_title(_pdf_safe(f"SentraIQ SOC Incident Report {report_id}"))

        pdf.set_auto_page_break(auto=True, margin=15)

        pdf.add_page()

        def write_section_header(title: str) -> None:

            pdf.set_fill_color(*section_color)

            pdf.set_text_color(255, 255, 255)

            pdf.set_font("Arial", "B", 13)

            pdf.cell(0, 9, _pdf_safe(f" {title}"), ln=1, fill=True)

            pdf.ln(2)

            pdf.set_text_color(22, 28, 36)

        def write_key_value_rows(rows: List[Tuple[str, str]]) -> None:

            pdf.set_fill_color(244, 247, 252)

            pdf.set_draw_color(214, 221, 230)

            for label, value in rows:

                pdf.set_font("Arial", "B", 10)

                pdf.cell(62, 9, _pdf_safe(f"  {label}"), border=1, fill=True)

                pdf.set_font("Arial", "", 10)

                pdf.multi_cell(128, 9, _pdf_safe(f"  {value}"), border=1)

        def write_bullet_lines(items: List[str]) -> None:

            pdf.set_font("Arial", "", 11)

            for item in items:

                pdf.multi_cell(0, 7, _pdf_safe(f"- {item}"))

        pdf.set_fill_color(11, 20, 38)

        pdf.rect(0, 0, 210, 22, "F")

        pdf.set_text_color(255, 255, 255)

        pdf.set_font("Arial", "B", 16)

        pdf.set_xy(14, 5)

        pdf.cell(0, 7, "SentraIQ SOC Incident Report")

        pdf.set_font("Arial", "", 9)

        pdf.set_xy(14, 12)

        pdf.cell(0, 6, _pdf_safe(f"Case {report_id} | {status} | {report_type}"))

        pdf.ln(14)

        write_section_header("CASE OVERVIEW")

        write_key_value_rows([

            ("Case ID", report_id),

            ("Report Type", report_type),

            ("Status", status),

            ("Generated At", generated_at_text),

            ("Source IP", src_ip),

            ("Destination IP", dest_ip or "Unknown"),

        ])

        pdf.ln(4)

        write_section_header("EXECUTIVE SUMMARY")

        pdf.set_font("Arial", "", 11)

        pdf.multi_cell(

            0,

            7,

            _pdf_safe(

                f"At {generated_at_text}, SentraIQ classified traffic from {src_ip} to {dest_ip or 'Unknown'} "

                f"as {attack_type} with confidence {confidence}. The event severity was assessed as {severity or 'Unknown'}, "

                f"the realtime source was {source_channel}, and the final enforcement state was {status}. "

                f"The case was recorded under {report_type}."

            ),

        )

        pdf.ln(4)

        write_section_header("THREAT CLASSIFICATION")

        write_key_value_rows(classification_pairs)

        pdf.ln(4)

        write_section_header("ATTACK TIMELINE")

        write_key_value_rows(timeline_pairs)

        pdf.ln(4)

        write_section_header("SOURCE / DESTINATION ANALYSIS")

        write_key_value_rows(source_destination_pairs)

        pdf.ln(4)

        write_section_header("GEOIP INTELLIGENCE")

        write_key_value_rows(geoip_pairs)

        pdf.ln(4)

        write_section_header("THREAT INTELLIGENCE ENRICHMENT")

        write_key_value_rows(enrichment_pairs)

        pdf.ln(4)

        write_section_header("MITRE ATT&CK MAPPING")

        write_key_value_rows(mitre_pairs)

        pdf.ln(4)

        write_section_header("SEVERITY / CONFIDENCE ANALYSIS")

        write_key_value_rows(confidence_pairs)

        pdf.ln(4)

        write_section_header("PACKET / PROTOCOL DETAILS")

        write_key_value_rows(packet_pairs)

        pdf.ln(4)

        write_section_header("SPLUNK CORRELATION DETAILS")

        write_key_value_rows(splunk_pairs)

        pdf.ln(4)

        write_section_header("AI DETECTION REASONING")

        write_bullet_lines(reasoning_lines)

        pdf.ln(4)

        write_section_header("CONTAINMENT / BLOCK STATUS")

        write_key_value_rows(containment_pairs)

        pdf.ln(4)

        write_section_header(rationale_title)

        pdf.set_font("Arial", "", 11)

        pdf.multi_cell(0, 7, _pdf_safe(rationale_text))

        pdf.ln(4)

        write_section_header("ANALYST NOTES")

        write_bullet_lines(analyst_notes)

        pdf.ln(4)

        write_section_header("EVIDENCE SUMMARY")

        write_key_value_rows(evidence_pairs)

        pdf.ln(4)

        write_section_header("REALTIME DETECTION METADATA")

        write_key_value_rows(metadata_pairs)

        pdf.ln(4)

        write_section_header("RECOMMENDED ACTIONS")

        write_bullet_lines([

            "Validate the attacker against external blacklists and retained internal watchlists.",

            "Inspect correlated telemetry for lateral movement, repeated probes, credential abuse, or downstream impact.",

            "Review firewall, Splunk, and segmentation controls for durable containment policy updates.",

            "Preserve packet, host, authentication, and application evidence for analyst follow-up and case closure.",

        ])

        pdf.ln(4)

        pdf.set_y(-25)

        pdf.set_font("Arial", "I", 8)

        pdf.set_text_color(150, 150, 150)

        pdf.cell(0, 5, _pdf_safe("This report was automatically generated by SentraIQ SOC."), align="C", ln=1)

        pdf.cell(0, 5, _pdf_safe(f"(C) {generated_at.year} SentraIQ Security Operations Center"), align="C")

        pdf.output(filepath)

        metadata = _build_report_metadata(

            filename=filename,

            report_id=report_id,

            src_ip=src_ip,

            dest_ip=dest_ip,

            attack_type=attack_type,

            confidence=confidence,

            severity=severity,

            status=status,

            report_type=report_type,

            created_at=generated_at_text,

            confidence_score=prob,

            threat_intelligence=threat_intel,

            protocol=protocol,

            event_data=event_data,

            status_profile=status_profile,

        )

        _write_report_metadata(filename, metadata)

        return filename, metadata["public_url"]

    except Exception as exc:

        audit_event(f"Professional PDF generation failed for {src_ip}: {exc}", level="warning")

        return None, None



@audit_performance()

def process_alert_artifacts(

    alert: Dict[str, Any],

    event_data: Dict[str, Any],

    notification_title: str,

    notification_body: str,

    should_block: bool,

    is_manual_block: bool = False,

) -> None:
    status_profile = _resolve_operational_status(
        float(alert.get("confidence_score", 0.0)),
        raw_status=str(alert.get("status", "")),
        blocked_by=str(alert.get("blocked_by", "")),
        source=str(alert.get("source", "")),
    )
    alert["status"] = status_profile["status"]
    alert["status_code"] = status_profile["status_code"]
    alert["status_label"] = status_profile["status_label"]
    alert["status_legacy"] = status_profile.get("status_legacy", "")
    alert["blocked_by"] = status_profile["blocked_by"] or str(alert.get("blocked_by", ""))

    if should_block:

        blocked_by_actor = "splunk" if status_profile["status_code"] == "blocked by splunk" else "ai_model"

        block_ip_firewall(alert["src_ip"])

        send_action_to_splunk(

            src_ip=alert["src_ip"],

            attack_type=alert["attack_type"],

            blocked_by=blocked_by_actor,

            probability=float(alert.get("confidence_score", 0.0))

        )


    send_to_splunk(

        ip_address=alert["src_ip"],

        probability=float(alert.get("confidence_score", 0.0)),

        attack_type=alert["attack_type"],

        status=alert["status"],

    )


    report_filename, report_url = generate_pdf_report(

        src_ip=alert["src_ip"],

        attack_type=alert["attack_type"],

        confidence=alert["confidence"],

        severity=alert["severity"],

        dest_ip=alert["dest_ip"],

        protocol=alert["protocol"],

        status=alert["status"],

        prob=float(alert.get("confidence_score", 0.0)),

        event_data=event_data,

        is_manual_block=is_manual_block,

        threat_intelligence=alert.get("threat_intelligence"),

    )


    if report_url:

        alert["report_url"] = report_url

        updated = realtime_state.update_alert_report_url(alert["alert_id"], report_url)

        publish_event(

            {

                "event_type": "report_ready",

                "time": _display_now(),

                "event_ts": _utc_now_iso(),

                "alert_id": alert["alert_id"],

                "report_url": report_url,

                "alert": updated,

            }

        )


    send_fcm_notification(

        title=notification_title,

        body=notification_body,

        attack_type=alert["attack_type"],

        ip_address=alert["src_ip"],

        alert_id=alert.get("alert_id", ""),

        accuracy=alert.get("confidence", ""),

        confidence_score=float(alert.get("confidence_score", 0.0)) * 100,

        severity=alert.get("severity", ""),

        status=alert.get("status", ""),

        report_filename=report_filename or "",

        report_url=report_url,

        alert=alert,

        event_data=event_data,

    )



def _build_stats_delta(event_type: str, attack_type: Optional[str] = None) -> Dict[str, Any]:

    delta = {

        "total_requests": 1,

        "normal_requests": 1 if event_type == "normal" else 0,

        "threat_requests": 1 if event_type == "threat" else 0,

        "attack_breakdown": {},

    }

    if event_type == "threat" and attack_type:

        delta["attack_breakdown"] = {attack_type: 1}

    return delta



def _build_log_entry(
    current_time: str,
    event_ts: str,
    event_type: str,
    src_ip: str,
    dest_ip: str,
    protocol: str,
    details: str,
    attack_type: str = "",
    confidence: str = "",
    confidence_score: float = 0.0,
    status: str = "",
    src_port: str = "--",
    dest_port: str = "--",
    event_data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    if event_type == "threat" or event_type == "victim_response":
        status_profile = _resolve_operational_status(confidence_score, raw_status=status)
        resolved_status = status_profile["status"]
        status_code = status_profile["status_code"]
        status_label = status_profile["status_label"]
        status_legacy = status_profile.get("status_legacy", "")
    else:
        resolved_status = status or "Normal"
        status_code = "normal"
        status_label = "Normal Traffic"
        status_legacy = ""

    return {
        "time": current_time,
        "type": "Victim Response" if event_type == "victim_response" else ("Threat" if event_type == "threat" else "Normal"),
        "src_ip": src_ip,
        "src_port": src_port,
        "dest_ip": dest_ip,
        "dest_port": dest_port,
        "proto": protocol,
        "details": str(details or ("Attack" if event_type == "threat" else "Normal")),
        "attack_type": attack_type,
        "confidence": confidence,
        "confidence_score": round(confidence_score * 100, 2) if 0 < confidence_score <= 1 else round(confidence_score, 2),
        "status": resolved_status,
        "status_code": status_code,
        "status_label": status_label,
        "status_legacy": status_legacy,
        "event_ts": event_ts,
        "packet_details": _extract_packet_details(event_data),
    }



def _build_alert(

    current_time: str,

    event_ts: str,

    src_ip: str,

    dest_ip: str,

    geo: Dict[str, Any],

    protocol: str,

    port: int,

    attack_type: str,

    severity: str,

    confidence: str,

    confidence_score: float,

    status: str,

    target_system: str,

    threat_intelligence: Optional[Dict[str, Any]] = None,

    src_port: Any = "--",

    dest_port: Any = None,

    event_data: Optional[Dict[str, Any]] = None,

    source: str = "",

) -> Dict[str, Any]:
    intel = threat_intelligence or _default_threat_intel(src_ip)
    status_profile = _resolve_operational_status(
        confidence_score,
        raw_status=status,
        blocked_by="",
        source=source or str(event_data.get("source", "")) if isinstance(event_data, dict) else source,
    )
    packet_details = _extract_packet_details(event_data)
    splunk_correlation = _extract_splunk_correlation(event_data)

    return {

        "alert_id": str(uuid4()),

        "time": current_time,

        "event_ts": event_ts,

        "src_ip": src_ip,

        "dest_ip": dest_ip,

        "port": port,

        "protocol": protocol,

        "country": geo["country"],

        "lat": geo["lat"],

        "lon": geo["lon"],

        "severity": severity,

        "attack_type": attack_type,

        "attack_category": attack_type,

        "confidence": confidence,

        "confidence_score": confidence_score,

        "target_system": target_system,

        "status": status_profile["status"],

        "status_code": status_profile["status_code"],

        "status_label": status_profile["status_label"],

        "status_legacy": status_profile.get("status_legacy", ""),

        "report_type": status_profile["report_type"],

        "blocked_by": status_profile["blocked_by"],

        "report_url": "",

        "source": source,

        "src_port": src_port if src_port not in (None, "") else "--",

        "dest_port": dest_port if dest_port not in (None, "") else port,

        "packet_details": packet_details,

        "splunk_correlation": splunk_correlation,

        "threat_location": intel.get("location", ""),

        "threat_city": intel.get("city", ""),

        "threat_country": intel.get("country", ""),

        "threat_isp": intel.get("isp", ""),

        "threat_usage_type": intel.get("usage_type", ""),

        "threat_abuse_score": intel.get("abuse_score"),

        "threat_reputation": intel.get("vt_reputation"),

        "threat_tags": intel.get("malicious_tags", []),

        "threat_latitude": intel.get("latitude"),

        "threat_longitude": intel.get("longitude"),

        "threat_map_url": intel.get("map_url", ""),

        "threat_reputation_summary": intel.get("reputation_summary", ""),

        "threat_intelligence": intel,

    }



async def _consume_websocket_client(websocket: WebSocket) -> None:

    while True:

        await websocket.receive_text()


async def _ws_send_text_timed(websocket: WebSocket, payload_text: str, *, timeout: float) -> float:
    """Send a websocket text frame with a timeout; returns send latency in milliseconds."""
    start = time.perf_counter()
    await asyncio.wait_for(websocket.send_text(payload_text), timeout=max(0.1, float(timeout)))
    return (time.perf_counter() - start) * 1000.0


async def _ws_send_text(websocket: WebSocket, payload_text: str, *, timeout: float) -> None:
    """Send text with metrics + backpressure timeout protection."""
    try:
        send_ms = await _ws_send_text_timed(websocket, payload_text, timeout=timeout)
        ws_metrics.on_send_ok(send_ms)
    except asyncio.TimeoutError:
        ws_metrics.on_send_timeout()
        raise
    except Exception:
        ws_metrics.on_send_error()
        raise


def _is_websocket_send_failure(exc: BaseException) -> bool:
    text = str(exc).lower()
    return (
        "websocket" in text
        or "asgi message" in text
        or "websocket.send" in text
        or "websocket.close" in text
    )



async def _stream_pubsub_to_websocket(websocket: WebSocket) -> None:

    if redis_async_client is None:

        return


    pubsub = redis_async_client.pubsub()

    try:

        await pubsub.subscribe(REDIS_CHANNEL)
        _mark_redis_available()

        while True:

            message = await pubsub.get_message(

                ignore_subscribe_messages=True,

                timeout=1.0,

            )

            if not message or message.get("type") != "message":

                await asyncio.sleep(0.05)

                continue


            payload = message.get("data", "")

            if isinstance(payload, bytes):

                payload = payload.decode("utf-8")

            if payload:

                await _ws_send_text(websocket, str(payload), timeout=WS_SEND_TIMEOUT_SECONDS)

    except Exception as exc:

        if _is_websocket_send_failure(exc):
            raise

        _mark_redis_unavailable(exc, "redis websocket stream")

        raise

    finally:

        try:

            await pubsub.unsubscribe(REDIS_CHANNEL)

            await pubsub.aclose()

        except Exception as exc:

            logging.error("Redis websocket cleanup failed: %s", exc, exc_info=True)



async def _stream_local_broker_to_websocket(websocket: WebSocket) -> None:
    queue_obj = local_event_broker.subscribe()
    try:
        while True:
            payload = await queue_obj.get()
            if payload:
                await _ws_send_text(websocket, payload, timeout=WS_SEND_TIMEOUT_SECONDS)

    finally:
        local_event_broker.unsubscribe(queue_obj)


async def _ws_queue_put_latest(queue_obj: asyncio.Queue[str], payload: str) -> None:
    """Keep websocket fanout bounded while preserving the newest realtime events."""
    while queue_obj.full():
        try:
            queue_obj.get_nowait()
        except asyncio.QueueEmpty:
            break
    await queue_obj.put(payload)


async def _pump_local_broker_to_ws_queue(
    local_queue: asyncio.Queue[str],
    outbound_queue: asyncio.Queue[str],
) -> None:
    while True:
        payload = await local_queue.get()
        if payload:
            await _ws_queue_put_latest(outbound_queue, str(payload))


async def _pump_redis_pubsub_to_ws_queue(outbound_queue: asyncio.Queue[str]) -> None:
    if redis_async_client is None:
        return

    pubsub = redis_async_client.pubsub()
    try:
        await pubsub.subscribe(REDIS_CHANNEL)
        _mark_redis_available()
        while True:
            message = await pubsub.get_message(
                ignore_subscribe_messages=True,
                timeout=1.0,
            )
            if not message or message.get("type") != "message":
                await asyncio.sleep(0.05)
                continue

            payload = message.get("data", "")
            if isinstance(payload, bytes):
                payload = payload.decode("utf-8")
            if payload:
                await _ws_queue_put_latest(outbound_queue, str(payload))
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        _mark_redis_unavailable(exc, "redis websocket stream")
        logging.debug("Redis websocket pump failed; local broker remains active: %s", exc)
    finally:
        try:
            await pubsub.unsubscribe(REDIS_CHANNEL)
            await pubsub.aclose()
        except Exception as exc:
            logging.error("Redis websocket cleanup failed: %s", exc, exc_info=True)


async def _pump_redis_with_reconnect_to_ws_queue(outbound_queue: asyncio.Queue[str]) -> None:
    while True:
        if redis_async_client is None:
            return
        if _redis_backoff_active():
            await asyncio.sleep(min(1.0, max(0.1, REDIS_FAILURE_BACKOFF_SECONDS)))
            continue
        await _pump_redis_pubsub_to_ws_queue(outbound_queue)
        await asyncio.sleep(min(1.0, max(0.1, REDIS_FAILURE_BACKOFF_SECONDS)))


def _ws_payload_seen(payload_text: str, seen_keys: set[str], seen_order: deque[str], max_seen: int = 4096) -> bool:
    if payload_text in seen_keys:
        return True
    seen_keys.add(payload_text)
    seen_order.append(payload_text)
    while len(seen_order) > max_seen:
        seen_keys.discard(seen_order.popleft())
    return False


async def _stream_alerts_to_websocket(
    websocket: WebSocket,
    *,
    local_queue: Optional[asyncio.Queue[str]] = None,
) -> None:
    owns_local_queue = True
    if local_queue is None:
        local_queue = local_event_broker.subscribe()

    outbound_queue: asyncio.Queue[str] = asyncio.Queue(maxsize=max(10, int(LOCAL_BROKER_QUEUE_MAX)))
    pump_tasks: List[asyncio.Task[Any]] = [
        asyncio.create_task(_pump_local_broker_to_ws_queue(local_queue, outbound_queue))
    ]
    if redis_async_client is not None:
        pump_tasks.append(asyncio.create_task(_pump_redis_with_reconnect_to_ws_queue(outbound_queue)))

    seen_keys: set[str] = set()
    seen_order: deque[str] = deque()

    try:
        while True:
            try:
                payload_text = await asyncio.wait_for(
                    outbound_queue.get(),
                    timeout=max(1.0, float(WS_HEARTBEAT_INTERVAL_SECONDS)),
                )
            except asyncio.TimeoutError:
                heartbeat_payload = normalize_ws_payload(
                    {
                        "event_type": "heartbeat",
                        "time": _utc_now_iso(),
                        "event_ts": _utc_now_iso(),
                        "timestamp": _utc_now_iso(),
                    }
                )
                await _ws_send_text(
                    websocket,
                    orjson.dumps(heartbeat_payload).decode("utf-8"),
                    timeout=WS_SEND_TIMEOUT_SECONDS,
                )
                continue
            if not payload_text or _ws_payload_seen(payload_text, seen_keys, seen_order):
                continue
            await _ws_send_text(websocket, payload_text, timeout=WS_SEND_TIMEOUT_SECONDS)
    finally:
        for task in pump_tasks:
            task.cancel()
        await asyncio.gather(*pump_tasks, return_exceptions=True)
        if owns_local_queue:
            local_event_broker.unsubscribe(local_queue)


def _ws_transport_label() -> str:
    if redis_async_client is not None and not _redis_backoff_active():
        return "hybrid-local-broker+redis-pubsub-websocket"
    return "local-broker-websocket"



@app.get("/health/live")

async def live_health() -> Dict[str, str]:

    transport = _ws_transport_label()

    return {"status": "ok", "transport": transport}


@app.get("/health/diag")
async def diag_health() -> Dict[str, Any]:
    """Extended non-breaking diagnostics endpoint (additive).

    This endpoint is intentionally separate from `/health/live` to preserve any existing
    client expectations around the live health payload.
    """
    try:
        realtime_sizes = {
            "alerts": len(getattr(realtime_state, "_alerts", [])),
            "logs": len(getattr(realtime_state, "_logs", [])),
            "splunk_alerts": len(getattr(realtime_state, "_splunk_alerts", [])),
            "blocked_alerts": len(getattr(realtime_state, "_blocked_alerts", [])),
            "user_logins": len(getattr(realtime_state, "_user_logins", [])),
            "login_failures": len(getattr(realtime_state, "_login_failures", [])),
        }
    except Exception:
        realtime_sizes = {}

    return {
        "status": "ok",
        "transport": _ws_transport_label(),
        "queues": {
            "ingest_depth": int(INGEST_QUEUE.qsize()) if "INGEST_QUEUE" in globals() else 0,
            "ml_inference_depth": int(ML_INFERENCE_QUEUE.qsize()) if "ML_INFERENCE_QUEUE" in globals() else 0,
            "artifact_depth": int(ARTIFACT_QUEUE.qsize()) if "ARTIFACT_QUEUE" in globals() else 0,
            "artifact_queue_max": int(getattr(ARTIFACT_QUEUE, "maxsize", 0) or 0) if "ARTIFACT_QUEUE" in globals() else 0,
        },
        "websocket": {
            "ws_metrics": ws_metrics.snapshot(),
            "local_broker": local_event_broker.metrics(),
            "auth_required": bool(WS_AUTH_REQUIRED),
        },
        "realtime_state": realtime_sizes,
        "runtime": {
            "threads": int(threading.active_count()),
            "firebase_bridge_loaded": bool(_FIREBASE_BRIDGE_LOADED),
            "firebase_bridge_enabled": bool(_FB_ENABLED),
            "redis_enabled": bool(redis_client is not None),
            "inference_workers": int(INFERENCE_WORKERS),
            "publish_workers": int(PUBLISH_EXECUTOR_MAX_WORKERS),
            "artifact_workers": int(ARTIFACT_WORKERS),
        },
    }


@app.get("/network/devices")
@audit_performance()
async def get_network_devices() -> Dict[str, Any]:
    devices = await _poll_network_devices()
    return {
        "status": "ok",
        "snmp_available": bool(SNMP_AVAILABLE),
        "community": SNMP_COMMUNITY,
        "updated_at": _display_now(),
        "devices": devices,
    }


@app.get("/metrics/ws")
async def websocket_metrics() -> Dict[str, Any]:
    """Additive websocket metrics for debugging and production monitoring."""
    try:
        with _ws_snapshot_cache_lock:
            effective_limits = _ws_snapshot_cache.get("effective_limits")
    except Exception:
        effective_limits = None
    ws_snapshot = ws_metrics.snapshot()
    broker_snapshot = local_event_broker.metrics()
    return {
        "transport": _ws_transport_label(),
        "ws": ws_snapshot,
        "websocket": ws_snapshot,
        "local_broker": broker_snapshot,
        "snapshot_limits": {
            "alerts": int(WS_SNAPSHOT_MAX_ALERTS),
            "logs": int(WS_SNAPSHOT_MAX_LOGS),
            "splunk_alerts": int(WS_SNAPSHOT_MAX_SPLUNK_ALERTS),
            "blocked_alerts": int(WS_SNAPSHOT_MAX_BLOCKED_ALERTS),
            "user_logins": int(WS_SNAPSHOT_MAX_USER_LOGINS),
            "login_failures": int(WS_SNAPSHOT_MAX_LOGIN_FAILURES),
            "max_bytes": int(WS_SNAPSHOT_MAX_BYTES),
            "fast_minimal_after_items": int(WS_SNAPSHOT_FAST_MINIMAL_AFTER_ITEMS),
            "effective_last": effective_limits,
        },
        "timeouts": {
            "send_seconds": float(WS_SEND_TIMEOUT_SECONDS),
            "snapshot_send_seconds": float(WS_SNAPSHOT_SEND_TIMEOUT_SECONDS),
            "snapshot_build_seconds": float(WS_SNAPSHOT_BUILD_TIMEOUT_SECONDS),
        },
    }



@app.get("/mobile/alerts")

@audit_performance()

async def get_mobile_alerts(limit: int = MOBILE_DEFAULT_ALERT_LIMIT, offset: int = 0) -> List[Dict[str, Any]]:

    alerts = [_with_mobile_action_fields(alert) for alert in reversed(realtime_state.get_alerts())]
    return _mobile_page(alerts, limit, offset, MOBILE_DEFAULT_ALERT_LIMIT)



@app.get("/mobile/stats")

@audit_performance()

async def get_mobile_stats() -> Dict[str, Any]:

    return realtime_state.get_stats()



@app.get("/mobile/logs")

@audit_performance()

async def get_mobile_logs(limit: int = MOBILE_DEFAULT_LOG_LIMIT, offset: int = 0) -> List[Dict[str, Any]]:

    logs = list(reversed(realtime_state.get_logs()))
    return _mobile_page(logs, limit, offset, MOBILE_DEFAULT_LOG_LIMIT)


@app.get("/history/alerts")
@audit_performance()
async def get_alert_history(limit: int = 500, offset: int = 0) -> List[Dict[str, Any]]:
    """Optional paging API for alerts history (additive).

    - `limit`: number of records to return (newest-first).
    - `offset`: number of newest records to skip (for paging backwards).
    """
    import itertools

    limit = max(0, min(int(limit), MAX_ALERT_ROWS))
    offset = max(0, int(offset))

    with realtime_state._lock:  # type: ignore[attr-defined]
        total = len(realtime_state._alerts)  # type: ignore[attr-defined]
        end = max(0, total - offset)
        start = max(0, end - limit)
        window = [dict(item) for item in itertools.islice(realtime_state._alerts, start, end)]  # type: ignore[attr-defined]

    window.reverse()
    return window


@app.get("/history/logs")
@audit_performance()
async def get_log_history(limit: int = 500, offset: int = 0) -> List[Dict[str, Any]]:
    """Optional paging API for operational logs history (additive)."""
    import itertools

    limit = max(0, min(int(limit), MAX_LOG_ROWS))
    offset = max(0, int(offset))

    with realtime_state._lock:  # type: ignore[attr-defined]
        total = len(realtime_state._logs)  # type: ignore[attr-defined]
        end = max(0, total - offset)
        start = max(0, end - limit)
        window = [dict(item) for item in itertools.islice(realtime_state._logs, start, end)]  # type: ignore[attr-defined]

    window.reverse()
    return window


def _history_window(collection: Any, limit: int, offset: int = 0, max_limit: int = 1000) -> List[Dict[str, Any]]:
    import itertools

    limit = max(0, min(int(limit), int(max_limit)))
    offset = max(0, int(offset))
    with realtime_state._lock:  # type: ignore[attr-defined]
        total = len(collection)
        end = max(0, total - offset)
        start = max(0, end - limit)
        window = [dict(item) for item in itertools.islice(collection, start, end)]
    window.reverse()
    return window


@app.get("/history/splunk_alerts")
@audit_performance()
async def get_splunk_alert_history(limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
    """Additive history API for Splunk detection panes."""
    return _history_window(realtime_state._splunk_alerts, limit, offset, MAX_SPLUNK_ALERT_ROWS)  # type: ignore[attr-defined]


@app.get("/history/blocked_alerts")
@audit_performance()
async def get_blocked_alert_history(limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
    """Additive history API for the dashboard blocked-IP pane."""
    return _history_window(realtime_state._blocked_alerts, limit, offset, MAX_BLOCKED_ALERT_ROWS)  # type: ignore[attr-defined]


@app.get("/history/user_logins")
@audit_performance()
async def get_user_login_history(limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
    """Additive history API for dashboard user login telemetry."""
    return _history_window(realtime_state._user_logins, limit, offset, 1000)  # type: ignore[attr-defined]


@app.get("/history/login_failures")
@audit_performance()
async def get_login_failure_history(limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
    """Additive history API for dashboard login failure telemetry."""
    return _history_window(realtime_state._login_failures, limit, offset, 1000)  # type: ignore[attr-defined]


@app.get("/mobile/reports")

@audit_performance()

async def get_mobile_reports(limit: int = MOBILE_DEFAULT_REPORT_LIMIT, offset: int = 0) -> Response:

    signature = _mobile_reports_signature(limit, offset)
    cached_content = _get_mobile_reports_cached_response(signature)
    if cached_content is not None:
        return Response(content=cached_content, media_type="application/json")

    stale_content = _get_mobile_reports_stale_response(signature)
    if stale_content is not None:
        _maybe_start_mobile_reports_cache_refresh(
            signature,
            reason="mobile-reports-stale-while-revalidate",
            limit=limit,
            offset=offset,
        )
        return Response(content=stale_content, media_type="application/json")

    latest_alert_by_ip = {alert["src_ip"]: alert for alert in realtime_state.get_alerts()}

    try:

        files_data = await run_in_threadpool(_collect_mobile_report_records, latest_alert_by_ip)
        files_data = _mobile_page(files_data, limit, offset, MOBILE_DEFAULT_REPORT_LIMIT)
        payload = _format_mobile_reports_payload(files_data)
        content = orjson.dumps(payload)
        _set_mobile_reports_cached_response(signature, content, len(payload))
        return Response(content=content, media_type="application/json")

    except Exception as exc:

        audit_event(f"report listing failed: {exc}", level="warning")

        return Response(content=b"[]", media_type="application/json")



@app.get("/mobile/reports/download/{filename}")

@audit_performance()

async def download_mobile_report(filename: str) -> FileResponse:

    safe_name = os.path.basename(filename)

    if safe_name != filename or not safe_name.lower().endswith(".pdf"):

        raise HTTPException(status_code=400, detail="Invalid report filename")


    file_path = _report_file_path(safe_name)

    if not os.path.exists(file_path):

        raise HTTPException(status_code=404, detail="Report not found")


    return FileResponse(

        path=file_path,

        media_type="application/pdf",

        filename=safe_name,

    )



async def _safe_websocket_close(websocket: WebSocket) -> None:
    try:
        await websocket.close()
    except Exception:
        pass


@app.websocket("/ws/alerts")

async def alerts_websocket(websocket: WebSocket) -> None:
    client_host = websocket.client.host if websocket.client else "unknown"
    dash_session = ""
    try:
        dash_session = str(websocket.query_params.get("dash_session", "") or "").strip()
    except Exception:
        dash_session = ""
    ws_user = _verify_websocket_auth(websocket)
    if ws_user is None:
        try:
            logging.warning("[WS] Rejected unauthorized websocket connection from %s", client_host)
        except Exception:
            pass
        await websocket.close(code=1008, reason="Unauthorized websocket token")
        return
    client_key = (dash_session or client_host or "unknown").strip() or "unknown"
    ws_username = str(ws_user.get("username", "") or "").strip()
    if ws_username and ws_username != "legacy-dashboard":
        client_key = f"{client_key}:{ws_username}"
    print(f"[WS] Incoming connection request from {client_host}")
    await websocket.accept()
    ws_metrics.on_connect(client_key)
    print(f"[WS] Connection accepted for {client_host}")


    probe_mode = (dash_session.lower() in {"launcher-health", "probe", "health"})
    no_snapshot = probe_mode or (str(websocket.query_params.get("no_snapshot", "") or "").lower() in {"1", "true", "yes", "on"})

    local_event_broker.attach_loop(asyncio.get_running_loop())
    handshake_local_queue: Optional[asyncio.Queue[str]] = local_event_broker.subscribe(
        replay_recent=not no_snapshot
    )

    snapshot_limits = (
        0 if no_snapshot else int(WS_SNAPSHOT_MAX_ALERTS),
        0 if no_snapshot else int(WS_SNAPSHOT_MAX_LOGS),
        0 if no_snapshot else int(WS_SNAPSHOT_MAX_SPLUNK_ALERTS),
        0 if no_snapshot else int(WS_SNAPSHOT_MAX_BLOCKED_ALERTS),
        0 if no_snapshot else int(WS_SNAPSHOT_MAX_USER_LOGINS),
        0 if no_snapshot else int(WS_SNAPSHOT_MAX_LOGIN_FAILURES),
    )

    if not no_snapshot and int(WS_SNAPSHOT_FAST_MINIMAL_AFTER_ITEMS) > 0:
        try:
            retained_items = (
                len(getattr(realtime_state, "_alerts", []))
                + len(getattr(realtime_state, "_logs", []))
                + len(getattr(realtime_state, "_splunk_alerts", []))
                + len(getattr(realtime_state, "_blocked_alerts", []))
                + len(getattr(realtime_state, "_user_logins", []))
                + len(getattr(realtime_state, "_login_failures", []))
            )
            if retained_items >= int(WS_SNAPSHOT_FAST_MINIMAL_AFTER_ITEMS):
                # Keep the expensive alert/log history out of large handshakes, but preserve
                # compact operator-critical panes that otherwise appear empty after page load.
                snapshot_limits = (
                    0,
                    0,
                    min(int(WS_SNAPSHOT_MAX_SPLUNK_ALERTS), 40),
                    min(int(WS_SNAPSHOT_MAX_BLOCKED_ALERTS), 40),
                    min(int(WS_SNAPSHOT_MAX_USER_LOGINS), 40),
                    min(int(WS_SNAPSHOT_MAX_LOGIN_FAILURES), 40),
                )
        except Exception:
            pass

    snapshot_text = ""
    snapshot_bytes = 0

    if no_snapshot:
        snapshot_data = realtime_state.snapshot_compact(
            max_alerts=0,
            max_logs=0,
            max_splunk_alerts=0,
            max_blocked_alerts=0,
            max_user_logins=0,
            max_login_failures=0,
        )
        snapshot_payload = {"event_type": "snapshot", **snapshot_data}
        snapshot_bytes_raw = orjson.dumps(normalize_ws_payload(snapshot_payload))
        snapshot_text = snapshot_bytes_raw.decode("utf-8")
        snapshot_bytes = int(len(snapshot_bytes_raw))
    else:
        # Try to serve a cached snapshot without consuming the shared anyio threadpool.
        try:
            now = time.time()
            with _ws_snapshot_cache_lock:
                cache_age = float(now - float(_ws_snapshot_cache.get("built_at", 0.0) or 0.0))
                cached_text = str(_ws_snapshot_cache.get("text") or "")
                cached_bytes = int(_ws_snapshot_cache.get("bytes") or 0)
                cached_limits = _ws_snapshot_cache.get("limits")
                if (
                    cached_text
                    and cache_age >= 0.0
                    and cache_age <= float(WS_SNAPSHOT_CACHE_TTL_SECONDS)
                    and cached_limits == snapshot_limits
                ):
                    snapshot_text = cached_text
                    snapshot_bytes = cached_bytes
        except Exception:
            pass

        if not snapshot_text:
            def _build_snapshot_text(limits: tuple[int, int, int, int, int, int]) -> tuple[str, int]:
                data = realtime_state.snapshot_compact(
                    max_alerts=limits[0],
                    max_logs=limits[1],
                    max_splunk_alerts=limits[2],
                    max_blocked_alerts=limits[3],
                    max_user_logins=limits[4],
                    max_login_failures=limits[5],
                )
                payload = {"event_type": "snapshot", **data}
                payload_bytes = orjson.dumps(normalize_ws_payload(payload))
                return payload_bytes.decode("utf-8"), int(len(payload_bytes))

            def _shrink_limits(limits: tuple[int, int, int, int, int, int]) -> tuple[int, int, int, int, int, int]:
                # Reduce all collections proportionally; keep them bounded and non-negative.
                factor = 0.75
                return tuple(max(0, int(v * factor)) for v in limits)  # type: ignore[return-value]

            def _get_or_build_snapshot() -> tuple[str, int]:
                now = time.time()
                # Fast path: serve recent cached snapshot (prevents connect-storm stampedes).
                with _ws_snapshot_cache_lock:
                    cache_age = float(now - float(_ws_snapshot_cache.get("built_at", 0.0) or 0.0))
                    cached_text = str(_ws_snapshot_cache.get("text") or "")
                    cached_bytes = int(_ws_snapshot_cache.get("bytes") or 0)
                    cached_limits = _ws_snapshot_cache.get("limits")
                    if (
                        cached_text
                        and cache_age >= 0.0
                        and cache_age <= float(WS_SNAPSHOT_CACHE_TTL_SECONDS)
                        and cached_limits == snapshot_limits
                    ):
                        return cached_text, cached_bytes

                # Build outside the cache lock (snapshot_compact may take time under load).
                limits = snapshot_limits
                text, b = _build_snapshot_text(limits)
                max_bytes = max(0, int(WS_SNAPSHOT_MAX_BYTES))
                if max_bytes and b > max_bytes:
                    # Adaptive shrink loop: keep schema identical, reduce retained history until under budget.
                    for _ in range(8):
                        limits = _shrink_limits(limits)
                        if sum(limits) <= 0:
                            break
                        text, b = _build_snapshot_text(limits)
                        if b <= max_bytes:
                            break

                with _ws_snapshot_cache_lock:
                    # Record completion time so TTL applies after the expensive build finishes.
                    _ws_snapshot_cache["built_at"] = time.time()
                    _ws_snapshot_cache["text"] = text
                    _ws_snapshot_cache["bytes"] = int(b)
                    # Cache key remains requested limits; adaptive shrink keeps handshakes reliable.
                    _ws_snapshot_cache["limits"] = snapshot_limits
                    _ws_snapshot_cache["effective_limits"] = limits
                return text, b

            try:
                snapshot_text, snapshot_bytes = await asyncio.wait_for(
                    run_in_threadpool(_get_or_build_snapshot),
                    timeout=max(0.2, float(WS_SNAPSHOT_BUILD_TIMEOUT_SECONDS)),
                )
            except asyncio.TimeoutError:
                audit_event(
                    f"websocket snapshot build timeout; sending minimal snapshot client={client_key}",
                    level="warning",
                )
                fallback_data = realtime_state.snapshot_compact(
                    max_alerts=0,
                    max_logs=0,
                    max_splunk_alerts=0,
                    max_blocked_alerts=0,
                    max_user_logins=0,
                    max_login_failures=0,
                )
                fallback_payload = {"event_type": "snapshot", **fallback_data}
                fallback_bytes = orjson.dumps(normalize_ws_payload(fallback_payload))
                snapshot_text = fallback_bytes.decode("utf-8")
                snapshot_bytes = int(len(fallback_bytes))
    try:
        snap_ms = await _ws_send_text_timed(websocket, snapshot_text, timeout=WS_SNAPSHOT_SEND_TIMEOUT_SECONDS)
        ws_metrics.on_snapshot_sent(snapshot_bytes, snap_ms)
        ws_metrics.on_send_ok(snap_ms)
    except asyncio.TimeoutError:
        ws_metrics.on_send_timeout()
        if handshake_local_queue is not None:
            local_event_broker.unsubscribe(handshake_local_queue)
            handshake_local_queue = None
        await _safe_websocket_close(websocket)
        ws_metrics.on_disconnect(client_key)
        return
    except Exception:
        ws_metrics.on_send_error()
        if handshake_local_queue is not None:
            local_event_broker.unsubscribe(handshake_local_queue)
            handshake_local_queue = None
        await _safe_websocket_close(websocket)
        ws_metrics.on_disconnect(client_key)
        return

    try:

        publisher_tasks = [
            asyncio.create_task(
                _stream_alerts_to_websocket(websocket, local_queue=handshake_local_queue)
            )
        ]
        handshake_local_queue = None

        receiver_task = asyncio.create_task(_consume_websocket_client(websocket))

        done, pending = await asyncio.wait(

            {*publisher_tasks, receiver_task},

            return_when=asyncio.FIRST_COMPLETED,

        )

        for task in pending:

            task.cancel()

        await asyncio.gather(*pending, return_exceptions=True)

        for task in done:

            task.result()

    except WebSocketDisconnect:
        print(f"[WS] Client disconnected: {client_host}")
        pass

    except asyncio.CancelledError:

        raise

    except RuntimeError:

        pass

    finally:
        if handshake_local_queue is not None:
            local_event_broker.unsubscribe(handshake_local_queue)
        ws_metrics.on_disconnect(client_key)



@app.post("/predict")

@audit_performance()





async def predict(request: Request, bg_tasks: BackgroundTasks) -> Any:

    try:

        payload = await request.json()

    except Exception:

        raise HTTPException(status_code=400, detail="Malformed JSON Payload")



    client_ip = request.client.host if request.client else "Unknown"

    req_timestamp = _utc_now_iso()

    sig_data = payload[0] if isinstance(payload, list) and len(payload) > 0 else payload

    signature = {k: sig_data[k] for k in list(sig_data.keys())[:3]} if isinstance(sig_data, dict) else "No data"

    print(f"\n[TRACE] API /predict hit at {req_timestamp}")

    print(f"[TRACE] Client IP: {client_ip}")

    print(f"[TRACE] Payload Signature: {signature}\n")


    if isinstance(payload, list):

        events = payload

    elif isinstance(payload, dict):

        events = [payload.get("result", payload)]

    else:

        raise HTTPException(status_code=400, detail="Payload must be a JSON object or array")


    responses: List[Dict[str, Any]] = []

    if len(events) > 1 and not any(isinstance(ev, dict) and "Failed_Logins" in ev for ev in events):

        valid_events = [ev for ev in events if isinstance(ev, dict)]
        if not valid_events:
            raise HTTPException(status_code=400, detail="No valid events supplied")
        return await _predict_many_legacy(valid_events, bg_tasks)


    for event in events:

        if not isinstance(event, dict):

            continue


        src_ip = str(event.get("src_ip", "Unknown Splunk Traffic"))

        if src_ip in ("None", ""):

            src_ip = "Unknown Splunk Traffic"


        dest_ip = str(event.get("dst_ip", event.get("dest_ip", "Unknown Splunk Traffic")))

        if dest_ip in ("None", ""):

            dest_ip = "Unknown Splunk Traffic"


        current_time = _display_now()

        event_ts = _utc_now_iso()

        if _event_has_silent_dashboard_ip(event, src_ip, dest_ip):
            logging.info(
                "predict silent_ip_suppressed src=%s dest=%s silent_ips=%s",
                src_ip,
                dest_ip,
                ",".join(sorted(SILENT_DASHBOARD_IPS)),
            )
            responses.append(
                {
                    "status": "Suppressed",
                    "attack_type": "Suppressed Traffic",
                    "accuracy": "0.00%",
                    "suppressed": True,
                }
            )
            continue


        if "Failed_Logins" in event:

            fails = int(event.get("Failed_Logins", 0))

            # â”€â”€ DIAGNOSTIC: log brute-force via /predict path â”€â”€
            try:
                splunk_bruteforce_logger.info(
                    "BRUTE_FORCE_VIA_PREDICT | endpoint=/predict | src_ip=%s | dst_ip=%s | "
                    "Failed_Logins=%s | threshold_met=%s | raw_event_keys=%s",
                    src_ip, dest_ip, fails, fails >= 5, list(event.keys()),
                )
            except Exception:
                pass  # Diagnostics must never block production
            # â”€â”€ END DIAGNOSTIC â”€â”€

            if fails >= 5:

                geo = await safe_get_geoip_bounded(src_ip, PREDICT_GEOIP_INLINE_TIMEOUT_SECONDS)

                threat_intelligence = await safe_fetch_threat_intelligence_bounded(
                    src_ip,
                    PREDICT_THREAT_INTEL_INLINE_TIMEOUT_SECONDS,
                )

                # Brute-force attack type: Failed_Logins is an application-layer
                # signal from Splunk. Preserve the actual attack class instead
                # of mapping it to a network scan label.
                attack_type = "Warning: Brute Force Attempt"

                confidence = "100.00%"

                alert = _build_alert(

                    current_time=current_time,

                    event_ts=event_ts,

                    src_ip=src_ip,

                    dest_ip=dest_ip,

                    geo=geo,

                    protocol="SSH",

                    port=22,

                    attack_type=attack_type,

                    severity="Critical" if fails > 50 else "High",

                    confidence=confidence,

                    confidence_score=1.0,

                    status="Blocked by model",

                    target_system="SSH Server",

                    threat_intelligence=threat_intelligence,

                    src_port=str(event.get("src_port") or "--"),

                    dest_port="22",

                    event_data=event,

                )

                log_entry = _build_log_entry(
                    current_time=current_time,
                    event_ts=event_ts,
                    event_type="threat",
                    src_ip=src_ip,
                    dest_ip=dest_ip,
                    protocol="SSH",
                    details=f"Brute Force ({fails} failed logins)",
                    attack_type=attack_type,
                    confidence=confidence,
                    confidence_score=1.0,
                    status="Blocked by model",
                    src_port="--",
                    dest_port="22",
                    event_data=event,
                )

                realtime_state.record_event(

                    event_type="threat",

                    log_entry=log_entry,

                    ai_confidence=100.0,

                    attack_detected_at=current_time,

                    alert=alert,

                    attack_type=attack_type,

                )

                publish_event(

                    {

                        "event_type": "threat",

                        "time": current_time,

                        "event_ts": event_ts,

                        "timestamp": event_ts,

                        "alert": alert,

                        "log": log_entry,

                        "stats_delta": _build_stats_delta("threat", attack_type),

                        "last_ai_confidence": 100.0,

                        "last_attack_detected_at": current_time,

                    }

                )

                _enqueue_artifact_job(
                    bg_tasks,
                    alert,
                    _build_artifact_event_context(
                        event,
                        source="AI SSH Heuristic",
                        event_ts=event_ts,
                        detected_at=current_time,
                        attack_type=attack_type,
                        model_reason=[f"Repeated SSH authentication failures observed: {fails} failed attempts."],
                    ),
                    "MedaShieldSOC: Blocked by Model",
                    f"Automated defense neutralized {attack_type} from {src_ip} (Confidence: 100%).",
                    True,
                    False,
                )

                responses.append(

                    {

                        "status": "Attack",

                        "attack_type": attack_type,

                        "accuracy": confidence,

                    }

                )

                continue


        # â”€â”€ NEW PIPELINE PREDICTION â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        # Feed the full raw event (including src_ip, dest_ip) to the new pipeline.
        # The new pipeline internally handles feature extraction, model inference,
        # and rule-based attack classification via attack_engine.py.
        try:

            new_result = await _predict_single_bounded(event)

            is_attack = bool(new_result.get("is_attack", False))
            attack_type_new = str(new_result.get("attack_type", "Normal Traffic"))
            prob = float(new_result.get("confidence_score", 0.0))
            accuracy = f"{round(prob * 100, 2)}%"

            # Map Normal Traffic from new engine to the old API's "Normal" label
            if attack_type_new == "Normal Traffic":
                is_attack = False

            print(
                f"[TRACE] New Pipeline for {src_ip}: "
                f"is_attack={is_attack} type={attack_type_new} prob={prob:.4f}"
            )

            audit_event(
                f"Prediction for {src_ip}: is_attack={is_attack} type={attack_type_new} "
                f"prob={prob:.4f}",
                level="info",
            )

        except HTTPException:

            raise

        except Exception as exc:

            audit_event(f"AI prediction failed for {src_ip}: {exc}", level="warning")

            raise HTTPException(status_code=500, detail="AI inference failed")
        # â”€â”€ END NEW PIPELINE PREDICTION â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


        if is_attack:

            geo = await safe_get_geoip_bounded(src_ip, PREDICT_GEOIP_INLINE_TIMEOUT_SECONDS)

            threat_intelligence = await safe_fetch_threat_intelligence_bounded(
                src_ip,
                PREDICT_THREAT_INTEL_INLINE_TIMEOUT_SECONDS,
            )

            port = int(_as_float(event.get("dest_port"), 0))

            # Use the attack type from the new pipeline (attack_engine.py)
            attack_type = attack_type_new

            should_block = prob >= 0.80

            alert_status = "Blocked by model" if should_block else "Pending Review"

            severity = "High" if prob > 0.90 else "Medium"

            alert = _build_alert(

                current_time=current_time,

                event_ts=event_ts,

                src_ip=src_ip,

                dest_ip=dest_ip,

                geo=geo,

                protocol=str(event.get("proto", "TCP")),

                port=port,

                attack_type=attack_type,

                    severity=severity,

                    confidence=accuracy,

                    confidence_score=prob,

                    status=alert_status,

                    target_system="Internal Network",

                    threat_intelligence=threat_intelligence,

                    src_port=str(event.get("src_port") or "--"),

                    dest_port=str(event.get("dest_port") or port),

                    event_data=event,

                )

            log_entry = _build_log_entry(

                current_time=current_time,

                event_ts=event_ts,

                event_type="threat",

                src_ip=src_ip,

                dest_ip=dest_ip,

                protocol=alert["protocol"],

                details=f"AI: {attack_type} ({accuracy})",

                attack_type=attack_type,

                confidence=accuracy,

                confidence_score=prob,

                status=alert_status,

                src_port=str(event.get("src_port") or "--"),

                dest_port=str(event.get("dest_port") or "--"),

                event_data=event,

            )

            realtime_state.record_event(

                event_type="threat",

                log_entry=log_entry,

                ai_confidence=round(prob * 100, 2),

                attack_detected_at=current_time,

                alert=alert,

                attack_type=attack_type,

            )

            publish_event(

                {

                    "event_type": "threat",

                    "time": current_time,

                    "event_ts": event_ts,

                    "timestamp": event_ts,

                    "alert": alert,

                    "log": log_entry,

                    "stats_delta": _build_stats_delta("threat", attack_type),

                    "last_ai_confidence": round(prob * 100, 2),

                    "last_attack_detected_at": current_time,

                }

            )


            title = (
                "MedaShieldSOC: Blocked by Model"
                if should_block
                else "MedaShieldSOC: Need Review"
            )

            body = (
                f"Automated defense neutralized {attack_type} from {src_ip} (Confidence: {accuracy})."
                if should_block
                else f"Human review required for {attack_type} from {src_ip} (Confidence: {accuracy})."
            )

            _enqueue_artifact_job(
                bg_tasks,
                alert,
                _build_artifact_event_context(
                    event,
                    source="AI Detection Engine",
                    event_ts=event_ts,
                    detected_at=current_time,
                    attack_type=attack_type,
                    model_reason=new_result.get("reason", []),
                    network_features=new_result.get("network_features", {}),
                    features_used_by_model=new_result.get("features_used_by_model", new_result.get("features_used", {})),
                ),
                title,
                body,
                should_block,
            )

            responses.append({"status": "Attack", "attack_type": attack_type, "accuracy": accuracy})

        else:

            log_entry = _build_log_entry(

                current_time=current_time,

                event_ts=event_ts,

                event_type="normal",

                src_ip=src_ip,

                dest_ip=dest_ip,

                protocol=str(event.get("proto", "TCP")),

                details="Normal",

                attack_type="Normal",

                confidence=accuracy,

                confidence_score=prob,

                status="Normal",

                src_port=str(event.get("src_port") or "--"),

                dest_port=str(event.get("dest_port") or "--"),

                event_data=event,

            )

            realtime_state.record_event(

                event_type="normal",

                log_entry=log_entry,

                ai_confidence=round(prob * 100, 2),

            )

            publish_event(

                {

                    "event_type": "normal",

                    "time": current_time,

                    "event_ts": event_ts,

                    "timestamp": event_ts,

                    "log": log_entry,

                    "stats_delta": _build_stats_delta("normal"),

                    "last_ai_confidence": round(prob * 100, 2),

                    "attack_type": "Normal"

                }

            )

            responses.append({"status": "Normal", "attack_type": "Normal", "accuracy": accuracy})


    if not responses:

        raise HTTPException(status_code=400, detail="No valid events supplied")

    return responses[0] if len(responses) == 1 else responses


def _to_legacy_predict_response(result: Dict[str, Any]) -> Dict[str, Any]:

    is_attack = bool(result.get("is_attack", str(result.get("status", "")).lower() == "attack"))
    attack_type = str(result.get("attack_type") or ("Normal" if not is_attack else "Unknown Attack"))
    if not is_attack or attack_type == "Normal Traffic":
        return {"status": "Normal", "attack_type": "Normal", "accuracy": f"{round(_as_float(result.get('confidence'), 0.0) * 100, 2)}%"}

    confidence = _as_float(result.get("confidence_score"), _as_float(result.get("confidence"), 0.0))
    return {
        "status": "Attack",
        "attack_type": attack_type,
        "accuracy": f"{round(confidence * 100, 2)}%",
    }


async def _predict_many_legacy(events: List[Dict[str, Any]], bg_tasks: Optional[BackgroundTasks]) -> List[Dict[str, Any]]:

    request_id = str(uuid4())
    post_sem = asyncio.Semaphore(max(1, int(PREDICT_BATCH_POST_CONCURRENCY)))
    loop = asyncio.get_running_loop()

    async def _infer_chunk(chunk: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        try:
            return await asyncio.wait_for(
                loop.run_in_executor(_INFERENCE_EXECUTOR, _new_predict_batch, chunk),
                timeout=max(0.5, float(PREDICT_BATCH_INFERENCE_TIMEOUT_SECONDS)),
            )
        except asyncio.TimeoutError:
            audit_event(
                f"/predict multi-event batch inference timeout; falling back to per-event inference size={len(chunk)}",
                level="warning",
            )
            return await asyncio.gather(*[_predict_single_bounded(ev) for ev in chunk])

    async def _post_event(ev: Dict[str, Any], prediction: Dict[str, Any]) -> Dict[str, Any]:
        async with post_sem:
            return await run_in_threadpool(_handle_event_and_publish, ev, request_id, bg_tasks, prediction)

    processed_results: List[Dict[str, Any]] = []
    chunk_size = max(1, int(PREDICT_BATCH_CHUNK_SIZE))
    for i in range(0, len(events), chunk_size):
        chunk = events[i : i + chunk_size]
        predictions = await _infer_chunk(chunk)
        processed = await asyncio.gather(*[_post_event(ev, pred) for ev, pred in zip(chunk, predictions)])
        processed_results.extend(processed)

    return [_to_legacy_predict_response(item) for item in processed_results]


def _handle_event_and_publish(
    event: Dict[str, Any],
    request_id: str = None,
    bg_tasks: Optional[BackgroundTasks] = None,
    new_result: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    current_time = _display_now()
    event_ts = _utc_now_iso()
    
    src_ip = str(event.get("src_ip", "Unknown Splunk Traffic"))
    if src_ip in ("None", ""):
        src_ip = "Unknown Splunk Traffic"
        
    dest_ip = str(event.get("dst_ip", event.get("dest_ip", "Unknown Splunk Traffic")))
    if dest_ip in ("None", ""):
        dest_ip = "Unknown Splunk Traffic"

    if _event_has_silent_dashboard_ip(event, src_ip, dest_ip):
        logging.info(
            "predict_batch silent_ip_suppressed src=%s dest=%s silent_ips=%s",
            src_ip,
            dest_ip,
            ",".join(sorted(SILENT_DASHBOARD_IPS)),
        )
        return _silent_dashboard_response(
            src_ip=src_ip,
            dest_ip=dest_ip,
            request_id=request_id,
            current_time=current_time,
            event_ts=event_ts,
        )

    # Use the new pipeline correctly (optionally supplied by a batch inference worker).
    if new_result is None:
        new_result = _new_predict_single(event)
    
    is_attack = bool(new_result.get("is_attack", False))
    attack_type = str(new_result.get("attack_type", "Normal Traffic"))
    prob = float(new_result.get("confidence_score", 0.0))
    accuracy = f"{round(prob * 100, 2)}%"
    
    if attack_type == "Normal Traffic":
        is_attack = False

    if is_attack and _is_victim_response_flow(src_ip, dest_ip, event):
        response_type = "Victim Response"
        attacker_ip = _victim_response_attacker_ip(src_ip, dest_ip, event)
        response_details = (
            f"Victim response from monitored device {src_ip}; original model label was {attack_type}."
            + (f" Blocking attacker {attacker_ip} only." if attacker_ip else " No external attacker IP was identified for blocking.")
        )
        response_context = _build_artifact_event_context(
            event,
            source="Victim Response",
            event_ts=event_ts,
            detected_at=current_time,
            attack_type=attack_type,
            model_reason=new_result.get("reason", []),
            network_features=new_result.get("network_features", {}),
            features_used_by_model=new_result.get("features_used_by_model", new_result.get("features_used", {})),
        )
        response_context["response_type"] = response_type
        response_context["suppressed_attack_type"] = attack_type
        response_context["victim_response"] = True
        response_context["attacker_ip"] = attacker_ip
        response_context["blocked_ip"] = attacker_ip

        log_entry = _build_log_entry(
            current_time=current_time,
            event_ts=event_ts,
            event_type="threat",
            src_ip=src_ip,
            dest_ip=dest_ip,
            protocol=str(event.get("proto") or "TCP"),
            details=response_details,
            attack_type=attack_type,
            confidence=accuracy,
            confidence_score=prob,
            status="Victim Response",
            src_port=str(event.get("src_port") or "--"),
            dest_port=str(event.get("dest_port") or "--"),
            event_data=response_context,
        )
        log_entry["response_type"] = response_type
        log_entry["victim_response"] = True
        alert = _build_alert(
            current_time=current_time,
            event_ts=event_ts,
            src_ip=src_ip,
            dest_ip=dest_ip,
            geo=get_geoip_fast(src_ip),
            protocol=log_entry["proto"],
            port=int(_as_float(event.get("dest_port"), 0)),
            attack_type=attack_type,
            severity="High" if prob > 0.90 else "Medium",
            confidence=accuracy,
            confidence_score=prob,
            status="Victim Response",
            target_system="Monitored Network Device",
            threat_intelligence=_cached_or_default_threat_intelligence(src_ip),
            src_port=str(event.get("src_port") or "--"),
            dest_port=str(event.get("dest_port") or "--"),
            event_data=response_context,
            source="Victim Response",
        )
        alert["attacker_ip"] = attacker_ip
        alert["blocked_ip"] = attacker_ip
        alert["blocked_by"] = "Victim Response Policy" if attacker_ip else ""
        alert["response_type"] = response_type
        alert["victim_response"] = True
        realtime_state.record_response_event(alert, log_entry)
        publish_event({
            "event_type": "threat",
            "time": current_time,
            "event_ts": event_ts,
            "timestamp": event_ts,
            "alert": alert,
            "log": log_entry,
            "stats_delta": _build_stats_delta("threat", attack_type),
            "last_ai_confidence": round(prob * 100, 2),
            "attack_type": attack_type,
            "response_type": response_type,
        })
        if bg_tasks is not None:
            if attacker_ip:
                bg_tasks.add_task(block_ip_firewall, attacker_ip)
                bg_tasks.add_task(
                    send_action_to_splunk,
                    src_ip=attacker_ip,
                    attack_type=attack_type,
                    blocked_by="victim_response",
                    probability=prob,
                )
            _enqueue_artifact_job(
                bg_tasks,
                alert,
                response_context,
                f"MedaShieldSOC: Victim Response for {attack_type}",
                response_details,
                False,
            )
        elif attacker_ip:
            block_ip_firewall(attacker_ip)
            send_action_to_splunk(
                src_ip=attacker_ip,
                attack_type=attack_type,
                blocked_by="victim_response",
                probability=prob,
            )
        logging.info(
            "predict_batch victim_response victim=%s attacker=%s suppressed_type=%s conf=%.4f",
            src_ip,
            attacker_ip or "",
            attack_type,
            prob,
        )
        return {
            "status": "victim_response",
            "is_attack": True,
            "attack_type": attack_type,
            "response_type": response_type,
            "victim_response": True,
            "suppressed_attack_type": attack_type,
            "confidence": prob,
            "confidence_score": prob,
            "attack_probability": prob,
            "normal_probability": max(0.0, 1.0 - prob),
            "timestamp": current_time,
            "request_id": request_id,
            "src_ip": src_ip,
            "dest_ip": dest_ip,
            "attacker_ip": attacker_ip,
            "blocked_ip": attacker_ip,
            "network_features": new_result.get("network_features", {}),
            "features_used_by_model": new_result.get("features_used_by_model", new_result.get("features_used", {})),
            "reason": new_result.get("reason", []),
        }

    log_entry = _build_log_entry(
        current_time=current_time,
        event_ts=event_ts,
        event_type="threat" if is_attack else "normal",
        src_ip=src_ip,
        dest_ip=dest_ip,
        protocol=str(event.get("proto") or "TCP"),
        details=f"Identified as {attack_type} ({prob:.2f})",
        attack_type=attack_type,
        confidence=accuracy,
        confidence_score=prob,
        status="Threat" if is_attack else "Normal",
        src_port=str(event.get("src_port") or "--"),
        dest_port=str(event.get("dest_port") or "--"),
        event_data=event,
    )

    alert = None
    if is_attack:
        should_block = prob >= 0.80
        threat_intelligence = _cached_or_default_threat_intelligence(src_ip)
        alert = _build_alert(
            current_time=current_time,
            event_ts=event_ts,
            src_ip=src_ip,
            dest_ip=dest_ip,
            geo=get_geoip_fast(src_ip),
            protocol=log_entry["proto"],
            port=int(_as_float(event.get("dest_port"), 0)),
            attack_type=attack_type,
            severity="High" if prob > 0.90 else "Medium",
            confidence=accuracy,
            confidence_score=prob,
            status="Blocked by model" if should_block else "Pending Review",
            target_system="Internal Network",
            threat_intelligence=threat_intelligence,
            src_port=str(event.get("src_port") or "--"),
            dest_port=str(event.get("dest_port") or "--"),
            event_data=event,
        )
        realtime_state.record_event(
            event_type="threat",
            alert=alert,
            log_entry=log_entry,
            ai_confidence=round(prob * 100, 2),
            attack_detected_at=current_time,
            attack_type=attack_type,
        )
        publish_event({
            "event_type": "threat",
            "time": current_time,
            "event_ts": event_ts,
            "timestamp": event_ts,
            "alert": alert,
            "log": log_entry,
            "stats_delta": _build_stats_delta("threat", attack_type),
            "last_ai_confidence": round(prob * 100, 2),
            "attack_type": attack_type
        })
        if bg_tasks is not None:
            title = "MedaShieldSOC: Blocked by Model" if should_block else "MedaShieldSOC: Need Review"
            body = (
                f"Automated defense neutralized {attack_type} from {src_ip} (Confidence: {accuracy})."
                if should_block
                else f"Human review required for {attack_type} from {src_ip} (Confidence: {accuracy})."
            )
            _enqueue_artifact_job(
                bg_tasks,
                alert,
                _build_artifact_event_context(
                    event,
                    source="AI Batch Detection Engine",
                    event_ts=event_ts,
                    detected_at=current_time,
                    attack_type=attack_type,
                    model_reason=new_result.get("reason", []),
                    network_features=new_result.get("network_features", {}),
                    features_used_by_model=new_result.get("features_used_by_model", new_result.get("features_used", {})),
                ),
                title,
                body,
                should_block,
            )
        logging.info(f"predict_batch (splunk) for {src_ip}: is_attack=True type={attack_type} conf={prob:.4f}")
        return {
            "status": "attack",
            "is_attack": True,
            "attack_type": attack_type,
            "confidence": prob,
            "confidence_score": prob,
            "attack_probability": prob,
            "normal_probability": 1.0 - prob,
            "timestamp": current_time,
            "request_id": request_id,
            "src_ip": src_ip,
            "dest_ip": dest_ip,
            "network_features": new_result.get("network_features", {}),
            "features_used_by_model": new_result.get("features_used_by_model", new_result.get("features_used", {})),
            "reason": new_result.get("reason", [])
        }
    else:
        realtime_state.record_event(
            event_type="normal",
            log_entry=log_entry,
            ai_confidence=round(prob * 100, 2),
        )
        publish_event({
            "event_type": "normal",
            "time": current_time,
            "event_ts": event_ts,
            "timestamp": event_ts,
            "log": log_entry,
            "stats_delta": _build_stats_delta("normal"),
            "last_ai_confidence": round(prob * 100, 2),
            "attack_type": "Normal"
        })
        logging.info(f"predict_batch (splunk) for {src_ip}: is_attack=False type=Normal Traffic conf={prob:.4f}")
        return {
            "status": "normal",
            "is_attack": False,
            "attack_type": "Normal Traffic",
            "confidence": prob,
            "confidence_score": prob,
            "attack_probability": 1.0 - prob,
            "normal_probability": prob,
            "timestamp": current_time,
            "request_id": request_id,
            "src_ip": src_ip,
            "dest_ip": dest_ip,
            "network_features": new_result.get("network_features", {}),
            "features_used_by_model": new_result.get("features_used_by_model", new_result.get("features_used", {})),
            "reason": new_result.get("reason", [])
        }


@app.post("/predict_batch/")
@app.post("/predict_batch")
@audit_performance()
async def predict_batch(request: Request, bg_tasks: BackgroundTasks = None) -> Any:
    request_id = str(uuid4())
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON format")

    # NOTE: GeoIP/ThreatIntel pre-fetching is performed after payload normalization below
    # using bounded chunks to avoid gather/task explosions under heavy load.

    if isinstance(body, dict):
        # â”€â”€ SAFE PAYLOAD ADAPTER â”€â”€
        # Detect Splunk brute force/alert payload sent to wrong endpoint
        res = body.get("result", body)
        if "Alert_Type" in res or "Failed_Logins" in res or "alert_name" in res:
            # Mock a request so splunk_alert can process it
            async def mock_receive():
                import orjson
                return {"type": "http.request", "body": orjson.dumps(body)}
            request._receive = mock_receive
            # Call the correct endpoint handler safely
            return await splunk_alert(request, bg_tasks or BackgroundTasks())
            
        elif ("user" in res or "target_user" in res) and ("src_ip" in res) and ("Failed_Logins" not in res) and ("Alert_Type" not in res):
            # It's a User Login payload sent to the wrong endpoint
            async def mock_receive():
                import orjson
                return {"type": "http.request", "body": orjson.dumps(body)}
            request._receive = mock_receive
            return await user_login(request, bg_tasks or BackgroundTasks())
        # â”€â”€ END SAFE PAYLOAD ADAPTER â”€â”€

    # ---------------------------------------------------------------
    # Normalize supported batch payload shapes into a list of events
    # ---------------------------------------------------------------
    wrap_single = False
    events: List[Dict[str, Any]] = []

    if isinstance(body, dict):
        if "result" in body and isinstance(body.get("result"), dict):
            events = [body.get("result", {})]
            wrap_single = True
        elif "logs" in body and isinstance(body.get("logs"), list):
            events = [item for item in body.get("logs", []) if isinstance(item, dict)]
        else:
            events = [body]
            wrap_single = True
    elif isinstance(body, list):
        events = [item for item in body if isinstance(item, dict)]
    else:
        raise HTTPException(status_code=400, detail="Unsupported batch payload format")

    if not events:
        raise HTTPException(status_code=400, detail="No valid events supplied")

    # ---------------------------------------------------------------
    # Pre-fetch GeoIP + ThreatIntel in bounded chunks (cache warm)
    # ---------------------------------------------------------------
    try:
        unique_ips = {str(ev.get("src_ip", "")).strip() for ev in events if ev.get("src_ip")}
        unique_ips.discard("")
        if unique_ips:
            ip_list = list(unique_ips)
            prefetch_chunk = max(10, int(PREDICT_BATCH_PREFETCH_CHUNK))
            for i in range(0, len(ip_list), prefetch_chunk):
                chunk = ip_list[i : i + prefetch_chunk]
                await asyncio.gather(*[safe_get_geoip_fast(ip) for ip in chunk], return_exceptions=True)
                await asyncio.gather(
                    *[
                        safe_fetch_threat_intelligence_bounded(
                            ip,
                            PREDICT_THREAT_INTEL_INLINE_TIMEOUT_SECONDS,
                        )
                        for ip in chunk
                    ],
                    return_exceptions=True,
                )
    except Exception as pre_err:
        logging.error(f"[PRE-FETCH] Failed to pre-warm cache: {pre_err}")

    # ---------------------------------------------------------------
    # Bounded inference + bounded post-processing (no executor flood)
    # ---------------------------------------------------------------
    post_sem = asyncio.Semaphore(max(1, int(PREDICT_BATCH_POST_CONCURRENCY)))

    async def _infer_event(ev: Dict[str, Any]) -> Dict[str, Any]:
        loop = asyncio.get_running_loop()
        future: asyncio.Future = loop.create_future()
        try:
            ML_INFERENCE_QUEUE.put_nowait((ev, future))
        except Exception:
            return await run_in_threadpool(_new_predict_single, ev)

        try:
            return await asyncio.wait_for(
                future,
                timeout=max(0.2, float(PREDICT_BATCH_INFERENCE_TIMEOUT_SECONDS)),
            )
        except asyncio.TimeoutError:
            try:
                future.cancel()
            except Exception:
                pass
            return await run_in_threadpool(_new_predict_single, ev)

    async def _process_event(ev: Dict[str, Any], prediction: Dict[str, Any]) -> Dict[str, Any]:
        async with post_sem:
            return await run_in_threadpool(_handle_event_and_publish, ev, request_id, bg_tasks, prediction)

    results: List[Dict[str, Any]] = []
    chunk_size = max(1, int(PREDICT_BATCH_CHUNK_SIZE))
    for i in range(0, len(events), chunk_size):
        chunk = events[i : i + chunk_size]
        predictions = await asyncio.gather(*[_infer_event(ev) for ev in chunk])
        processed = await asyncio.gather(*[_process_event(ev, pred) for ev, pred in zip(chunk, predictions)])
        results.extend(processed)

    return [results[0]] if wrap_single and results else results


@app.get("/test-attack")

def test_attack() -> Any:


    if str(os.getenv("SENTRAIQ_ENABLE_TEST_ATTACK", "")).strip().lower() not in {"1", "true", "yes"}:
        return {
            "test_payload_sent": None,
            "api_response": {
                "status": "disabled",
                "detail": "Test attack injection is disabled by default. Set SENTRAIQ_ENABLE_TEST_ATTACK=1 for local validation.",
            },
        }


    hardcoded_attack = {

        "src_ip": "198.51.100.22",

        "dest_ip": "10.0.0.5",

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

        "is_realtime_rule": "1"

    }

    try:

        response = requests.post(f"{API_BASE_URL}/predict", json=[hardcoded_attack], timeout=5)

        return {"test_payload_sent": hardcoded_attack, "api_response": response.json()}

    except Exception as e:

        return {"error": str(e)}



@app.post("/splunk-alert")
@audit_performance()
async def splunk_alert(request: Request, bg_tasks: BackgroundTasks) -> Dict[str, Any]:

    if API_PAYLOAD_TRACE_ENABLED:
        print("\n[DEBUG] Incoming request to /splunk-alert detected!")
    if API_PAYLOAD_TRACE_ENABLED:
        print(f"[DEBUG] Headers: {request.headers}")
    try:
        body = await request.json()
        if API_PAYLOAD_TRACE_ENABLED:
            print(f"[DEBUG] Raw Body: {_redact_for_log(body)}\n")
        else:
            pass
    except Exception as e:
        print(f"[DEBUG] Failed to parse JSON: {e}\n")
        raise HTTPException(status_code=400, detail="Malformed JSON Payload")

    splunk_inline_allowed, splunk_backpressure_total = _allow_splunk_inline_processing()
    if not splunk_inline_allowed:
        if (splunk_backpressure_total % 50) == 1:
            audit_event(
                f"splunk alert backpressure active: dropped_inline_total={splunk_backpressure_total}",
                level="warning",
            )
        return {"status": "processed", "backpressure": "splunk_inline_rate_limited"}

    if SPLUNK_DEBUG_FILE_ENABLED:
        try:
            def _write_splunk_debug():
                try:
                    import datetime
                    with open("splunk_debug.log", "a") as f:
                        if API_PAYLOAD_TRACE_ENABLED:
                            f.write(f"[{_utc_now_iso()}] Headers: {request.headers}\n")
                            f.write(f"[{_utc_now_iso()}] Body: {_redact_for_log(body)}\n\n")
                        else:
                            result_payload = body.get("result", body) if isinstance(body, dict) else {}
                            keys = list(result_payload.keys()) if isinstance(result_payload, dict) else []
                            f.write(f"[{_utc_now_iso()}] /splunk-alert payload redacted keys={keys}\n\n")
                except Exception as e:
                    print(f"[DEBUG] Failed to write to splunk_debug.log: {e}")
            bg_tasks.add_task(_write_splunk_debug)
        except Exception as e:
            print(f"[DEBUG] Failed to queue splunk_debug.log task: {e}")


    result = body.get("result", body)


    src_ip = result.get("src_ip", "Unknown")



    if "Alert_Type" in result or "Failed_Logins" in result:

        dest_ip = result.get("dst_ip", "Unknown")

        target_user = result.get("target_user", "Unknown")

        failed_logins = result.get("Failed_Logins", "Unknown")

        successful_logins = result.get("Successful_Logins", "0")

        alert_name = result.get("Alert_Type", "Brute Force Detected")

        extra_fields = {"target_user": target_user, "failed_logins": failed_logins, "successful_logins": successful_logins}

        # â”€â”€ DIAGNOSTIC: log full brute-force payload reception â”€â”€
        try:
            _bf_expected = ["_time", "Alert_Type", "target_user", "src_ip", "dst_ip", "Target_System", "Failed_Logins", "Successful_Logins"]
            _bf_missing = [f for f in _bf_expected if f not in result]
            splunk_bruteforce_logger.info(
                "BRUTE_FORCE_RECEIVED | endpoint=/splunk-alert | src_ip=%s | dst_ip=%s | Alert_Type=%s | "
                "target_user=%s | Failed_Logins=%s | Successful_Logins=%s | Target_System=%s | "
                "_time=%s | missing_fields=%s | raw_result_keys=%s",
                src_ip, dest_ip, alert_name, target_user, failed_logins, successful_logins,
                result.get("Target_System", "N/A"), result.get("_time", "N/A"),
                _bf_missing or "none", list(result.keys()),
            )
        except Exception:
            pass  # Diagnostics must never block production
        # â”€â”€ END DIAGNOSTIC â”€â”€

    else:

        dest_ip = result.get("targets", result.get("dst_ip", "Unknown"))

        alert_name = result.get("alert_name", "Lateral Movement Detected")

        ports = result.get("ports", "Unknown")

        attempts = result.get("attempts", "Unknown")

        extra_fields = {"ports": ports, "attempts": attempts, "targets": dest_ip}


    if _event_has_silent_dashboard_ip(result, src_ip, dest_ip):
        logging.info(
            "splunk_alert silent_ip_suppressed src=%s dest=%s silent_ips=%s",
            src_ip,
            dest_ip,
            ",".join(sorted(SILENT_DASHBOARD_IPS)),
        )
        return {
            "status": "suppressed",
            "reason": "silent_ip_allowlist",
            "src_ip": src_ip,
            "dest_ip": dest_ip,
            "silent_ips": sorted(SILENT_DASHBOARD_IPS),
        }


    # Use Splunk's _time when available for accurate event timestamp
    splunk_time = result.get("_time")
    if splunk_time:
        parsed_splunk_dt = _parse_timestamp_to_utc(splunk_time)
        if parsed_splunk_dt is not None:
            current_time = _format_local_timestamp(parsed_splunk_dt.astimezone(SOC_TIMEZONE))
            event_ts = _dt_to_iso_utc_z(parsed_splunk_dt)
        else:
            current_time = _display_now()
            event_ts = _utc_now_iso()
    else:
        current_time = _display_now()
        event_ts = _utc_now_iso()

    severity = "Critical" if "COMPROMISED" in alert_name.upper() or "UNAUTHORIZED" in alert_name.upper() else "High"

    splunk_realtime_id = f"splunk-preview-{uuid4()}"
    preview_alert = {
        "alert_id": splunk_realtime_id,
        "_splunk_realtime_id": splunk_realtime_id,
        "time": current_time,
        "timestamp": event_ts,
        "event_ts": event_ts,
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "protocol": "Splunk",
        "attack_type": alert_name,
        "attack_category": alert_name,
        "severity": severity,
        "confidence": "100.00%",
        "confidence_score": 1.0,
        "status": "Splunk Enforcement",
        "status_code": "blocked",
        "status_label": "Blocked by Splunk",
        "target_system": str(result.get("Target_System", "Splunk Log Aggregator")),
        "source": "Splunk Enforcement",
        "event_data": result,
    }
    preview_alert.update(extra_fields)
    publish_event(
        {
            "event_type": "splunk_preview",
            "time": current_time,
            "event_ts": event_ts,
            "timestamp": event_ts,
            "alert": preview_alert,
            "source": "splunk",
        }
    )

    geo = await safe_get_geoip_bounded(src_ip, SPLUNK_GEOIP_INLINE_TIMEOUT_SECONDS)

    threat_intelligence = await safe_fetch_threat_intelligence_bounded(
        src_ip,
        SPLUNK_THREAT_INTEL_INLINE_TIMEOUT_SECONDS,
    )


    alert = _build_alert(

        current_time=current_time,

        event_ts=event_ts,

        src_ip=src_ip,

        dest_ip=dest_ip,

        geo=geo,

        protocol="Splunk",

        port=0,

        attack_type=alert_name,

        severity=severity,

        confidence="100.00%",

        confidence_score=1.0,

        status="Splunk Enforcement",

        target_system=str(result.get("Target_System", "Splunk Log Aggregator")),

        threat_intelligence=threat_intelligence,

        event_data=result,

        source="Splunk Enforcement",

    )



    alert["source"] = "Splunk Enforcement"
    alert["_splunk_realtime_id"] = splunk_realtime_id

    alert.update(extra_fields)


    log_entry = _build_log_entry(

        current_time=current_time,

        event_ts=event_ts,

        event_type="threat",

        src_ip=src_ip,

        dest_ip=dest_ip,

        protocol="Splunk",

        details=f"Splunk Enforcement: {alert_name}",

        attack_type=alert_name,

        confidence="100.00%",

        confidence_score=1.0,

        status="Splunk Enforcement",

        event_data=result,

    )


    realtime_state.record_event(

        event_type="threat",

        log_entry=log_entry,

        ai_confidence=100.0,

        attack_detected_at=current_time,

        alert=alert,

        attack_type=alert_name,

    )


    publish_event(

        {

            "event_type": "threat",

            "time": current_time,

            "event_ts": event_ts,

            "timestamp": event_ts,

            "alert": alert,

            "log": log_entry,

            "stats_delta": _build_stats_delta("threat", alert_name),

            "last_ai_confidence": 100.0,

            "last_attack_detected_at": current_time,

            "source": "splunk",

        }

    )


    # â”€â”€ DIAGNOSTIC: confirm successful brute-force alert processing â”€â”€
    try:
        splunk_bruteforce_logger.info(
            "BRUTE_FORCE_PROCESSED | alert_id=%s | alert_name=%s | src_ip=%s | "
            "dest_ip=%s | severity=%s | extra_fields=%s",
            alert.get("alert_id", "N/A"), alert_name, src_ip,
            dest_ip, severity, extra_fields,
        )
    except Exception:
        pass  # Diagnostics must never block production
    # â”€â”€ END DIAGNOSTIC â”€â”€

    # â”€â”€ Generate PDF Report â”€â”€
    def _generate_splunk_report(s_ip, a_type, sev, d_ip, proto, st, conf_score, ev_data, t_intel):
        try:
            generate_pdf_report(
                src_ip=s_ip,
                attack_type=a_type,
                confidence="100.00%",
                severity=sev,
                dest_ip=d_ip,
                protocol=proto,
                status=st,
                prob=conf_score,
                event_data=ev_data,
                threat_intelligence=t_intel
            )
        except Exception as exc:
            logging.error(f"Splunk PDF report failed: {exc}", exc_info=True)

    host = result.get("host", src_ip)
    user = result.get("user", result.get("target_user", "Unknown"))

    _enqueue_artifact_job(
        bg_tasks,
        alert,
        result,
        "MedaShieldSOC: Blocked by Splunk",
        f"Splunk intelligence neutralized {alert_name} from {src_ip} (Target: {result.get('Target_System', 'Internal')}).",
        True,
    )

    return {"status": "processed"}




def _record_privilege_escalation_result(result: Dict[str, Any], bg_tasks: BackgroundTasks) -> None:
    last_seen = result.get("last_seen", _display_now())
    alert_name = result.get("alert_name", "Privilege Escalation Detected")
    host = result.get("Target_System", result.get("dest_ip", result.get("dst_ip", result.get("host", "Unknown"))))
    user = result.get("target_user", result.get("user", "Unknown"))
    failed_sudo_sessions = result.get("failed_sudo_sessions", "0")

    event_ts = _utc_now_iso()
    parsed_dt = _parse_timestamp_to_utc(last_seen)
    if parsed_dt:
        event_ts = _dt_to_iso_utc_z(parsed_dt)
        current_time = _format_local_timestamp(parsed_dt.astimezone(SOC_TIMEZONE))
    else:
        current_time = last_seen

    extra_fields = {
        "last_seen": last_seen,
        "host": host,
        "user": user,
        "failed_sudo_sessions": failed_sudo_sessions,
    }

    splunk_realtime_id = f"splunk-preview-{uuid4()}"
    preview_alert = {
        "alert_id": splunk_realtime_id,
        "_splunk_realtime_id": splunk_realtime_id,
        "time": current_time,
        "timestamp": event_ts,
        "event_ts": event_ts,
        "src_ip": host,
        "dest_ip": "Internal",
        "protocol": "Splunk",
        "attack_type": alert_name,
        "attack_category": alert_name,
        "severity": "High",
        "confidence": "100.00%",
        "confidence_score": 1.0,
        "status": "Splunk Enforcement",
        "status_code": "blocked",
        "status_label": "Blocked by Splunk",
        "target_system": host,
        "source": "Splunk Enforcement",
        "event_data": result,
    }
    preview_alert.update(extra_fields)
    publish_event({
        "event_type": "splunk_preview",
        "time": current_time,
        "event_ts": event_ts,
        "timestamp": event_ts,
        "alert": preview_alert,
        "source": "splunk",
    })

    alert = _build_alert(
        current_time=current_time,
        event_ts=event_ts,
        src_ip=host,
        dest_ip="Internal",
        geo=CAIRO_GEO,
        protocol="Splunk",
        port=0,
        attack_type=alert_name,
        severity="High",
        confidence="100.00%",
        confidence_score=1.0,
        status="Splunk Enforcement",
        target_system=host,
        threat_intelligence={},
        event_data=result,
        source="Splunk Enforcement",
    )
    alert["source"] = "Splunk Enforcement"
    alert["_splunk_realtime_id"] = splunk_realtime_id
    alert.update(extra_fields)

    log_entry = _build_log_entry(
        current_time=current_time,
        event_ts=event_ts,
        event_type="threat",
        src_ip=host,
        dest_ip="Internal",
        protocol="Splunk",
        details=f"Privilege Escalation: {alert_name} on {host} for user {user}",
        attack_type=alert_name,
        confidence="100.00%",
        confidence_score=1.0,
        status="Splunk Enforcement",
        event_data=result,
    )

    realtime_state.record_event(
        event_type="threat",
        log_entry=log_entry,
        ai_confidence=100.0,
        attack_detected_at=current_time,
        alert=alert,
        attack_type=alert_name,
    )

    publish_event({
        "event_type": "threat",
        "time": current_time,
        "event_ts": event_ts,
        "timestamp": event_ts,
        "alert": alert,
        "log": log_entry,
        "stats_delta": _build_stats_delta("threat", alert_name),
        "last_ai_confidence": 100.0,
        "last_attack_detected_at": current_time,
        "source": "splunk",
    })

    _enqueue_artifact_job(
        bg_tasks,
        alert,
        result,
        "MedaShieldSOC: Blocked by Splunk",
        f"Critical: {alert_name} detected on {host} for user {user} (Splunk Enforcement).",
        True,
    )


@app.post("/Privilege_Escalation")
@app.post("/privilege-escalation")
@audit_performance()
async def privilege_escalation(request: Request, bg_tasks: BackgroundTasks) -> Dict[str, Any]:
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Malformed JSON Payload")

    result = body.get("result", body) if isinstance(body, dict) else body
    if isinstance(result, list):
        for item in result:
            if isinstance(item, dict):
                _record_privilege_escalation_result(item, bg_tasks)
        return {"status": "processed"}
    if not isinstance(result, dict):
        result = {}
    _record_privilege_escalation_result(result, bg_tasks)
    return {"status": "processed"}
    
    last_seen = result.get("last_seen", _display_now())
    alert_name = result.get("alert_name", "Privilege Escalation Detected")
    host = result.get("Target_System", result.get("dest_ip", result.get("dst_ip", result.get("host", "Unknown"))))
    user = result.get("target_user", result.get("user", "Unknown"))
    failed_sudo_sessions = result.get("failed_sudo_sessions", "0")

    event_ts = _utc_now_iso()
    parsed_dt = _parse_timestamp_to_utc(last_seen)
    if parsed_dt:
        event_ts = _dt_to_iso_utc_z(parsed_dt)
        current_time = _format_local_timestamp(parsed_dt.astimezone(SOC_TIMEZONE))
    else:
        current_time = last_seen

    extra_fields = {
        "last_seen": last_seen,
        "host": host,
        "user": user,
        "failed_sudo_sessions": failed_sudo_sessions
    }

    alert = _build_alert(
        current_time=current_time,
        event_ts=event_ts,
        src_ip=host,
        dest_ip="Internal",
        geo=CAIRO_GEO,
        protocol="Splunk",
        port=0,
        attack_type=alert_name,
        severity="High",
        confidence="100.00%",
        confidence_score=1.0,
        status="Splunk Enforcement",
        target_system=host,
        threat_intelligence={},
        event_data=result,
        source="Splunk Enforcement",
    )
    alert["source"] = "Splunk Enforcement"
    alert.update(extra_fields)

    log_entry = _build_log_entry(
        current_time=current_time,
        event_ts=event_ts,
        event_type="threat",
        src_ip=host,
        dest_ip="Internal",
        protocol="Splunk",
        details=f"Privilege Escalation: {alert_name} on {host} for user {user}",
        attack_type=alert_name,
        confidence="100.00%",
        confidence_score=1.0,
        status="Splunk Enforcement",
        event_data=result,
    )

    realtime_state.record_event(
        event_type="threat",
        log_entry=log_entry,
        ai_confidence=100.0,
        attack_detected_at=current_time,
        alert=alert,
        attack_type=alert_name
    )

    publish_event({
        "event_type": "threat",
        "time": current_time,
        "event_ts": event_ts,
        "timestamp": event_ts,
        "alert": alert,
        "log": log_entry,
        "stats_delta": _build_stats_delta("threat", alert_name),
        "last_ai_confidence": 100.0,
        "last_attack_detected_at": current_time,
        "source": "splunk"
    })

    # â”€â”€ Generate PDF Report â”€â”€
    def _generate_priv_esc_report(s_ip, a_type, h, u, sudo_fails):
        try:
            generate_pdf_report(
                src_ip=s_ip,
                attack_type=a_type,
                confidence="100.00%",
                severity="High",
                dest_ip="Internal",
                protocol="Splunk",
                status="Splunk Enforcement",
                prob=1.0,
                event_data={"host": h, "user": u, "failed_sudo_sessions": sudo_fails, "source": "Splunk Privilege Escalation"},
                threat_intelligence=fetch_threat_intelligence(s_ip)
            )
        except Exception as exc:
            logging.error(f"Privilege Escalation PDF report failed: {exc}", exc_info=True)

    _enqueue_artifact_job(
        bg_tasks,
        alert,
        result,
        "MedaShieldSOC: Blocked by Splunk",
        f"Critical: {alert_name} detected on {host} for user {user} (Splunk Enforcement).",
        True,
    )

    return {"status": "processed"}



@app.post("/user_login")
@app.post("/user-login")
@audit_performance()
async def user_login(request: Request, bg_tasks: BackgroundTasks) -> Dict[str, Any]:
    try:
        body = await request.json()
        results_raw = body.get("result", body)
        if isinstance(results_raw, dict): results = [results_raw]
        elif isinstance(results_raw, list): results = results_raw
        else: results = []
        await _process_user_login(body, bg_tasks)
        return {"status": "processed", "count": len(results)}
    except Exception:
        raise HTTPException(status_code=400, detail="Malformed JSON Payload")

async def _process_user_login(body: dict, bg_tasks: BackgroundTasks) -> None:
    request = None # Mocked since it's not used directly after json()

    import json
    import os
    
    # Define absolute paths for logs
    api_log_file = os.path.join(BASE_DIR, "api_user_login.json")
    dashboard_log_file = os.path.join(BASE_DIR, "dashboard_user_login.json")
    
    # body is already passed
    # Log exactly what came to the API (overwrite with latest)
    if API_LOGIN_DIAGNOSTICS_ENABLED:
        try:
            asyncio.create_task(
                safe_json_dump(
                    api_log_file,
                    {"payload": body, "status": "received", "timestamp": _display_now(), "error": None},
                    "w",
                )
            )
        except Exception as log_err:
            logging.error(f"Error writing to api_user_login.json: {log_err}")

    # Support both single result dict and list of results from Splunk
    results_raw = body.get("result", body)
    if isinstance(results_raw, dict):
        results = [results_raw]
    elif isinstance(results_raw, list):
        results = results_raw
    else:
        results = []

    processed_count = 0
    for result in results:
        last_seen = result.get("last_seen", _display_now())
        # Robust host extraction
        host_raw = result.get("real_host", result.get("Target_System", result.get("dest_ip", result.get("dst_ip", result.get("host", "Unknown")))))
        
        # Clean up common suffixes for better display
        host = str(host_raw).replace("-VMware-Virtual-Platform", "").replace(".internal", "").strip()
        
        user = result.get("target_user", result.get("user", "Unknown"))
        src_ip = result.get("src_ip", "Unknown")

        event_ts = _utc_now_iso()
        parsed_dt = _parse_timestamp_to_utc(last_seen)
        if parsed_dt:
            event_ts = _dt_to_iso_utc_z(parsed_dt)
            current_time = _format_local_timestamp(parsed_dt.astimezone(SOC_TIMEZONE))
        else:
            current_time = last_seen

        login_event = {
            "event_type": "user_login",
            "event_id": f"log-{time.time()}-{processed_count}",
            "last_seen": last_seen,
            "time": current_time,
            "host": host,
            "user": user,
            "src_ip": src_ip
        }

        # Record in state for snapshot persistence
        try:
            realtime_state.record_login(login_event)
            publish_event(login_event)
            
            # Log what is being sent to the dashboard
            log_entry = {
                    "event": "user_login_sent",
                    "stage": "api_dispatch",
                    "payload": login_event,
                    "timestamp": _display_now()
                }
            if API_LOGIN_DIAGNOSTICS_ENABLED:
                asyncio.create_task(safe_json_dump(dashboard_log_file, log_entry, "a"))
                
            processed_count += 1
        except Exception as e:
            error_msg = f"Error processing/sending login event: {str(e)}"
            try:
                if API_LOGIN_DIAGNOSTICS_ENABLED:
                    asyncio.create_task(
                        safe_json_dump(
                            dashboard_log_file,
                            {"event": "user_login_error", "stage": "api_processing", "error": error_msg, "timestamp": _display_now()},
                            "a",
                        )
                    )
            except Exception as _e:
                logging.error(f"[SYSTEM_HARDENING] Suppressed exception: {_e}", exc_info=True)

    return {"status": "processed", "count": processed_count}


    return {"status": "processed"}





def _normalize_ip_literal(raw_value: Any, *, field_name: str = "ip") -> str:
    candidate = str(raw_value or "").strip()
    if not candidate:
        raise HTTPException(status_code=400, detail=f"Missing '{field_name}' field")
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid IP address for '{field_name}'")


def _payload_candidate_dicts(payload: Any) -> List[Dict[str, Any]]:
    candidates: List[Dict[str, Any]] = []
    if isinstance(payload, dict):
        candidates.append(payload)
        for key in ("result", "data", "event", "alert", "payload", "results"):
            nested = payload.get(key)
            if isinstance(nested, dict):
                candidates.append(nested)
            elif isinstance(nested, list) and len(nested) > 0 and isinstance(nested[0], dict):
                candidates.append(nested[0])
    return candidates


def _first_present_value(payload: Any, *keys: str, default: Any = "") -> Any:
    for candidate in _payload_candidate_dicts(payload):
        for key in keys:
            value = candidate.get(key)
            if value not in (None, "", [], {}):
                return value
    return default


def _clean_host_display(raw_value: Any) -> str:
    cleaned = str(raw_value or "").replace("-VMware-Virtual-Platform", "").replace(".internal", "").strip()
    return cleaned or "Unknown"


def _build_manual_block_geo(ip_address: str) -> Dict[str, Any]:
    try:
        ip_obj = ipaddress.ip_address(ip_address)
        if ip_obj.is_private:
            return {"country": "Internal Network", "lat": 30.05, "lon": 31.24}
    except ValueError:
        pass
    return {"country": "Unknown", "lat": 0.0, "lon": 0.0}


def _build_manual_block_alert(ip_address: str, actor_label: str, request_source: str) -> Dict[str, Any]:
    event_ts = _utc_now_iso()
    current_time = _display_now()
    event_data = {
        "source": "Manual Analyst Action",
        "request_source": request_source,
        "target_user": actor_label,
        "actor": actor_label,
        "event_ts": event_ts,
    }
    return _build_alert(
        current_time=current_time,
        event_ts=event_ts,
        src_ip=ip_address,
        dest_ip="Manual Containment",
        geo=_build_manual_block_geo(ip_address),
        protocol="Manual",
        port=0,
        attack_type="Manual Block Request",
        severity="High",
        confidence="100.00%",
        confidence_score=1.0,
        status="Blocked by Human",
        target_system="Manual Containment",
        threat_intelligence=_default_threat_intel(ip_address),
        event_data=event_data,
        source="Manual Analyst Action",
    )


def _build_manual_block_log_entry(
    *,
    ip_address: str,
    alert: Dict[str, Any],
    actor_label: str,
    request_source: str,
) -> Dict[str, Any]:
    event_ts = str(alert.get("event_ts") or _utc_now_iso())
    current_time = str(alert.get("time") or _display_now())
    attack_type = str(alert.get("attack_type", "Manual Block Request") or "Manual Block Request")
    return _build_log_entry(
        current_time=current_time,
        event_ts=event_ts,
        event_type="threat",
        src_ip=ip_address,
        dest_ip=str(alert.get("dest_ip", "Manual Containment") or "Manual Containment"),
        protocol=str(alert.get("protocol", "Manual") or "Manual"),
        details=f"Manual containment confirmed by {actor_label} via {request_source}",
        attack_type=attack_type,
        confidence=str(alert.get("confidence", "100.00%") or "100.00%"),
        confidence_score=float(alert.get("confidence_score", 1.0) or 1.0),
        status=str(alert.get("status", "Blocked by Human") or "Blocked by Human"),
        event_data={
            "source": "Manual Analyst Action",
            "request_source": request_source,
            "actor": actor_label,
            "attack_type": attack_type,
        },
    )


async def _read_manual_block_body(request: Request) -> Dict[str, Any]:
    try:
        return await request.json()
    except Exception as exc:
        logging.error(f"Malformed JSON in approve_block: {exc}", exc_info=True)
        raise HTTPException(status_code=400, detail="Malformed JSON")


def _extract_bearer_token(request: Request) -> str:
    auth_header = str(request.headers.get("Authorization", "")).strip()
    if not auth_header.lower().startswith("bearer "):
        return ""
    return auth_header[7:].strip()


def _verify_mobile_block_token(request: Request) -> Dict[str, Any]:
    token = _extract_bearer_token(request)
    if not token:
        raise HTTPException(status_code=401, detail="Missing bearer token")

    if not firebase_admin._apps:
        raise HTTPException(status_code=503, detail="Firebase auth is not configured on the API server")

    try:
        return firebase_auth.verify_id_token(token)
    except Exception as exc:
        logging.warning(f"Secure mobile block rejected: {exc}")
        raise HTTPException(status_code=401, detail="Invalid or expired token")


def _manual_block_response(
    *,
    ip_address: str,
    latest_alert: Dict[str, Any],
    alerts_updated: int,
    actor: str,
    log_entry: Optional[Dict[str, Any]] = None,
    created_synthetic_alert: bool = False,
) -> Dict[str, Any]:

    publish_event(
        {
            "event_type": "alert_updated",
            "time": _display_now(),
            "event_ts": _utc_now_iso(),
            "alert": latest_alert,
            "log": log_entry,
        }
    )

    return {
        "status": "success",
        "ip": ip_address,
        "alerts_updated": alerts_updated,
        "actor": actor,
        "alert": latest_alert,
        "created_synthetic_alert": created_synthetic_alert,
    }


def _queue_manual_block_followups(
    *,
    bg_tasks: BackgroundTasks,
    ip_address: str,
    latest_alert: Dict[str, Any],
    actor_label: str,
) -> None:
    bg_tasks.add_task(block_ip_firewall, ip_address)
    bg_tasks.add_task(
        send_action_to_splunk,
        src_ip=ip_address,
        attack_type=latest_alert.get("attack_type", "Unknown"),
        blocked_by="human_admin",
    )
    _enqueue_artifact_job(
        bg_tasks,
        latest_alert,
        latest_alert,
        "MedaShieldSOC: Blocked by Admin",
        f"{actor_label} manually confirmed and blocked {ip_address} for {latest_alert.get('attack_type', 'threat')}.",
        False,
        True,
    )


def _approve_block_internal(
    *,
    ip_address: str,
    bg_tasks: BackgroundTasks,
    actor_label: str,
    request_source: str = "mobile_manual_block",
) -> Dict[str, Any]:
    ip_address = _normalize_ip_literal(ip_address, field_name="ip")
    if _value_has_silent_dashboard_ip(ip_address):
        delivery_logger.info(
            "manual_block silent_ip_suppressed ip=%s actor=%s source=%s",
            ip_address,
            actor_label,
            request_source,
        )
        return {
            "status": "suppressed",
            "reason": "silent_ip_allowlist",
            "ip": ip_address,
            "silent_ips": sorted(SILENT_DASHBOARD_IPS),
        }

    updated_alerts = realtime_state.mark_alert_blocked(ip_address, "Blocked by Human", blocked_by=actor_label)
    created_synthetic_alert = False
    if updated_alerts:
        latest_alert = updated_alerts[-1]
    else:
        latest_alert = _build_manual_block_alert(ip_address, actor_label, request_source)
        log_entry = _build_manual_block_log_entry(
            ip_address=ip_address,
            alert=latest_alert,
            actor_label=actor_label,
            request_source=request_source,
        )
        realtime_state.record_manual_block(latest_alert, log_entry)
        updated_alerts = [latest_alert]
        created_synthetic_alert = True
        delivery_logger.info(
            "manual_block created_synthetic_alert ip=%s actor=%s source=%s",
            ip_address,
            actor_label,
            request_source,
        )

    log_entry = _build_manual_block_log_entry(
        ip_address=ip_address,
        alert=latest_alert,
        actor_label=actor_label,
        request_source=request_source,
    )
    if not created_synthetic_alert:
        realtime_state.append_operational_log(log_entry)

    _queue_manual_block_followups(
        bg_tasks=bg_tasks,
        ip_address=ip_address,
        latest_alert=latest_alert,
        actor_label=actor_label,
    )
    return _manual_block_response(
        ip_address=ip_address,
        latest_alert=latest_alert,
        alerts_updated=len(updated_alerts),
        actor=actor_label,
        log_entry=log_entry,
        created_synthetic_alert=created_synthetic_alert,
    )


@app.post("/mobile/approve_block")
@audit_performance()
async def approve_block(request: Request, bg_tasks: BackgroundTasks) -> Dict[str, Any]:
    body = await _read_manual_block_body(request)
    ip_address = str(body.get("ip", "")).strip()
    request_source = str(body.get("request_source", "mobile_manual_block") or "mobile_manual_block").strip()
    return _approve_block_internal(
        ip_address=ip_address,
        bg_tasks=bg_tasks,
        actor_label="Human",
        request_source=request_source,
    )


@app.post("/mobile/approve_block_secure")
@audit_performance()
async def approve_block_secure(request: Request, bg_tasks: BackgroundTasks) -> Dict[str, Any]:
    verified_user = _verify_mobile_block_token(request)
    body = await _read_manual_block_body(request)
    ip_address = str(body.get("ip", "")).strip()
    request_source = str(body.get("request_source", "mobile_manual_block_secure") or "mobile_manual_block_secure").strip()
    actor_label = str(
        verified_user.get("email")
        or verified_user.get("name")
        or verified_user.get("uid")
        or "Human"
    ).strip()
    return _approve_block_internal(
        ip_address=ip_address,
        bg_tasks=bg_tasks,
        actor_label=actor_label,
        request_source=request_source,
    )



@app.on_event("shutdown")

async def shutdown_event() -> None:
    try:
        realtime_state.save_to_disk(immediate=True)
    except Exception as exc:
        logging.error("Realtime state flush failed on shutdown: %s", exc, exc_info=True)

    if redis_async_client is None:

        return

    try:

        await redis_async_client.aclose()

    except Exception as exc:

        logging.error("Shutdown cleanup failed: %s", exc, exc_info=True)

@app.post("/login-failure")
@app.post("/login_failure")
@audit_performance()
async def login_failure(request: Request) -> Dict[str, Any]:
    try:
        body = await request.json()
        await _process_login_failure(body)
        return {"status": "processed"}
    except Exception:
        raise HTTPException(status_code=400, detail="Malformed JSON")

async def _process_login_failure(body: dict) -> None:

    # body is already passed

    # Diagnostic: log the raw payload to help debug field mapping issues
    if API_LOGIN_DIAGNOSTICS_ENABLED:
        try:
            _diag_path = os.path.join(BASE_DIR, "api_login_failure.json")
            asyncio.create_task(
                safe_json_dump(
                    _diag_path,
                    {"payload": body, "status": "received", "timestamp": _display_now(), "error": None},
                    "w",
                )
            )
        except Exception as _e:
            logging.error(f"[SYSTEM_HARDENING] Suppressed exception: {_e}", exc_info=True)

    raw_result = body.get("result", body) if isinstance(body, dict) else body
    if isinstance(raw_result, list):
        result_payloads = [item for item in raw_result if isinstance(item, dict)]
    elif isinstance(raw_result, dict):
        result_payloads = [raw_result]
    else:
        result_payloads = []

    if not result_payloads:
        result_payloads = [{}]

    processed = 0
    for result_payload in result_payloads:
        # Prefer the nested Splunk result payload first, but keep the raw body as a fallback
        # so existing payload variants continue to work.
        lookup_payload = {"result": result_payload, "payload": body}

        processed_count = len(realtime_state._login_failures) + 1
        last_seen_raw = _first_present_value(lookup_payload, "last_seen", "_time", "time", "timestamp", default=_display_now())
        parsed_dt = _parse_timestamp_to_utc(last_seen_raw)
        if parsed_dt is not None:
            # Use 12-hour format as requested for login_failure
            last_seen = parsed_dt.astimezone(SOC_TIMEZONE).strftime("%Y-%m-%d %I:%M:%S %p")
            event_ts = _dt_to_iso_utc_z(parsed_dt)
        else:
            last_seen = str(last_seen_raw or _display_now())
            event_ts = _utc_now_iso()

        host = _clean_host_display(
            _first_present_value(
                lookup_payload,
                "real_host",
                "host",
                "Target_System",
                "target_system",
                "dst_ip",
                "dest_ip",
                "machine",
                default="Unknown",
            )
        )
        user = str(
            _first_present_value(
                lookup_payload,
                "user",
                "target_user",
                "username",
                "account",
                "Target_User",
                default="Unknown",
            )
            or "Unknown"
        ).strip() or "Unknown"
        src_ip = str(
            _first_present_value(
                lookup_payload,
                "src_ip",
                "src",
                "source_ip",
                "Source_IP",
                "Source_Address",
                "src_address",
                "ip",
                "client_ip",
                "IpAddress",
                "ClientIPAddress",
                default="0.0.0.0",
            )
            or "0.0.0.0"
        ).strip() or "0.0.0.0"
        failed_attempts = str(
            _first_present_value(
                lookup_payload,
                "failed_attempts",
                "Failed_Logins",
                "failed_logins",
                "attempts",
                "count",
                default="0",
            )
            or "0"
        ).strip() or "0"

        failure_entry = {
            "event_id": f"fail-{time.time()}-{processed_count}",
            "last_seen": last_seen,
            "host": host,
            "user": user,
            "src_ip": src_ip,
            "failed_attempts": failed_attempts,
        }

        realtime_state.record_login_failure(failure_entry)

        if host == "Unknown" or user == "Unknown" or src_ip == "0.0.0.0":
            delivery_logger.info(
                "login_failure normalized_with_fallbacks keys=%s host=%s user=%s src_ip=%s",
                list(body.keys()) if isinstance(body, dict) else type(body).__name__,
                host,
                user,
                src_ip,
            )

        publish_event(
            {
                "event_type": "login_failure",
                "time": last_seen,
                "event_ts": event_ts,
                "timestamp": event_ts,
                "data": failure_entry,
                **failure_entry,
            }
        )
        processed += 1

    return {"status": "success", "message": "Login failure recorded"}

if __name__ == "__main__":

    print(f"[*] Starting MedaShieldSOC Engine (Redis + WebSockets) on Port {APP_BIND_PORT}...")

    uvicorn.run(app, host=APP_BIND_HOST, port=APP_BIND_PORT)
