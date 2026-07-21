from __future__ import annotations

import atexit
import json
import logging
import os
import queue
import sys
from datetime import datetime, timezone
from logging.handlers import QueueHandler, QueueListener
from pathlib import Path
from typing import Any, Mapping

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOG_DIR = PROJECT_ROOT / "logs"
TRAFFIC_LOG_DIR = LOG_DIR / "traffic_logs"
APPLICATION_LOG_PATH = LOG_DIR / "application.json"
SENSITIVE_HEADER_KEYS = {
    "authorization",
    "cookie",
    "set-cookie",
    "proxy-authorization",
    "x-api-key",
}
SENSITIVE_FIELD_HINTS = {
    "authorization",
    "api_key",
    "cookie",
    "password",
    "secret",
    "session",
    "signature",
    "token",
}
MAX_STRING_LENGTH = 4096
MAX_COLLECTION_ITEMS = 100

_traffic_logger: logging.Logger | None = None
_traffic_listener: QueueListener | None = None
_attack_logger: logging.Logger | None = None
_attack_listener: QueueListener | None = None


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def ensure_log_directories() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    TRAFFIC_LOG_DIR.mkdir(parents=True, exist_ok=True)


def _truncate_string(value: str, limit: int = MAX_STRING_LENGTH) -> str:
    if len(value) <= limit:
        return value
    return f"{value[:limit]}...[truncated]"


def _normalize_json_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, bytes):
        return _truncate_string(value.decode("utf-8", errors="replace"))
    if isinstance(value, str):
        return _truncate_string(value)
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for key, item in list(value.items())[:MAX_COLLECTION_ITEMS]:
            key_str = str(key)
            if any(hint in key_str.lower() for hint in SENSITIVE_FIELD_HINTS):
                sanitized[key_str] = "[REDACTED]"
            else:
                sanitized[key_str] = _normalize_json_value(item)
        if len(value) > MAX_COLLECTION_ITEMS:
            sanitized["_truncated_fields"] = len(value) - MAX_COLLECTION_ITEMS
        return sanitized
    if isinstance(value, (list, tuple, set)):
        items = list(value)
        normalized_items = [_normalize_json_value(item) for item in items[:MAX_COLLECTION_ITEMS]]
        if len(items) > MAX_COLLECTION_ITEMS:
            normalized_items.append(f"...[{len(items) - MAX_COLLECTION_ITEMS} more items]")
        return normalized_items
    return _truncate_string(str(value))


def sanitize_headers(headers: Mapping[str, Any]) -> dict[str, Any]:
    sanitized: dict[str, Any] = {}
    for key, value in headers.items():
        if key.lower() in SENSITIVE_HEADER_KEYS:
            sanitized[key] = "[REDACTED]"
        else:
            sanitized[key] = _normalize_json_value(value)
    return sanitized


def sanitize_payload(payload: Any) -> Any:
    return _normalize_json_value(payload)


def parse_request_payload(body: bytes, content_type: str | None) -> Any:
    if not body:
        return {}
    if content_type and "application/json" in content_type.lower():
        try:
            return json.loads(body.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {"raw": _truncate_string(body.decode("utf-8", errors="replace"))}
    return {"raw": _truncate_string(body.decode("utf-8", errors="replace"))}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": utc_now_iso(),
            "level": record.levelname,
            "logger": record.name,
        }
        if isinstance(record.msg, Mapping):
            payload.update(sanitize_payload(record.msg))
        else:
            payload["message"] = record.getMessage()
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


class PayloadOnlyJsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        if isinstance(record.msg, Mapping):
            payload = sanitize_payload(record.msg)
        else:
            payload = {"message": record.getMessage()}
        return json.dumps(payload, ensure_ascii=False, default=str)


class JsonArrayFileHandler(logging.Handler):
    def __init__(self, path: Path, encoding: str = "utf-8"):
        super().__init__()
        self.path = Path(path)
        self.encoding = encoding
        self.stream = None
        self._has_entries = False
        self._open_stream()

    def _open_stream(self) -> None:
        self._close_stream()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        stream = open(self.path, "a+", encoding=self.encoding, newline="\n")
        stream.seek(0, os.SEEK_END)
        if stream.tell() == 0:
            stream.write("[]")
            stream.flush()
            has_entries = False
        else:
            has_entries = stream.tell() > 2
        self.stream = stream
        self._has_entries = has_entries

    def _close_stream(self) -> None:
        if self.stream is not None:
            self.stream.close()
            self.stream = None

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.acquire()
            if self.stream is None:
                self._open_stream()
            if self.stream is None:
                return
            message = self.format(record)
            self.stream.seek(0, os.SEEK_END)
            end_position = self.stream.tell()
            trim_size = 2 if self._has_entries else 1
            self.stream.seek(max(end_position - trim_size, 0))
            self.stream.truncate()
            if self._has_entries:
                self.stream.write(",\n")
            else:
                self.stream.write("\n")
            self.stream.write(message)
            self.stream.write("\n]")
            self.stream.flush()
            self._has_entries = True
        except Exception:
            self.handleError(record)
        finally:
            self.release()

    def close(self) -> None:
        try:
            self.acquire()
            self._close_stream()
            super().close()
        finally:
            self.release()


class DailyJsonArrayFileHandler(logging.Handler):
    def __init__(self, directory: Path, prefix: str, backup_count: int = 30, encoding: str = "utf-8"):
        super().__init__()
        self.directory = Path(directory)
        self.prefix = prefix
        self.backup_count = backup_count
        self.encoding = encoding
        self.current_date: str | None = None
        self.current_path: Path | None = None
        self.stream = None
        self._has_entries = False
        self._ensure_stream()

    def _date_stamp(self) -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")

    def _build_path(self, date_stamp: str) -> Path:
        return self.directory / f"{self.prefix}-{date_stamp}.json"

    def _ensure_stream(self) -> None:
        date_stamp = self._date_stamp()
        if self.stream is not None and self.current_date == date_stamp:
            return
        self._open_stream(date_stamp)

    def _open_stream(self, date_stamp: str) -> None:
        self._close_stream()
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self._build_path(date_stamp)
        stream = open(path, "a+", encoding=self.encoding, newline="\n")
        stream.seek(0, os.SEEK_END)
        if stream.tell() == 0:
            stream.write("[]")
            stream.flush()
            has_entries = False
        else:
            has_entries = stream.tell() > 2
        self.stream = stream
        self.current_date = date_stamp
        self.current_path = path
        self._has_entries = has_entries
        self._cleanup_old_files()

    def _cleanup_old_files(self) -> None:
        files = sorted(self.directory.glob(f"{self.prefix}-*.json"))
        excess = len(files) - self.backup_count
        for old_file in files[:max(excess, 0)]:
            try:
                old_file.unlink()
            except OSError:
                pass

    def _close_stream(self) -> None:
        if self.stream is not None:
            self.stream.close()
            self.stream = None

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.acquire()
            self._ensure_stream()
            if self.stream is None:
                return
            message = self.format(record)
            self.stream.seek(0, os.SEEK_END)
            end_position = self.stream.tell()
            trim_size = 2 if self._has_entries else 1
            self.stream.seek(max(end_position - trim_size, 0))
            self.stream.truncate()
            if self._has_entries:
                self.stream.write(",\n")
            else:
                self.stream.write("\n")
            self.stream.write(message)
            self.stream.write("\n]")
            self.stream.flush()
            self._has_entries = True
        except Exception:
            self.handleError(record)
        finally:
            self.release()

    def close(self) -> None:
        try:
            self.acquire()
            self._close_stream()
            super().close()
        finally:
            self.release()


class RawQueueHandler(QueueHandler):
    def prepare(self, record: logging.LogRecord) -> logging.LogRecord:
        prepared = logging.makeLogRecord(record.__dict__.copy())
        prepared.args = None
        prepared.exc_info = None
        prepared.exc_text = None
        return prepared


def configure_application_logging(level: int = logging.INFO) -> logging.Logger:
    ensure_log_directories()

    logger = logging.getLogger("nids")
    if getattr(logger, "_nids_configured", False):
        return logger

    logger.setLevel(level)
    logger.propagate = False
    logger.handlers.clear()

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(level)
    console_handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s"))

    logger.addHandler(console_handler)
    logger._nids_configured = True
    return logger


def _stop_traffic_listener() -> None:
    global _traffic_listener
    if _traffic_listener is not None:
        _traffic_listener.stop()
        _traffic_listener = None


def _stop_attack_listener() -> None:
    global _attack_listener
    if _attack_listener is not None:
        _attack_listener.stop()
        _attack_listener = None


def get_traffic_logger() -> logging.Logger:
    global _traffic_logger, _traffic_listener

    ensure_log_directories()

    if _traffic_logger is not None and _traffic_listener is not None:
        return _traffic_logger

    traffic_queue: queue.Queue[Any] = queue.Queue(maxsize=0)

    file_handler = DailyJsonArrayFileHandler(TRAFFIC_LOG_DIR, "traffic", backup_count=30)
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(JsonFormatter())

    listener = QueueListener(traffic_queue, file_handler, respect_handler_level=True)
    listener.start()

    logger = logging.getLogger("nids.traffic")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.handlers.clear()
    logger.addHandler(RawQueueHandler(traffic_queue))

    _traffic_logger = logger
    _traffic_listener = listener

    atexit.register(_stop_traffic_listener)
    return logger


def get_attack_logger() -> logging.Logger:
    global _attack_logger, _attack_listener

    ensure_log_directories()

    if _attack_logger is not None and _attack_listener is not None:
        return _attack_logger

    attack_queue: queue.Queue[Any] = queue.Queue(maxsize=0)

    file_handler = JsonArrayFileHandler(APPLICATION_LOG_PATH)
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(PayloadOnlyJsonFormatter())

    listener = QueueListener(attack_queue, file_handler, respect_handler_level=True)
    listener.start()

    logger = logging.getLogger("nids.attacks")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.handlers.clear()
    logger.addHandler(RawQueueHandler(attack_queue))

    _attack_logger = logger
    _attack_listener = listener

    atexit.register(_stop_attack_listener)
    return logger
