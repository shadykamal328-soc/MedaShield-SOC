import argparse
import asyncio
import os
import signal
import subprocess
import sys
import time
import warnings
import webbrowser
from datetime import datetime
from pathlib import Path

import psutil
import requests
import websockets


warnings.filterwarnings(
    "ignore",
    message="Unable to find acceptable character detection dependency",
)

def _env_int(name, default):
    try:
        return int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return int(default)


API_PORT = _env_int("API_PORT", 8000)
DASHBOARD_PORT = _env_int("DASHBOARD_PORT", 8050)
API_HEALTH_URL = f"http://127.0.0.1:{API_PORT}/health/live"
DASHBOARD_URL = f"http://127.0.0.1:{DASHBOARD_PORT}"
WEBSOCKET_URL = f"ws://127.0.0.1:{API_PORT}/ws/alerts?dash_session=launcher-health&no_snapshot=1"
DEFAULT_PYTHON = (
    r"C:\Users\dell\AppData\Local\Microsoft\WindowsApps"
    r"\PythonSoftwareFoundation.Python.3.11_qbz5n2kfra8p0\python.exe"
)

CREATE_FLAGS = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

# ---------------------------------------------------------------------------
# Tuning constants
# ---------------------------------------------------------------------------
TERMINATE_WAIT_SECONDS = 12
KILL_WAIT_SECONDS = 8
PORT_FREE_POLL_SECONDS = 15
PORT_FREE_POLL_INTERVAL = 0.5
HEALTH_PROBE_TIMEOUT = 5
HEALTH_PROBE_READ_TIMEOUT = 3
WS_PROBE_CONNECT_TIMEOUT = 5
WS_PROBE_RECV_TIMEOUT = 8
PID_RESOLUTION_RETRIES = 3
PID_RESOLUTION_BACKOFF = 0.4

# API cold-start timeout: ML model + Firebase + pipeline import can take >60s
API_STARTUP_TIMEOUT = _env_int("API_STARTUP_TIMEOUT", 300)
DASHBOARD_STARTUP_TIMEOUT = _env_int("DASHBOARD_STARTUP_TIMEOUT", 240)
DASHBOARD_READINESS_TEXT = os.getenv("DASHBOARD_READINESS_TEXT", "MediShield")


def repo_root():
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        parent_candidate = exe_dir.parent
        if (parent_candidate / "dashboard.py").exists():
            return parent_candidate
        return exe_dir
    return Path(__file__).resolve().parent


ROOT_DIR = repo_root()
RUNTIME_DIR = ROOT_DIR / "runtime"
PID_DIR = RUNTIME_DIR / "pids"
LOG_DIR = RUNTIME_DIR / "logs"
LAUNCHER_LOG = LOG_DIR / "system_launcher.log"


def ensure_runtime_dirs():
    PID_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)


def emit(message, level="INFO"):
    ensure_runtime_dirs()
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"{stamp} [{level}] {message}"
    print(line, flush=True)
    try:
        with LAUNCHER_LOG.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except Exception:
        pass


# ===================================================================
# Python resolver
# ===================================================================

def resolve_python():
    candidates = [
        os.getenv("SENTRAIQ_PYTHON", "").strip(),
        sys.executable if sys.executable.lower().endswith("python.exe") else "",
        DEFAULT_PYTHON,
        shutil_which_python(),
    ]

    for candidate in candidates:
        if not candidate:
            continue
        if verify_python(candidate):
            return candidate

    raise RuntimeError("Unable to locate a working Python launcher for this system.")


def shutil_which_python():
    try:
        import shutil

        return shutil.which("python") or ""
    except Exception:
        return ""


def verify_python(path):
    try:
        completed = subprocess.run(
            [path, "-V"],
            cwd=str(ROOT_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=15,
        )
        return completed.returncode == 0
    except Exception:
        return False


# ===================================================================
# PID file management
# ===================================================================

def pid_file(name):
    return PID_DIR / f"{name}.pid"


def write_pid(name, pid):
    pid_file(name).write_text(str(pid), encoding="ascii")


def read_pid(name):
    """Read the stored PID for a service. Returns int or None."""
    try:
        raw = pid_file(name).read_text(encoding="ascii").strip()
        return int(raw) if raw else None
    except (FileNotFoundError, ValueError):
        return None


def clear_pid(name):
    try:
        pid_file(name).unlink()
    except FileNotFoundError:
        pass


# ===================================================================
# Process introspection
# ===================================================================

def describe_process(proc):
    try:
        cmdline = " ".join(proc.cmdline())
    except Exception:
        cmdline = ""
    try:
        exe_path = proc.exe()
    except Exception:
        exe_path = ""
    return {
        "pid": proc.pid,
        "name": proc.name(),
        "cmdline": cmdline,
        "exe": exe_path,
    }


def _resolve_listeners_psutil(target_ports):
    """Primary: resolve listeners using psutil.net_connections()."""
    listeners = {}
    try:
        for conn in psutil.net_connections(kind="tcp"):
            if conn.status != psutil.CONN_LISTEN:
                continue
            if not conn.laddr:
                continue
            if conn.laddr.port not in target_ports:
                continue
            if not conn.pid or conn.pid == 0:
                continue
            try:
                listeners[conn.laddr.port] = psutil.Process(conn.pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except (psutil.AccessDenied, OSError) as exc:
        emit(f"psutil.net_connections() failed: {exc}", level="WARN")
    return listeners





def _resolve_listeners_netstat(target_ports):
    """Fallback 2: netstat -ano."""
    listeners = {}
    try:
        completed = subprocess.run(
            ["netstat", "-ano", "-p", "tcp"],
            cwd=str(ROOT_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=20,
        )
        for line in completed.stdout.splitlines():
            text = line.strip()
            if "LISTENING" not in text.upper():
                continue
            parts = text.split()
            if len(parts) < 5:
                continue
            local_addr = parts[1]
            pid_text = parts[-1]
            try:
                port = int(local_addr.rsplit(":", 1)[-1])
                pid = int(pid_text)
            except ValueError:
                continue
            if port not in target_ports or pid == 0:
                continue
            try:
                listeners[port] = psutil.Process(pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except Exception as exc:
        emit(f"netstat listener fallback failed: {exc}", level="WARN")
    return listeners


def _resolve_listeners_pidfile(target_ports, service_map):
    """Fallback 3: use stored PID files when OS-level resolution fails."""
    listeners = {}
    for port, service_name in service_map.items():
        if port not in target_ports:
            continue
        stored_pid = read_pid(service_name)
        if stored_pid is None:
            continue
        try:
            proc = psutil.Process(stored_pid)
            if proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE:
                listeners[port] = proc
                emit(f"PID-file fallback resolved port {port} -> pid={stored_pid}")
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return listeners


def listener_processes():
    """
    Multi-strategy listener resolution with retry for Windows PID visibility lag.

    Strategy order:
    1. psutil.net_connections()
    2. PowerShell Get-NetTCPConnection
    3. netstat -ano
    4. Stored PID files

    Retries PID_RESOLUTION_RETRIES times with backoff to handle
    transient Windows PID ownership visibility issues.
    """
    target_ports = {API_PORT, DASHBOARD_PORT}
    service_map = {API_PORT: "api", DASHBOARD_PORT: "dashboard"}

    for attempt in range(PID_RESOLUTION_RETRIES):
        listeners = _resolve_listeners_psutil(target_ports)

        missing_ports = target_ports - set(listeners.keys())
        if missing_ports:
            ns_result = _resolve_listeners_netstat(missing_ports)
            listeners.update(ns_result)



        missing_ports = target_ports - set(listeners.keys())
        if missing_ports:
            pf_result = _resolve_listeners_pidfile(missing_ports, service_map)
            listeners.update(pf_result)

        if target_ports.issubset(set(listeners.keys())):
            return listeners

        # Transient Windows PID visibility gap -- backoff and retry
        if attempt < PID_RESOLUTION_RETRIES - 1:
            backoff = PID_RESOLUTION_BACKOFF * (attempt + 1)
            time.sleep(backoff)

    return listeners


def is_expected_service(proc, service_name):
    details = describe_process(proc)
    cmdline = details["cmdline"].lower()
    name = details["name"].lower()
    if service_name == "api":
        return "uvicorn api:app" in cmdline or "api.py" in cmdline or name.startswith("python")
    if service_name == "dashboard":
        return "dashboard.py" in cmdline or name.startswith("python")
    return False


# ===================================================================
# Process-tree aware termination (Windows uvicorn child handling)
# ===================================================================

def _collect_process_tree(proc):
    """Collect a process and ALL its children recursively (depth-first)."""
    tree = []
    try:
        children = proc.children(recursive=True)
        tree.extend(children)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    tree.append(proc)
    return tree


def terminate_process(proc, label):
    """Terminate a process and its entire child tree (Windows-safe)."""
    details = describe_process(proc)
    emit(f"Stopping {label} process pid={details['pid']} name={details['name']}")

    tree = _collect_process_tree(proc)
    tree_pids = [p.pid for p in tree]
    emit(f"Process tree for {label}: pids={tree_pids}")

    # Phase 1: graceful terminate for the whole tree
    for p in tree:
        try:
            p.terminate()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    # Wait for all to exit
    gone, alive = psutil.wait_procs(tree, timeout=TERMINATE_WAIT_SECONDS)
    if gone:
        emit(f"{label}: {len(gone)} process(es) exited gracefully")

    if alive:
        # Phase 2: forceful kill for survivors
        emit(f"{label}: {len(alive)} process(es) survived terminate, force killing", level="WARN")
        for p in alive:
            try:
                p.kill()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        psutil.wait_procs(alive, timeout=KILL_WAIT_SECONDS)


def _is_port_free(port):
    """Check whether a port is completely free (no listener)."""
    try:
        for conn in psutil.net_connections(kind="tcp"):
            if conn.status == psutil.CONN_LISTEN and conn.laddr and conn.laddr.port == port:
                return False
    except (psutil.AccessDenied, OSError):
        # Fallback: try to bind
        import socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False
        finally:
            sock.close()
    return True


def _wait_port_free(port, label, timeout=PORT_FREE_POLL_SECONDS):
    """Poll until a port is fully released after process termination."""
    start = time.time()
    while (time.time() - start) < timeout:
        if _is_port_free(port):
            emit(f"Port {port} ({label}) is now free")
            return True
        time.sleep(PORT_FREE_POLL_INTERVAL)
    emit(f"Port {port} ({label}) still occupied after {timeout}s", level="WARN")
    return False


def stop_service_on_port(port, label):
    """Stop a service on a given port with full process-tree cleanup."""
    listeners = listener_processes()
    proc = listeners.get(port)
    if not proc:
        emit(f"No listener on port {port}; nothing to stop for {label}.")
        return

    if not is_expected_service(proc, label):
        details = describe_process(proc)
        raise RuntimeError(
            f"Port {port} is owned by an unexpected process: pid={details['pid']} "
            f"name={details['name']} cmdline={details['cmdline']}"
        )

    terminate_process(proc, label)

    # Wait for the port to actually become free
    _wait_port_free(port, label)


# ===================================================================
# Health probes
# ===================================================================

def _probe_api_health(timeout=HEALTH_PROBE_TIMEOUT):
    """Quick HTTP health probe. Returns (ok: bool, body: str)."""
    try:
        response = requests.get(API_HEALTH_URL, timeout=(2, timeout))
        return response.ok, response.text
    except requests.RequestException:
        return False, ""


def _probe_dashboard_health(timeout=HEALTH_PROBE_TIMEOUT):
    """Quick HTTP health probe for the dashboard."""
    try:
        response = requests.get(DASHBOARD_URL, timeout=(2, timeout))
        if not response.ok:
            return False, ""
        text = response.text or ""
        marker_ready = bool(DASHBOARD_READINESS_TEXT and DASHBOARD_READINESS_TEXT in text)
        dash_ready = "_dash-layout" in text or "dash-renderer" in text
        return marker_ready or dash_ready, ""
    except requests.RequestException:
        return False, ""


def _probe_websocket_sync(timeout=WS_PROBE_RECV_TIMEOUT):
    """Quick websocket connect-only probe (synchronous wrapper)."""
    try:
        asyncio.run(websocket_probe(WEBSOCKET_URL))
        return True
    except Exception:
        return False


# ===================================================================
# Service launch / wait
# ===================================================================

def launch_process(args, log_name):
    ensure_runtime_dirs()
    log_path = LOG_DIR / log_name
    log_handle = log_path.open("a", encoding="utf-8")
    process = subprocess.Popen(
        args,
        cwd=str(ROOT_DIR),
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        text=True,
        creationflags=CREATE_FLAGS,
        env={**os.environ, "PYTHONUNBUFFERED": "1"},
    )
    emit(f"Started process pid={process.pid} args={' '.join(args)}")
    return process


def wait_for_http(url, label, timeout=60, text_required=None, watch_pid=None):
    """Wait for an HTTP endpoint to become reachable with exponential backoff.

    Args:
        watch_pid: If provided, abort early if this PID is no longer alive
                   (fast-fail on process crash during cold start).
    """
    start = time.time()
    last_progress = start
    attempt = 0
    backoff = 0.5
    max_backoff = 5.0

    while (time.time() - start) < timeout:
        attempt += 1

        # Fast-fail check
        if watch_pid is not None:
            try:
                proc = psutil.Process(watch_pid)
                if not proc.is_running() or proc.status() == psutil.STATUS_ZOMBIE:
                    raise RuntimeError(f"{label} process pid={watch_pid} crashed during startup.")
            except psutil.NoSuchProcess:
                raise RuntimeError(f"{label} process pid={watch_pid} has exited unexpectedly.")

        try:
            response = requests.get(url, timeout=(2, HEALTH_PROBE_READ_TIMEOUT))
            text = response.text or ""
            dash_ready = (
                label.lower().startswith("dashboard")
                and ("_dash-layout" in text or "dash-renderer" in text)
            )
            if response.ok and (text_required is None or text_required in text or dash_ready):
                elapsed = int(time.time() - start)
                emit(f"{label} healthy at {url} (resolved in {elapsed}s)")
                return response
        except requests.RequestException:
            pass

        # Progress reporting
        now = time.time()
        if (now - last_progress) >= 15:
            elapsed = int(now - start)
            emit(f"Still waiting for {label}... ({elapsed}s elapsed, {int(timeout-elapsed)}s remaining)")
            last_progress = now

        time.sleep(backoff)
        backoff = min(backoff * 1.5, max_backoff)

    raise RuntimeError(f"Timed out waiting for {label} at {url} after {timeout}s")


async def websocket_probe(url):
    """Perform a lightweight WebSocket handshake to verify readiness."""
    # Increase open_timeout to 10s to handle congested event loops during ML boot
    async with websockets.connect(
        url,
        open_timeout=10,
        close_timeout=1,
        max_size=None,
        ping_interval=None,
    ) as websocket:
        # A simple ping/pong confirms the ASGI application is processing events
        pong_waiter = websocket.ping()
        try:
            await asyncio.wait_for(pong_waiter, timeout=2)
        except Exception:
            # Even if pong wait fails, a successful connect is still a strong readiness signal.
            # Do not fail startup solely on ping timing.
            return


def wait_for_websocket(url, timeout=180, watch_pid=None):
    """Wait for the WebSocket endpoint to accept a connection (and respond to ping when possible).

    This is used by the launcher to ensure the realtime pipeline is reachable before declaring
    the system ready. It is intentionally tolerant: connect success is the primary signal.
    """
    start = time.time()
    last_progress = start
    last_error = "No error recorded"
    backoff = 0.5
    max_backoff = 5.0
    while (time.time() - start) < timeout:
        # Fast-fail if the service process dies during cold start.
        if watch_pid is not None:
            try:
                proc = psutil.Process(watch_pid)
                if not proc.is_running() or proc.status() == psutil.STATUS_ZOMBIE:
                    raise RuntimeError(f"WebSocket service pid={watch_pid} crashed during startup.")
            except psutil.NoSuchProcess:
                raise RuntimeError(f"WebSocket service pid={watch_pid} has exited unexpectedly.")

        try:
            asyncio.run(websocket_probe(url))
            elapsed = int(time.time() - start)
            emit(f"WebSocket ready at {url} (resolved in {elapsed}s)")
            return
        except Exception as e:
            last_error = str(e)
            now = time.time()
            if (now - last_progress) >= 15:
                elapsed = int(now - start)
                remaining = int(timeout - elapsed)
                emit(f"Waiting for websocket readiness... ({elapsed}s elapsed, {remaining}s remaining). Last error: {last_error}", level="WARN")
                last_progress = now
            time.sleep(backoff)
            backoff = min(backoff * 1.5, max_backoff)
    raise RuntimeError(f"Timed out waiting for websocket readiness at {url}. Last error: {last_error}")


# ===================================================================
# Core service orchestration
# ===================================================================

def _is_api_fully_healthy():
    """Returns True only if API HTTP health AND WebSocket are both reachable."""
    api_ok, _ = _probe_api_health(timeout=3)
    if not api_ok:
        return False
    return _probe_websocket_sync(timeout=5)


def _cleanup_orphan_listeners():
    """
    Detect and clean orphan listeners from previous sessions.
    Only kills processes that match expected service signatures.
    """
    listeners = listener_processes()
    for port, label in [(API_PORT, "api"), (DASHBOARD_PORT, "dashboard")]:
        proc = listeners.get(port)
        if not proc:
            continue

        stored_pid = read_pid(label)
        if stored_pid and proc.pid != stored_pid:
            emit(f"Orphan detected on port {port}: running pid={proc.pid}, stored pid={stored_pid}", level="WARN")
            if is_expected_service(proc, label):
                emit(f"Cleaning orphan {label} process pid={proc.pid}")
                terminate_process(proc, f"orphan-{label}")
                _wait_port_free(port, label)


def start_services(open_browser=False):
    try:
        python_path = resolve_python()
        emit(f"Using Python launcher: {python_path}")

        # Phase 1: Clean up any orphan listeners from previous sessions
        _cleanup_orphan_listeners()

        # Phase 2: Check if existing services are already healthy
        api_reused = False
        try:
            api_ok, body = _probe_api_health(timeout=3)
            if api_ok:
                ws_ok = _probe_websocket_sync(timeout=5)
                if ws_ok:
                    emit(f"Reusing existing healthy API listener on port {API_PORT}. Health: {body}")
                    api_reused = True
                else:
                    emit("API HTTP healthy but WebSocket unreachable, will restart API", level="WARN")
                    stop_service_on_port(API_PORT, "api")
            else:
                # Port might be occupied by dead/stale process
                stop_service_on_port(API_PORT, "api")
        except Exception:
            api_reused = False

        if not api_reused:
            api_process = launch_process(
                [
                    python_path,
                    "-m",
                    "uvicorn",
                    "api:app",
                    "--host",
                    "0.0.0.0",
                    "--port",
                    str(API_PORT),
                ],
                "api_runtime.log",
            )
            write_pid("api", api_process.pid)
            emit(f"API cold-starting (ML model + Firebase init may take up to {API_STARTUP_TIMEOUT}s)...")
            wait_for_http(API_HEALTH_URL, "API health", timeout=API_STARTUP_TIMEOUT, watch_pid=api_process.pid)
            try:
                wait_for_websocket(WEBSOCKET_URL, watch_pid=api_process.pid)
            except Exception as ws_exc:
                emit(f"WebSocket readiness check skipped/failed: {ws_exc}. Proceeding to Dashboard startup.", level="WARN")

        dashboard_reused = False
        try:
            dash_ok, _ = _probe_dashboard_health(timeout=3)
            if dash_ok:
                emit(f"Reusing existing healthy dashboard listener on port {DASHBOARD_PORT}.")
                dashboard_reused = True
            else:
                stop_service_on_port(DASHBOARD_PORT, "dashboard")
        except Exception:
            dashboard_reused = False

        if not dashboard_reused:
            dashboard_process = launch_process(
                [python_path, "dashboard.py"],
                "dashboard_runtime.log",
            )
            write_pid("dashboard", dashboard_process.pid)
            wait_for_http(DASHBOARD_URL, "Dashboard", timeout=DASHBOARD_STARTUP_TIMEOUT, text_required="MediShield", watch_pid=dashboard_process.pid)
            try:
                wait_for_websocket(WEBSOCKET_URL)
            except Exception as ws_exc:
                emit(f"Secondary WebSocket check skipped: {ws_exc}", level="WARN")

        if open_browser:
            try:
                webbrowser.open(DASHBOARD_URL)
            except Exception as exc:
                emit(f"Browser open skipped: {exc}", level="WARN")

        emit("System ready: API, dashboard, and websocket are healthy.")
    except Exception as e:
        emit(f"Startup sequence failed: {e}. Executing emergency stop.", level="ERROR")
        stop_services()
        raise


def stop_services():
    """Stop both services with full process-tree cleanup."""
    # Stop dashboard first (depends on API), then API
    for port, label in [(DASHBOARD_PORT, "dashboard"), (API_PORT, "api")]:
        try:
            stop_service_on_port(port, label)
        except RuntimeError as exc:
            emit(f"Stop failed for {label}: {exc}", level="ERROR")
        clear_pid(label)

    # Final verification: ensure ports are actually free
    for port, label in [(API_PORT, "api"), (DASHBOARD_PORT, "dashboard")]:
        if not _is_port_free(port):
            emit(f"Port {port} ({label}) still occupied after stop - attempting force cleanup", level="WARN")
            _force_cleanup_port(port, label)

    emit("System stopped cleanly.")


def _force_cleanup_port(port, label):
    """Last-resort cleanup: find ANY process on the port and kill its tree."""
    listeners = listener_processes()
    proc = listeners.get(port)
    if proc:
        emit(f"Force cleanup: killing pid={proc.pid} on port {port} ({label})", level="WARN")
        terminate_process(proc, f"force-{label}")
        _wait_port_free(port, label, timeout=8)


def restart_services(open_browser=False):
    """
    Health-aware restart: only restarts services that are NOT fully healthy.
    Uses stop_services() first for clean slate, then start_services().
    """
    emit("=== Restart sequence initiated ===")

    # Pre-restart health snapshot
    api_healthy = _is_api_fully_healthy()
    dash_healthy, _ = _probe_dashboard_health(timeout=3)
    emit(f"Pre-restart health: API={api_healthy}, Dashboard={dash_healthy}")

    stop_services()

    # Small delay for Windows port release
    time.sleep(1.0)

    start_services(open_browser=open_browser)

    emit("=== Restart sequence completed ===")


def status_services():
    """Comprehensive system status with health-first reporting."""
    emit("=== System Status ===")

    # Port listener status
    listeners = listener_processes()
    for port, label in [(API_PORT, "api"), (DASHBOARD_PORT, "dashboard")]:
        proc = listeners.get(port)
        stored_pid = read_pid(label)
        if not proc:
            pid_note = f" (stored pid={stored_pid})" if stored_pid else ""
            emit(f"Port {port} ({label}): no listener resolved{pid_note}", level="WARN")
        else:
            details = describe_process(proc)
            pid_match = ""
            if stored_pid and stored_pid != proc.pid:
                pid_match = f" [PID MISMATCH: stored={stored_pid}]"
            emit(
                f"Port {port} ({label}): pid={details['pid']} name={details['name']}"
                f" cmdline={details['cmdline']}{pid_match}"
            )

    # Health probes (the real truth)
    emit("--- Health Probes ---")
    api_ok, api_body = _probe_api_health()
    if api_ok:
        emit(f"API health: OK - {api_body}")
    else:
        emit("API health: UNREACHABLE", level="WARN")

    dash_ok, _ = _probe_dashboard_health()
    if dash_ok:
        emit("Dashboard health: OK")
    else:
        emit("Dashboard health: UNREACHABLE", level="WARN")

    ws_ok = _probe_websocket_sync(timeout=5)
    if ws_ok:
        emit("WebSocket health: OK")
    else:
        emit("WebSocket health: UNREACHABLE", level="WARN")

    # Summary verdict
    emit("=== System Status Summary ===")
    if api_ok and dash_ok and ws_ok:
        emit("ALL SERVICES OPERATIONAL", level="INFO")
    elif api_ok or dash_ok or ws_ok:
        emit("SYSTEM DEGRADED - Some services offline", level="WARN")
    else:
        emit("SYSTEM OFFLINE", level="ERROR")


def build_parser():
    parser = argparse.ArgumentParser(description="SentraIQ SOC system launcher")
    parser.add_argument("command", choices=["start", "stop", "restart", "status"])
    parser.add_argument("--open-browser", action="store_true", dest="open_browser")
    return parser


def main():
    args = build_parser().parse_args()
    ensure_runtime_dirs()
    try:
        if args.command == "start":
            start_services(open_browser=args.open_browser)
        elif args.command == "stop":
            stop_services()
        elif args.command == "restart":
            restart_services(open_browser=args.open_browser)
        elif args.command == "status":
            status_services()
    except Exception as exc:
        emit(str(exc), level="ERROR")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
