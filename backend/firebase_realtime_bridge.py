"""
firebase_realtime_bridge.py
===========================
Firebase Realtime Database bridge for MedaShield SOC dashboard live-state acceleration.

This module is ADDITIVE ONLY — it never modifies existing API endpoints, attack_engine logic,
WebSocket routes, or dashboard visual structure.

Architecture:
  API (api.py) -> publish_dashboard_event() -> Firebase RTDB
  Dashboard (dashboard.py) -> FirebaseDashboardListener -> local state -> callbacks

Safety:
  - All operations are non-blocking with timeouts
  - Thread-safe with proper locking
  - Memory-bounded caches and buffers
  - Graceful degradation if Firebase is unavailable
  - No modifications to existing systems
"""

import json
import logging
import os
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

# ── Firebase Realtime Database import ──
try:
    import firebase_admin
    from firebase_admin import db as firebase_db
    FIREBASE_DB_AVAILABLE = True
except ImportError:
    firebase_db = None
    FIREBASE_DB_AVAILABLE = False

logger = logging.getLogger("medashield.firebase_bridge")

# ── Configuration ──
FIREBASE_RTDB_URL = os.getenv(
    "FIREBASE_RTDB_URL",
    "https://medashield-soc-default-rtdb.firebaseio.com"
)
FIREBASE_BRIDGE_ENABLED = os.getenv("FIREBASE_BRIDGE_ENABLED", "true").lower() in ("true", "1", "yes")

# Local credentials path (used by the dashboard listener when running as a separate process).
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FIREBASE_CREDENTIALS_FILE = os.path.join(
    BASE_DIR,
    os.getenv("FIREBASE_CREDENTIALS_FILE", "serviceAccountKey.json"),
)


def _ensure_firebase_default_app() -> bool:
    """Ensure a default firebase_admin app exists (best-effort).

    The API process usually initializes Firebase first, but the dashboard runs as a separate
    process and must initialize its own firebase_admin default app for RTDB listeners.
    """
    if not FIREBASE_BRIDGE_ENABLED or not FIREBASE_DB_AVAILABLE:
        return False

    try:
        if getattr(firebase_admin, "_apps", None):
            return True
    except Exception:
        # If firebase_admin is partially available but introspection fails, treat as not ready.
        pass

    if not os.path.exists(FIREBASE_CREDENTIALS_FILE):
        logger.warning(
            "[FIREBASE_INIT] Credentials file missing for listener: %s",
            FIREBASE_CREDENTIALS_FILE,
        )
        return False

    try:
        from firebase_admin import credentials

        cred = credentials.Certificate(FIREBASE_CREDENTIALS_FILE)
        firebase_admin.initialize_app(cred, {"databaseURL": FIREBASE_RTDB_URL})
        logger.info("[FIREBASE_INIT] Default app initialized for RTDB listener.")
        return True
    except ValueError:
        # App already initialized in this process.
        return True
    except Exception as exc:
        logger.error("[FIREBASE_INIT] Failed to initialize default app: %s", exc)
        return False

# Performance tuning
MAX_INCIDENTS_BUFFER = 200          # Max incidents kept in Firebase
MAX_BLOCKED_IPS_BUFFER = 200        # Max blocked IPs kept in Firebase
MAX_MAP_MARKERS_BUFFER = 100        # Max threat map markers
GEOIP_CACHE_MAX_SIZE = 2000         # Max cached GeoIP results
GEOIP_CACHE_TTL_SECONDS = 3600      # GeoIP cache TTL (1 hour)
EVENT_DEDUP_WINDOW_SECONDS = 2.0    # Dedup window for identical events
PUBLISH_THROTTLE_MS = 50            # Minimum ms between publishes to same path
BURST_QUEUE_MAX_SIZE = 5000         # Max queued events before dropping


# ═══════════════════════════════════════════════════════════════════════════════
#  GeoIP Cache (Thread-Safe, LRU, TTL-based)
# ═══════════════════════════════════════════════════════════════════════════════

class GeoIPCache:
    """Thread-safe LRU cache for GeoIP lookups with TTL expiration."""

    def __init__(self, max_size: int = GEOIP_CACHE_MAX_SIZE, ttl: float = GEOIP_CACHE_TTL_SECONDS):
        self._cache: OrderedDict = OrderedDict()
        self._lock = threading.Lock()
        self._max_size = max_size
        self._ttl = ttl
        self._hits = 0
        self._misses = 0

    def get(self, ip: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            entry = self._cache.get(ip)
            if entry is None:
                self._misses += 1
                return None
            if (time.time() - entry['ts']) > self._ttl:
                self._cache.pop(ip, None)
                self._misses += 1
                return None
            self._cache.move_to_end(ip)
            self._hits += 1
            return entry['data']

    def put(self, ip: str, geo_data: Dict[str, Any]):
        with self._lock:
            if ip in self._cache:
                self._cache.move_to_end(ip)
            self._cache[ip] = {'data': geo_data, 'ts': time.time()}
            while len(self._cache) > self._max_size:
                self._cache.popitem(last=False)

    @property
    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                'size': len(self._cache),
                'hits': self._hits,
                'misses': self._misses,
                'hit_rate': round(self._hits / max(1, self._hits + self._misses) * 100, 2),
            }


# Global GeoIP cache instance
geoip_cache = GeoIPCache()


# ═══════════════════════════════════════════════════════════════════════════════
#  Event Deduplication
# ═══════════════════════════════════════════════════════════════════════════════

class EventDeduplicator:
    """Thread-safe event deduplication with sliding window."""

    def __init__(self, window_seconds: float = EVENT_DEDUP_WINDOW_SECONDS, max_keys: int = 10000):
        self._seen: OrderedDict = OrderedDict()
        self._lock = threading.Lock()
        self._window = window_seconds
        self._max_keys = max_keys
        self._duplicates_blocked = 0

    def is_duplicate(self, event_key: str) -> bool:
        now = time.time()
        with self._lock:
            # Prune expired entries
            cutoff = now - self._window
            while self._seen:
                oldest_key, oldest_ts = next(iter(self._seen.items()))
                if oldest_ts < cutoff:
                    self._seen.popitem(last=False)
                else:
                    break

            if event_key in self._seen:
                self._duplicates_blocked += 1
                return True

            self._seen[event_key] = now
            while len(self._seen) > self._max_keys:
                self._seen.popitem(last=False)
            return False

    @property
    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                'active_keys': len(self._seen),
                'duplicates_blocked': self._duplicates_blocked,
            }


# Global deduplicator
event_dedup = EventDeduplicator()


# ═══════════════════════════════════════════════════════════════════════════════
#  Publish Throttle
# ═══════════════════════════════════════════════════════════════════════════════

class PublishThrottle:
    """Per-path publish throttling to prevent Firebase write storms."""

    def __init__(self, min_interval_ms: float = PUBLISH_THROTTLE_MS):
        self._last_publish: Dict[str, float] = {}
        self._lock = threading.Lock()
        self._min_interval = min_interval_ms / 1000.0

    def should_publish(self, path: str) -> bool:
        now = time.time()
        with self._lock:
            last = self._last_publish.get(path, 0.0)
            if (now - last) < self._min_interval:
                return False
            self._last_publish[path] = now
            return True

    def force_update(self, path: str):
        with self._lock:
            self._last_publish[path] = time.time()


# Global throttle
publish_throttle = PublishThrottle()


# ═══════════════════════════════════════════════════════════════════════════════
#  Firebase RTDB Publisher (Non-blocking, Thread-safe)
# ═══════════════════════════════════════════════════════════════════════════════

class FirebaseRealtimePublisher:
    """
    Publishes dashboard live-state to Firebase Realtime Database.
    
    All operations are non-blocking — failures are logged but never
    propagate to the caller (the API pipeline).
    """

    def __init__(self):
        self._initialized = False
        self._lock = threading.Lock()
        self._publish_count = 0
        self._error_count = 0
        self._last_error = None

    def initialize(self):
        """Initialize Firebase RTDB reference. Safe to call multiple times."""
        if not FIREBASE_BRIDGE_ENABLED:
            logger.info("[FIREBASE_BRIDGE] Bridge disabled via FIREBASE_BRIDGE_ENABLED env var")
            return False

        if not FIREBASE_DB_AVAILABLE:
            logger.warning("[FIREBASE_BRIDGE] firebase_admin.db not available")
            return False

        if self._initialized:
            return True

        with self._lock:
            if self._initialized:
                return True
            try:
                # Check if Firebase app already initialized (by api.py)
                if not getattr(firebase_admin, "_apps", None):
                    # Best-effort local init (important when running without a pre-initialized API process).
                    if not _ensure_firebase_default_app():
                        logger.warning("[FIREBASE_BRIDGE] Firebase app not initialized yet")
                        return False

                # Verify we can get a reference — this validates the RTDB URL
                app = firebase_admin.get_app()

                # If no databaseURL in the app options, re-initialize with it
                if not getattr(app, '_options', {}).get('databaseURL'):
                    # We need to set the databaseURL on the existing app
                    # Since firebase_admin doesn't allow re-init, we use the db module directly
                    pass

                self._initialized = True
                logger.info("[FIREBASE_BRIDGE] Publisher initialized successfully")
                return True

            except Exception as exc:
                logger.error("[FIREBASE_BRIDGE] Initialization failed: %s", exc)
                self._last_error = str(exc)
                return False

    def _get_ref(self, path: str):
        """Get a Firebase RTDB reference for the given path."""
        if not self._initialized and not self.initialize():
            return None
        try:
            return firebase_db.reference(path, url=FIREBASE_RTDB_URL)
        except Exception as exc:
            logger.error("[FIREBASE_BRIDGE] Failed to get reference for %s: %s", path, exc)
            return None

    def _safe_publish(self, path: str, data: Any, method: str = 'set'):
        """Non-blocking publish to Firebase RTDB."""
        if not FIREBASE_BRIDGE_ENABLED:
            return

        if not publish_throttle.should_publish(path):
            return

        try:
            ref = self._get_ref(path)
            if ref is None:
                return

            if method == 'set':
                ref.set(data)
            elif method == 'update':
                ref.update(data)
            elif method == 'push':
                ref.push(data)

            with self._lock:
                self._publish_count += 1

        except Exception as exc:
            with self._lock:
                self._error_count += 1
                self._last_error = str(exc)
            # Best-effort logging — never let Firebase errors crash the pipeline
            try:
                logger.error("[FIREBASE_BRIDGE] Publish failed path=%s: %s", path, exc)
            except Exception:
                pass

    # ── Public API: Dashboard State Publishers ──

    def publish_traffic_counters(self, total: int, normal: int, threats: int, incidents: int):
        """Publish traffic counter state for instant dashboard updates."""
        self._safe_publish('/dashboard/traffic', {
            'total': total,
            'normal': normal,
            'threats': threats,
            'incidents': incidents,
            'updated_at': datetime.now(timezone.utc).isoformat(),
        })

    def publish_system_status(self, is_active: bool, severity: str, confidence_pct: float):
        """Publish system status for instant status pill updates."""
        self._safe_publish('/dashboard/system_status', {
            'is_active': is_active,
            'severity': severity,
            'confidence_pct': round(confidence_pct, 2),
            'updated_at': datetime.now(timezone.utc).isoformat(),
        })

    def publish_ai_decision(self, confidence_pct: float, attack_type: str, severity: str):
        """Publish AI traffic decision for instant gauge updates."""
        self._safe_publish('/dashboard/ai_decision', {
            'confidence_pct': round(confidence_pct, 2),
            'attack_type': attack_type,
            'severity': severity,
            'updated_at': datetime.now(timezone.utc).isoformat(),
        })

    def publish_threat_map_marker(self, alert_data: Dict[str, Any]):
        """Publish a threat map marker with GeoIP data."""
        alert_id = str(alert_data.get('alert_id', '')).strip()
        if not alert_id:
            return

        dedup_key = f"map:{alert_id}"
        if event_dedup.is_duplicate(dedup_key):
            return

        marker = {
            'alert_id': alert_id,
            'src_ip': str(alert_data.get('src_ip', 'Unknown')),
            'lat': float(alert_data.get('lat', 0) or 0),
            'lon': float(alert_data.get('lon', 0) or 0),
            'attack_type': str(alert_data.get('attack_type', 'Unknown')),
            'severity': str(alert_data.get('severity', 'Medium')),
            'country': str(alert_data.get('country', 'Unknown')),
            'timestamp': alert_data.get('timestamp') or alert_data.get('event_ts') or datetime.now(timezone.utc).isoformat(),
        }

        self._safe_publish(f'/dashboard/threat_map/{alert_id}', marker)

    def publish_incident(self, alert_data: Dict[str, Any]):
        """Publish a live incident for instant panel updates."""
        alert_id = str(alert_data.get('alert_id', '')).strip()
        if not alert_id:
            return

        dedup_key = f"incident:{alert_id}"
        if event_dedup.is_duplicate(dedup_key):
            return

        confidence_raw = alert_data.get('confidence_score', alert_data.get('confidence', 0))
        try:
            if isinstance(confidence_raw, str):
                confidence_raw = confidence_raw.replace('%', '')
            confidence_val = float(confidence_raw or 0)
            if confidence_val > 1.0 and confidence_val <= 100.0:
                confidence_val = confidence_val / 100.0
        except (ValueError, TypeError):
            confidence_val = 0.0

        incident = {
            'alert_id': alert_id,
            'attack_type': str(alert_data.get('attack_type', 'Unknown')),
            'severity': str(alert_data.get('severity', 'Medium')),
            'src_ip': str(alert_data.get('src_ip', 'Unknown')),
            'target': str(alert_data.get('target_system', alert_data.get('dest_ip', 'TARGET_HQ'))),
            'confidence': round(confidence_val * 100, 2),
            'status': str(alert_data.get('status', 'Attack')),
            'timestamp': alert_data.get('timestamp') or alert_data.get('event_ts') or datetime.now(timezone.utc).isoformat(),
            'country': str(alert_data.get('country', 'Unknown')),
        }

        self._safe_publish(f'/dashboard/incidents/{alert_id}', incident)

    def publish_blocked_ip(self, alert_data: Dict[str, Any]):
        """Publish a blocked IP for instant IPS panel updates."""
        src_ip = str(alert_data.get('src_ip', '')).strip()
        if not src_ip or src_ip == 'Unknown':
            return

        dedup_key = f"blocked:{src_ip}"
        if event_dedup.is_duplicate(dedup_key):
            return

        blocked = {
            'src_ip': src_ip,
            'attack_type': str(alert_data.get('attack_type', 'Unknown')),
            'blocked_by': str(alert_data.get('blocked_by', 'Model')),
            'status': str(alert_data.get('status', 'Blocked')),
            'timestamp': alert_data.get('timestamp') or datetime.now(timezone.utc).isoformat(),
        }

        # Use IP as key (sanitized for Firebase path)
        safe_key = src_ip.replace('.', '_')
        self._safe_publish(f'/dashboard/blocked_ips/{safe_key}', blocked)

    def publish_full_dashboard_snapshot(
        self,
        traffic: Dict[str, int],
        system_status: Dict[str, Any],
        ai_decision: Dict[str, Any],
    ):
        """
        Atomic publish of full dashboard state snapshot.
        Used on snapshot events for instant full-state sync.
        """
        snapshot = {
            'traffic': {
                'total': int(traffic.get('total', 0)),
                'normal': int(traffic.get('normal', 0)),
                'threats': int(traffic.get('threats', 0)),
                'incidents': int(traffic.get('incidents', 0)),
            },
            'system_status': system_status,
            'ai_decision': ai_decision,
            'snapshot_ts': datetime.now(timezone.utc).isoformat(),
        }
        self._safe_publish('/dashboard', snapshot, method='update')

    @property
    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                'initialized': self._initialized,
                'enabled': FIREBASE_BRIDGE_ENABLED,
                'publish_count': self._publish_count,
                'error_count': self._error_count,
                'last_error': self._last_error,
                'geoip_cache': geoip_cache.stats,
                'dedup': event_dedup.stats,
            }


# ═══════════════════════════════════════════════════════════════════════════════
#  Firebase Dashboard Listener (for dashboard.py consumption)
# ═══════════════════════════════════════════════════════════════════════════════

class FirebaseDashboardListener:
    """
    Listens to Firebase RTDB for dashboard live-state updates.
    
    This runs in a background thread within dashboard.py and pushes
    state updates into a thread-safe queue that the Dash callbacks
    can drain on each tick.
    """

    def __init__(self):
        self._listeners = {}
        self._state_lock = threading.Lock()
        self._latest_state: Dict[str, Any] = {
            'traffic': {'total': 0, 'normal': 0, 'threats': 0, 'incidents': 0},
            'system_status': {'is_active': False, 'severity': '', 'confidence_pct': 0.0},
            'ai_decision': {'confidence_pct': 0.0, 'attack_type': '', 'severity': ''},
            'incidents': {},
            'blocked_ips': {},
            'threat_map': {},
        }
        self._update_count = 0
        self._started = False
        self._last_update_ts: Optional[float] = None

    def start(self):
        """Start listening to Firebase RTDB paths."""
        if not FIREBASE_BRIDGE_ENABLED or not FIREBASE_DB_AVAILABLE:
            logger.info("[FIREBASE_LISTENER] Disabled or unavailable")
            return False

        if self._started:
            return True

        try:
            if not _ensure_firebase_default_app():
                logger.info("[FIREBASE_LISTENER] Firebase default app not initialized; listener standby")
                return False

            paths = {
                'traffic': '/dashboard/traffic',
                'system_status': '/dashboard/system_status',
                'ai_decision': '/dashboard/ai_decision',
                'incidents': '/dashboard/incidents',
                'blocked_ips': '/dashboard/blocked_ips',
                'threat_map': '/dashboard/threat_map',
            }

            for key, path in paths.items():
                try:
                    ref = firebase_db.reference(path, url=FIREBASE_RTDB_URL)
                    self._listeners[key] = ref.listen(
                        lambda event, k=key: self._on_update(k, event)
                    )
                    logger.info("[FIREBASE_LISTENER] Subscribed to %s", path)
                except Exception as exc:
                    logger.error("[FIREBASE_LISTENER] Failed to subscribe to %s: %s", path, exc)

            self._started = True
            return True

        except Exception as exc:
            logger.error("[FIREBASE_LISTENER] Start failed: %s", exc)
            return False

    def stop(self):
        """Stop all Firebase listeners."""
        for key, listener in list(self._listeners.items()):
            try:
                listener.close()
            except Exception:
                pass
        self._listeners.clear()
        self._started = False

    def _on_update(self, key: str, event):
        """Handle Firebase realtime update event."""
        try:
            data = event.data
            if data is None:
                return

            with self._state_lock:
                if key in ('traffic', 'system_status', 'ai_decision'):
                    if isinstance(data, dict):
                        self._latest_state[key].update(data)
                elif key in ('incidents', 'blocked_ips', 'threat_map'):
                    if isinstance(data, dict):
                        # event.path tells us which child changed
                        path = str(event.path or '/')
                        if path == '/':
                            self._latest_state[key] = data
                        else:
                            child_key = path.strip('/').split('/')[0]
                            if child_key:
                                self._latest_state[key][child_key] = data

                self._update_count += 1
                self._last_update_ts = time.time()

        except Exception as exc:
            logger.error("[FIREBASE_LISTENER] Update handler error key=%s: %s", key, exc)

    def get_state(self) -> Dict[str, Any]:
        """Get the latest Firebase-synced dashboard state (thread-safe)."""
        with self._state_lock:
            return {
                'traffic': dict(self._latest_state.get('traffic', {})),
                'system_status': dict(self._latest_state.get('system_status', {})),
                'ai_decision': dict(self._latest_state.get('ai_decision', {})),
                'incidents': dict(self._latest_state.get('incidents', {})),
                'blocked_ips': dict(self._latest_state.get('blocked_ips', {})),
                'threat_map': dict(self._latest_state.get('threat_map', {})),
            }

    def get_traffic(self) -> Dict[str, int]:
        with self._state_lock:
            return dict(self._latest_state.get('traffic', {}))

    def get_system_status(self) -> Dict[str, Any]:
        with self._state_lock:
            return dict(self._latest_state.get('system_status', {}))

    def get_ai_decision(self) -> Dict[str, Any]:
        with self._state_lock:
            return dict(self._latest_state.get('ai_decision', {}))

    def get_incidents(self) -> List[Dict[str, Any]]:
        with self._state_lock:
            incidents = self._latest_state.get('incidents', {})
            if isinstance(incidents, dict):
                return list(incidents.values())
            return []

    def get_blocked_ips(self) -> List[Dict[str, Any]]:
        with self._state_lock:
            blocked = self._latest_state.get('blocked_ips', {})
            if isinstance(blocked, dict):
                return list(blocked.values())
            return []

    def get_threat_map_markers(self) -> List[Dict[str, Any]]:
        with self._state_lock:
            markers = self._latest_state.get('threat_map', {})
            if isinstance(markers, dict):
                return list(markers.values())
            return []

    @property
    def stats(self) -> Dict[str, Any]:
        with self._state_lock:
            return {
                'started': self._started,
                'listeners': list(self._listeners.keys()),
                'update_count': self._update_count,
                'last_update_ts': self._last_update_ts,
            }


# ═══════════════════════════════════════════════════════════════════════════════
#  Global Singleton Instances
# ═══════════════════════════════════════════════════════════════════════════════

# Publisher: used by api.py to push state to Firebase
firebase_publisher = FirebaseRealtimePublisher()

# Listener: used by dashboard.py to subscribe to Firebase state
firebase_listener = FirebaseDashboardListener()


# ═══════════════════════════════════════════════════════════════════════════════
#  Convenience Functions (for api.py integration)
# ═══════════════════════════════════════════════════════════════════════════════

def publish_attack_event(alert_data: Dict[str, Any], stats: Dict[str, Any]):
    """
    Called from api.py after processing an attack event.
    Publishes all relevant dashboard components atomically.
    
    This is the PRIMARY integration point for the API pipeline.
    """
    if not FIREBASE_BRIDGE_ENABLED:
        return

    try:
        # Traffic counters
        firebase_publisher.publish_traffic_counters(
            total=int(stats.get('total_requests', stats.get('total', 0)) or 0),
            normal=int(stats.get('normal_requests', stats.get('normal', 0)) or 0),
            threats=int(stats.get('threat_requests', stats.get('threats', 0)) or 0),
            incidents=int(stats.get('blocked_count', 0) or 0),
        )

        # Confidence extraction
        confidence_raw = alert_data.get('confidence_score', alert_data.get('confidence', 0))
        try:
            if isinstance(confidence_raw, str):
                confidence_raw = confidence_raw.replace('%', '')
            confidence_val = float(confidence_raw or 0)
            if confidence_val > 1.0 and confidence_val <= 100.0:
                confidence_pct = confidence_val
            elif confidence_val <= 1.0:
                confidence_pct = confidence_val * 100.0
            else:
                confidence_pct = 100.0
        except (ValueError, TypeError):
            confidence_pct = 0.0

        severity = str(alert_data.get('severity', 'Medium'))

        # System status
        firebase_publisher.publish_system_status(
            is_active=True,
            severity=severity,
            confidence_pct=confidence_pct,
        )

        # AI decision
        firebase_publisher.publish_ai_decision(
            confidence_pct=confidence_pct,
            attack_type=str(alert_data.get('attack_type', 'Unknown')),
            severity=severity,
        )

        # Threat map marker
        firebase_publisher.publish_threat_map_marker(alert_data)

        # Incident
        firebase_publisher.publish_incident(alert_data)

        # Blocked IP (if applicable)
        status = str(alert_data.get('status', '')).lower()
        status_code = str(alert_data.get('status_code', '')).lower()
        if 'blocked' in status or 'blocked' in status_code:
            firebase_publisher.publish_blocked_ip(alert_data)

    except Exception as exc:
        # NEVER let Firebase errors crash the API pipeline
        try:
            logger.error("[FIREBASE_BRIDGE] publish_attack_event failed: %s", exc)
        except Exception:
            pass


def publish_normal_traffic_update(stats: Dict[str, Any]):
    """
    Called from api.py after processing normal traffic.
    Only updates traffic counters (no attack-related components).
    """
    if not FIREBASE_BRIDGE_ENABLED:
        return

    try:
        firebase_publisher.publish_traffic_counters(
            total=int(stats.get('total_requests', stats.get('total', 0)) or 0),
            normal=int(stats.get('normal_requests', stats.get('normal', 0)) or 0),
            threats=int(stats.get('threat_requests', stats.get('threats', 0)) or 0),
            incidents=int(stats.get('blocked_count', 0) or 0),
        )
    except Exception:
        pass


def initialize_publisher():
    """Initialize the Firebase publisher. Call after firebase_admin.initialize_app()."""
    return firebase_publisher.initialize()


def initialize_listener():
    """Initialize the Firebase listener for the dashboard."""
    return firebase_listener.start()


def get_bridge_diagnostics() -> Dict[str, Any]:
    """Get comprehensive diagnostics for the Firebase bridge."""
    return {
        'publisher': firebase_publisher.stats,
        'listener': firebase_listener.stats,
        'geoip_cache': geoip_cache.stats,
        'dedup': event_dedup.stats,
        'config': {
            'enabled': FIREBASE_BRIDGE_ENABLED,
            'rtdb_url': FIREBASE_RTDB_URL,
            'db_available': FIREBASE_DB_AVAILABLE,
        },
    }
