(function () {
    "use strict";

    var MAX_ALERTS = 800;
    var MAX_LOGS = 300;
    var MAX_USER_LOGINS = 300;
    var MAX_FAILURES = 100;
    var MAX_HISTORY = 60;
    var RECENT_WINDOW_MS = 20000;
    var MAP_FADE_MS = 10000;
    var FUTURE_GRACE_MS = 10000;
    var MAX_QUEUE = 1000;
    var NATIVE_WS_STALE_MS = 45000;
    var STRICT_THREAT_CATEGORIES = [
        "Abnormal Traffic",
        "SYN Flood",
        "Land Attack",
        "TCP SYN Scan",
        "ICMP Flood",
        "NULL Flood",
        "UDP Flood",
        "HTTP GET Flood"
    ];
    var THREAT_CATEGORY_COLORS = {
        "Abnormal Traffic": "#00e5ff",
        "SYN Flood": "#3a86ff",
        "Land Attack": "#ff6d00",
        "TCP SYN Scan": "#9b5cff",
        "ICMP Flood": "#00e676",
        "NULL Flood": "#fbbf24",
        "UDP Flood": "#ff3d81",
        "HTTP GET Flood": "#ff1744"
    };

    function noUpdate() {
        return window.dash_clientside ? window.dash_clientside.no_update : undefined;
    }

    function clone(value) {
        try {
            return JSON.parse(JSON.stringify(value || {}));
        } catch (err) {
            return {};
        }
    }

    function arr(value) {
        return Array.isArray(value) ? value.filter(function (item) {
            return item && typeof item === "object";
        }) : [];
    }

    function tail(items, limit) {
        return arr(items).slice(-Math.max(1, limit || 500));
    }

    function toInt(value) {
        var num = Number(value || 0);
        if (!isFinite(num)) {
            return 0;
        }
        return num < 0 ? Math.ceil(num) : Math.floor(num);
    }

    function defaultState() {
        return {
            alerts: [],
            logs: [],
            splunk_alerts: [],
            blocked_alerts: [],
            user_logins: [],
            login_failures: [],
            stats: {
                total_requests: 0,
                normal_requests: 0,
                threat_requests: 0,
                total: 0,
                normal: 0,
                threats: 0,
                last_ai_confidence: 0,
                last_attack_detected_at: null,
                attack_breakdown: {}
            },
            history: {time: [], normal: [], threat: []},
            derived: {
                recent_alerts: [],
                is_active: false,
                severity_counts: {},
                blocked_items: [],
                malicious_total: 0,
                last_recent_confidence: 0
            },
            _cache_meta: {alerts_version: 0, recent_alerts_version: 0},
            _sync_meta: {
                last_ws_seq: 0,
                last_direct_ws_token: "",
                last_threat_event_ts: null,
                last_threat_alert_id: "",
                last_threat_confidence_pct: 0,
                last_threat_severity: "",
                threat_event_counter: 0
            }
        };
    }

    function normalizeRecord(record, receivedAt) {
        var item = clone(record);
        if (item.time_display) {
            item.time = item.time_display;
        }
        if (!item._dashboard_received_ts && receivedAt) {
            item._dashboard_received_ts = receivedAt;
        }
        if (item.severity !== undefined && item.severity !== null) {
            var sev = String(item.severity || "");
            item.severity = sev ? sev.charAt(0).toUpperCase() + sev.slice(1).toLowerCase() : sev;
        }
        if (item.confidence_score !== undefined || item.confidence !== undefined) {
            var raw = item.confidence_score !== undefined ? item.confidence_score : item.confidence;
            var num = parseFloat(String(raw).replace("%", ""));
            if (isFinite(num)) {
                item.confidence_score = num > 1 && num <= 100 ? num / 100 : Math.max(0, Math.min(1, num));
            }
        }
        if ((item.lat === undefined || item.lat === null || item.lat === "") && item.latitude !== undefined) {
            item.lat = item.latitude;
        }
        if ((item.lon === undefined || item.lon === null || item.lon === "") && item.longitude !== undefined) {
            item.lon = item.longitude;
        }
        if ((item.lat === undefined || item.lat === null || item.lat === "") && item.threat_latitude !== undefined) {
            item.lat = item.threat_latitude;
        }
        if ((item.lon === undefined || item.lon === null || item.lon === "") && item.threat_longitude !== undefined) {
            item.lon = item.threat_longitude;
        }
        return item;
    }

    function genericId(record) {
        if (!record || typeof record !== "object") {
            return "";
        }
        if (record.alert_id) { return "alert_id:" + record.alert_id; }
        if (record.event_id) { return "event_id:" + record.event_id; }
        if (record.id) { return "id:" + record.id; }
        return [
            record.event_ts || record.timestamp || record.time || record.last_seen || "",
            record.host || record.target_system || "",
            record.user || record.target_user || "",
            record.src_ip || "",
            record.attack_type || record.details || ""
        ].join("|");
    }

    function alertId(record) {
        if (!record || typeof record !== "object") {
            return "";
        }
        if (record.alert_id) {
            return String(record.alert_id);
        }
        return [
            record.src_ip || "",
            record.event_ts || record.timestamp || record.time || "",
            record.attack_type || "",
            record.source || ""
        ].join("|");
    }

    function notificationId(record) {
        if (!record || typeof record !== "object") {
            return "";
        }
        return genericId(record) || alertId(record) || [
            record.time || record.timestamp || "",
            record.severity || "",
            record.src_ip || "",
            record.country || "",
            record.attack_type || record.details || ""
        ].join("|");
    }

    function notificationInbox() {
        window.__sentraNotificationInbox = arr(window.__sentraNotificationInbox);
        return window.__sentraNotificationInbox;
    }

    function toastSeverityColor(record) {
        var sev = String(record && record.severity || "").toLowerCase();
        if (sev === "critical" || sev === "high") { return "#ff1744"; }
        if (sev === "medium") { return "#ff7a18"; }
        return "#fbbf24";
    }

    function ensureToastStack() {
        var stack = document.getElementById("sentra-realtime-toast-stack");
        if (!stack) {
            stack = document.createElement("div");
            stack.id = "sentra-realtime-toast-stack";
            stack.className = "sentra-realtime-toast-stack";
            document.body.appendChild(stack);
        }
        return stack;
    }

    function emitRealtimeToast(record, receivedAt) {
        if (!record || typeof record !== "object" || !document || !document.body) {
            return;
        }
        var id = notificationId(record);
        window.__sentraToastSeen = window.__sentraToastSeen && typeof window.__sentraToastSeen === "object" ? window.__sentraToastSeen : {};
        if (id && window.__sentraToastSeen[id]) {
            return;
        }
        if (id) {
            window.__sentraToastSeen[id] = true;
        }
        var stack = ensureToastStack();
        var color = toastSeverityColor(record);
        var attack = record.attack_type || record.attack_category || "Threat Detection";
        var src = record.src_ip || record.source_ip || "Unknown";
        var dst = record.dest_ip || record.dst_ip || record.target_ip || "Unknown";
        var sev = String(record.severity || "Medium").toUpperCase();
        var ts = record.time_display || record.time || record.timestamp || record.event_ts || receivedAt || new Date().toISOString();
        var confidence = Math.round(confidencePct(record, record.last_ai_confidence || 0));
        var toast = document.createElement("div");
        toast.className = "sentra-realtime-toast";
        toast.style.setProperty("--toast-severity", color);
        toast.innerHTML = [
            '<div class="sentra-realtime-toast-head">',
            '<span>' + escapeHtml(attack) + '</span>',
            '<strong>' + escapeHtml(sev) + '</strong>',
            '</div>',
            '<div class="sentra-realtime-toast-grid">',
            '<span>Src</span><b>' + escapeHtml(src) + '</b>',
            '<span>Dst</span><b>' + escapeHtml(dst) + '</b>',
            '<span>Confidence</span><b>' + confidence + '%</b>',
            '<span>Time</span><b>' + escapeHtml(String(ts)) + '</b>',
            '</div>'
        ].join("");
        stack.prepend(toast);
        setTimeout(function () {
            toast.classList.add("sentra-toast-leaving");
            setTimeout(function () {
                if (toast && toast.parentNode) {
                    toast.parentNode.removeChild(toast);
                }
            }, 450);
        }, 6000);
        while (stack.children.length > 5) {
            stack.removeChild(stack.lastChild);
        }
    }

    function escapeHtml(value) {
        return String(value === undefined || value === null ? "" : value)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#039;");
    }

    function isPublicIp(ip) {
        var parts = String(ip || "").split(".").map(function (part) { return Number(part); });
        if (parts.length !== 4 || parts.some(function (part) { return !isFinite(part) || part < 0 || part > 255; })) {
            return false;
        }
        if (parts[0] === 10 || parts[0] === 127 || parts[0] === 0) { return false; }
        if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) { return false; }
        if (parts[0] === 192 && parts[1] === 168) { return false; }
        if (parts[0] === 169 && parts[1] === 254) { return false; }
        if (parts[0] === 224 || parts[0] >= 240) { return false; }
        return true;
    }

    function ensureIpGeo(record) {
        var lat = Number(record && record.lat);
        var lon = Number(record && record.lon);
        if (isFinite(lat) && isFinite(lon) && (lat !== 0 || lon !== 0)) {
            return;
        }
        var ip = record && (record.src_ip || record.source_ip);
        if (!isPublicIp(ip)) {
            return;
        }
        window.__sentraGeoCache = window.__sentraGeoCache && typeof window.__sentraGeoCache === "object" ? window.__sentraGeoCache : {};
        window.__sentraGeoPending = window.__sentraGeoPending && typeof window.__sentraGeoPending === "object" ? window.__sentraGeoPending : {};
        if (window.__sentraGeoCache[ip]) {
            record.lat = window.__sentraGeoCache[ip].lat;
            record.lon = window.__sentraGeoCache[ip].lon;
            record.city = record.city || window.__sentraGeoCache[ip].city;
            record.country = record.country || window.__sentraGeoCache[ip].country;
            return;
        }
        if (window.__sentraGeoPending[ip]) {
            return;
        }
        window.__sentraGeoPending[ip] = true;
        fetch("http://ip-api.com/json/" + encodeURIComponent(ip) + "?fields=status,country,city,lat,lon,query", {cache: "force-cache"})
            .then(function (response) { return response.ok ? response.json() : null; })
            .then(function (data) {
                if (!data || data.status !== "success" || !isFinite(Number(data.lat)) || !isFinite(Number(data.lon))) {
                    return;
                }
                window.__sentraGeoCache[ip] = {
                    lat: Number(data.lat),
                    lon: Number(data.lon),
                    city: data.city || "",
                    country: data.country || ""
                };
                var enriched = clone(record);
                enriched.lat = window.__sentraGeoCache[ip].lat;
                enriched.lon = window.__sentraGeoCache[ip].lon;
                enriched.city = enriched.city || window.__sentraGeoCache[ip].city;
                enriched.country = enriched.country || window.__sentraGeoCache[ip].country;
                window.__sentraNativeQueue = Array.isArray(window.__sentraNativeQueue) ? window.__sentraNativeQueue : [];
                window.__sentraNativeQueue.push({event_type: "geo_enriched", alert: enriched});
            })
            .catch(function () {})
            .finally(function () {
                delete window.__sentraGeoPending[ip];
            });
    }

    function rememberNotification(record, receivedAt) {
        if (!record || typeof record !== "object") {
            return;
        }
        var item = normalizeRecord(record, receivedAt || new Date().toISOString());
        var key = notificationId(item);
        if (!key) {
            return;
        }
        var next = notificationInbox().filter(function (existing) {
            return notificationId(existing) !== key;
        });
        next.push(item);
        window.__sentraNotificationInbox = next.slice(-200);
    }

    function upsert(existing, record, limit, idFn, receivedAt) {
        var item = normalizeRecord(record, receivedAt);
        var key = (idFn || genericId)(item) || genericId(item);
        var rows = arr(existing).map(function (row) { return normalizeRecord(row, receivedAt); });
        var replaced = false;
        for (var i = 0; i < rows.length; i += 1) {
            var existingKey = (idFn || genericId)(rows[i]) || genericId(rows[i]);
            if (key && existingKey === key) {
                rows[i] = item;
                replaced = true;
                break;
            }
        }
        if (!replaced) {
            rows.push(item);
        }
        return {items: tail(rows, limit), added: !replaced};
    }

    function mergeSnapshot(existing, incoming, limit, idFn, receivedAt) {
        var map = {};
        arr(existing).forEach(function (record) {
            var item = normalizeRecord(record, receivedAt);
            var key = (idFn || genericId)(item) || genericId(item) || JSON.stringify(item);
            map[key] = item;
        });
        arr(incoming).forEach(function (record) {
            var item = normalizeRecord(record, receivedAt);
            var key = (idFn || genericId)(item) || genericId(item) || JSON.stringify(item);
            map[key] = item;
        });
        return tail(Object.keys(map).map(function (key) { return map[key]; }), limit);
    }

    function confidencePct(record, fallback) {
        var raw = record && (record.confidence_score !== undefined ? record.confidence_score : record.confidence);
        var num = parseFloat(String(raw !== undefined ? raw : fallback || 0).replace("%", ""));
        if (!isFinite(num)) {
            return 0;
        }
        return Math.max(0, Math.min(100, num <= 1 ? num * 100 : num));
    }

    function isBlocked(record) {
        var status = String(record && record.status || "").toLowerCase();
        var code = String(record && record.status_code || "").toLowerCase();
        var by = String(record && record.blocked_by || "").toLowerCase();
        return status.indexOf("blocked") >= 0 || code.indexOf("blocked") >= 0 || by.indexOf("splunk") >= 0 || by.indexOf("human") >= 0 || by.indexOf("model") >= 0;
    }

    function parseTime(record) {
        var raw = record && (record._dashboard_received_ts || record.event_ts || record.timestamp || record.time || record.last_seen);
        var ts = raw ? Date.parse(raw) : NaN;
        return isFinite(ts) ? ts : NaN;
    }

    function isFreshTimestamp(value) {
        var ts = value ? Date.parse(value) : NaN;
        if (!isFinite(ts)) {
            return false;
        }
        var age = Date.now() - ts;
        return age <= RECENT_WINDOW_MS && age >= -FUTURE_GRACE_MS;
    }

    function isFreshRecord(record) {
        var ts = parseTime(record);
        if (!isFinite(ts)) {
            return false;
        }
        var age = Date.now() - ts;
        return age <= RECENT_WINDOW_MS && age >= -FUTURE_GRACE_MS;
    }

    function buildDerived(alerts, blockedAlerts) {
        var recent = arr(alerts).filter(function (item) {
            return isFreshRecord(item);
        }).slice(-12);
        var blockedSource = arr(blockedAlerts).length ? arr(blockedAlerts) : arr(alerts).filter(isBlocked);
        var blockedSeen = {};
        var blockedItems = [];
        blockedSource.slice().reverse().forEach(function (item) {
            var ip = item.src_ip || "Unknown";
            if (!blockedSeen[ip]) {
                blockedSeen[ip] = true;
                blockedItems.push({
                    src_ip: ip,
                    status: item.status || "",
                    blocked_by: item.blocked_by || "",
                    attack_type: item.attack_type || ""
                });
            }
        });
        var severityCounts = {};
        arr(alerts).forEach(function (item) {
            var sev = item.severity || "Unknown";
            severityCounts[sev] = (severityCounts[sev] || 0) + 1;
        });
        return {
            recent_alerts: recent,
            is_active: recent.length > 0,
            severity_counts: severityCounts,
            blocked_items: blockedItems.slice(0, 60),
            malicious_total: blockedSource.length,
            last_recent_confidence: recent.length ? confidencePct(recent[recent.length - 1], 0) : 0
        };
    }

    function mergeStatsSnapshot(currentStats, incomingStats) {
        var merged = clone(currentStats);
        var incoming = clone(incomingStats);
        Object.keys(incoming).forEach(function (key) {
            if (key === "attack_breakdown") { return; }
            if (typeof incoming[key] === "number" && typeof merged[key] === "number") {
                merged[key] = Math.max(merged[key] || 0, incoming[key] || 0);
            } else if (merged[key] === undefined || merged[key] === null || merged[key] === "") {
                merged[key] = incoming[key];
            }
        });
        var breakdown = clone(merged.attack_breakdown);
        Object.keys(incoming.attack_breakdown || {}).forEach(function (key) {
            var mapped = normalizeThreatCategory(key);
            if (!mapped) { return; }
            breakdown[mapped] = Math.max(toInt(breakdown[mapped]), toInt(incoming.attack_breakdown[key]));
        });
        merged.attack_breakdown = breakdown;
        return merged;
    }

    function applyDelta(stats, delta, fallbackAttackType) {
        var updated = clone(stats);
        var total = toInt(delta && delta.total_requests);
        var normal = toInt(delta && delta.normal_requests);
        var threat = toInt(delta && delta.threat_requests);
        if (!total && !normal && !threat && fallbackAttackType) {
            total = 1;
            threat = 1;
        }
        updated.total = toInt(updated.total) + total;
        updated.normal = toInt(updated.normal) + normal;
        updated.threats = toInt(updated.threats) + threat;
        updated.total_requests = updated.total;
        updated.normal_requests = updated.normal;
        updated.threat_requests = updated.threats;
        var breakdown = clone(updated.attack_breakdown);
        Object.keys(delta && delta.attack_breakdown || {}).forEach(function (key) {
            var mapped = normalizeThreatCategory(key);
            if (!mapped) { return; }
            breakdown[mapped] = toInt(breakdown[mapped]) + toInt(delta.attack_breakdown[key]);
        });
        if (fallbackAttackType && !((delta && delta.attack_breakdown || {})[fallbackAttackType])) {
            var fallbackCategory = normalizeThreatCategory(fallbackAttackType);
            if (fallbackCategory) {
                breakdown[fallbackCategory] = toInt(breakdown[fallbackCategory]) + 1;
            }
        }
        updated.attack_breakdown = breakdown;
        return {stats: updated, normal: normal, threat: threat};
    }

    function payloadToken(payload) {
        if (!payload || typeof payload !== "object") {
            return "";
        }
        var nested = payload.alert || payload.data || {};
        return [
            String(payload.event_type || "").toLowerCase(),
            payload.event_id || payload.alert_id || nested.event_id || nested.alert_id || "",
            payload.event_ts || payload.timestamp || payload.time || nested.event_ts || nested.timestamp || nested.time || "",
            payload.src_ip || nested.src_ip || "",
            payload.attack_type || nested.attack_type || payload.user || nested.user || ""
        ].join("|");
    }

    function prepareState(currentState) {
        var state = defaultState();
        var current = clone(
            window.__sentraUnifiedLiveStateCache ||
            window.__sentraNativeLiveStateCache ||
            window.__sentraLiveStateCache ||
            currentState
        );
        Object.keys(state).forEach(function (key) {
            if (current[key] !== undefined) {
                state[key] = current[key];
            }
        });
        state.stats = Object.assign(defaultState().stats, clone(state.stats));
        state.history = Object.assign(defaultState().history, clone(state.history));
        state.derived = Object.assign(defaultState().derived, clone(state.derived));
        state._cache_meta = Object.assign(defaultState()._cache_meta, clone(state._cache_meta));
        state._sync_meta = Object.assign(defaultState()._sync_meta, clone(state._sync_meta));
        return state;
    }

    function applyPayload(state, payload, counters) {
        if (!payload || typeof payload !== "object") {
            return;
        }
        var receivedAt = payload._dashboard_received_ts || new Date().toISOString();
        var ev = String(payload.event_type || "").trim().toLowerCase();
        payload.event_type = ev;

        if (ev === "snapshot") {
            state.alerts = mergeSnapshot(state.alerts, payload.alerts || [], MAX_ALERTS, alertId, receivedAt);
            state.logs = mergeSnapshot(state.logs, payload.logs || [], MAX_LOGS, genericId, receivedAt);
            state.splunk_alerts = mergeSnapshot(state.splunk_alerts, payload.splunk_alerts || [], MAX_ALERTS, alertId, receivedAt);
            state.blocked_alerts = mergeSnapshot(state.blocked_alerts, payload.blocked_alerts || [], MAX_ALERTS, alertId, receivedAt);
            state.user_logins = mergeSnapshot(state.user_logins, payload.user_logins || [], MAX_USER_LOGINS, genericId, receivedAt);
            state.login_failures = mergeSnapshot(state.login_failures, payload.login_failures || [], MAX_FAILURES, genericId, receivedAt);
            state.stats = mergeStatsSnapshot(state.stats, payload.stats || {});
            counters.alertsChanged = true;
            return;
        }

        if (ev === "user_login") {
            state.user_logins = upsert(state.user_logins, payload, MAX_USER_LOGINS, genericId, receivedAt).items;
            return;
        }

        if (ev === "login_failure") {
            state.login_failures = upsert(state.login_failures, payload.data || payload, MAX_FAILURES, genericId, receivedAt).items;
            return;
        }

        if ((ev === "threat" || ev === "alert_updated" || ev === "report_ready") && payload.alert) {
            var alert = normalizeRecord(payload.alert, receivedAt);
            ensureIpGeo(alert);
            rememberNotification(alert, receivedAt);
            var result = upsert(state.alerts, alert, MAX_ALERTS, alertId, receivedAt);
            state.alerts = result.items;
            counters.alertsChanged = counters.alertsChanged || result.added || ev !== "threat";
            var source = String(alert.source || alert.protocol || "").toLowerCase();
            if (source.indexOf("splunk") >= 0) {
                state.splunk_alerts = upsert(state.splunk_alerts, alert, MAX_ALERTS, alertId, receivedAt).items;
            }
            if (isBlocked(alert)) {
                state.blocked_alerts = upsert(state.blocked_alerts, alert, MAX_ALERTS, alertId, receivedAt).items;
            }
            if (payload.log) {
                state.logs = upsert(state.logs, payload.log, MAX_LOGS, genericId, receivedAt).items;
            }
            if (result.added) {
                var applied = applyDelta(state.stats, payload.stats_delta || {}, alert.attack_type || alert.attack_category || "Threat Detection");
                state.stats = applied.stats;
                counters.normal += applied.normal;
                counters.threat += applied.threat;
                state._sync_meta.last_threat_event_ts = alert._dashboard_received_ts || alert.event_ts || payload.event_ts || receivedAt;
                state._sync_meta.last_threat_alert_id = alertId(alert);
                state._sync_meta.last_threat_confidence_pct = confidencePct(alert, payload.last_ai_confidence);
                state._sync_meta.last_threat_severity = alert.severity || "";
                state._sync_meta.threat_event_counter = toInt(state._sync_meta.threat_event_counter) + 1;
                emitRealtimeToast(alert, receivedAt);
            }
            if (payload.last_ai_confidence !== undefined) {
                state.stats.last_ai_confidence = confidencePct({confidence_score: payload.last_ai_confidence}, 0) / 100;
            } else if (result.added) {
                state.stats.last_ai_confidence = confidencePct(alert, state.stats.last_ai_confidence || 0) / 100;
            }
            return;
        }

        if (ev === "geo_enriched" && payload.alert) {
            var geoAlert = normalizeRecord(payload.alert, receivedAt);
            state.alerts = upsert(state.alerts, geoAlert, MAX_ALERTS, alertId, receivedAt).items;
            var geoSource = String(geoAlert.source || geoAlert.protocol || "").toLowerCase();
            if (geoSource.indexOf("splunk") >= 0) {
                state.splunk_alerts = upsert(state.splunk_alerts, geoAlert, MAX_ALERTS, alertId, receivedAt).items;
            }
            if (isBlocked(geoAlert)) {
                state.blocked_alerts = upsert(state.blocked_alerts, geoAlert, MAX_ALERTS, alertId, receivedAt).items;
            }
            counters.alertsChanged = true;
            return;
        }

        if (payload.log) {
            state.logs = upsert(state.logs, payload.log, MAX_LOGS, genericId, receivedAt).items;
            var logDelta = applyDelta(state.stats, payload.stats_delta || {}, "");
            state.stats = logDelta.stats;
            counters.normal += logDelta.normal;
            counters.threat += logDelta.threat;
        }
    }

    function finalizeState(state, counters) {
        if (counters.normal || counters.threat) {
            var stamp = new Date().toLocaleTimeString("en-GB", {hour12: false});
            state.history.time = tail((state.history.time || []).concat([stamp]), MAX_HISTORY);
            state.history.normal = tail((state.history.normal || []).concat([counters.normal]), MAX_HISTORY);
            state.history.threat = tail((state.history.threat || []).concat([counters.threat]), MAX_HISTORY);
        }

        var previousRecent = JSON.stringify(arr(state.derived && state.derived.recent_alerts).map(alertId));
        state.derived = buildDerived(state.alerts, state.blocked_alerts);
        var nextRecent = JSON.stringify(arr(state.derived.recent_alerts).map(alertId));
        if (counters.alertsChanged) {
            state._cache_meta.alerts_version = toInt(state._cache_meta.alerts_version) + 1;
        }
        if (previousRecent !== nextRecent) {
            state._cache_meta.recent_alerts_version = toInt(state._cache_meta.recent_alerts_version) + 1;
        }
        state._sync_meta.last_native_ws_at = new Date().toISOString();
        window.__sentraUnifiedLiveStateCache = clone(state);
        window.__sentraLiveStateCache = clone(state);
        window.__sentraNativeLiveStateCache = clone(state);
        return state;
    }

    function normalizeWsUrl(rawUrl) {
        if (!rawUrl) {
            return "";
        }
        try {
            var url = new URL(rawUrl, window.location.href);
            var pageHost = window.location && window.location.hostname;
            if ((pageHost === "127.0.0.1" || pageHost === "localhost") && url.hostname !== pageHost) {
                url.hostname = pageHost;
            }
            url.searchParams.set("no_snapshot", "1");
            url.searchParams.set("native_ws", "1");
            return url.toString();
        } catch (err) {
            return String(rawUrl);
        }
    }

    function nativeStats() {
        var defaults = {
            received: 0,
            opened: 0,
            closed: 0,
            errors: 0,
            staleReconnects: 0,
            lastMessageAt: null,
            lastOpenAt: null,
            lastCloseAt: null,
            lastErrorAt: null,
            lastStaleReconnectAt: null,
            readyState: null,
            url: ""
        };
        window.__sentraNativeWsStats = window.__sentraNativeWsStats && typeof window.__sentraNativeWsStats === "object"
            ? window.__sentraNativeWsStats
            : {};
        Object.keys(defaults).forEach(function (key) {
            if (window.__sentraNativeWsStats[key] === undefined || window.__sentraNativeWsStats[key] === null) {
                window.__sentraNativeWsStats[key] = defaults[key];
            }
        });
        return window.__sentraNativeWsStats;
    }

    function ensureSocket(rawUrl) {
        var url = normalizeWsUrl(rawUrl);
        var stats = nativeStats();
        if (window.__sentraDashboardStandby) {
            if (window.__sentraNativeWs) {
                try { window.__sentraNativeWs.close(); } catch (err) {}
                window.__sentraNativeWs = null;
            }
            stats.readyState = "standby";
            return;
        }
        if (!url) {
            return;
        }
        var existing = window.__sentraNativeWs;
        if (existing && stats.url === url && (existing.readyState === WebSocket.OPEN || existing.readyState === WebSocket.CONNECTING)) {
            stats.readyState = existing.readyState;
            var lastActivity = Date.parse(stats.lastMessageAt || stats.lastOpenAt || "");
            var socketAgeMs = Date.now() - (isFinite(lastActivity) ? lastActivity : Date.now());
            if (existing.readyState === WebSocket.CONNECTING || socketAgeMs < NATIVE_WS_STALE_MS) {
                return;
            }
            stats.staleReconnects = toInt(stats.staleReconnects) + 1;
            stats.lastStaleReconnectAt = new Date().toISOString();
            try { existing.close(); } catch (err) {}
        }
        if (existing) {
            try { existing.close(); } catch (err) {}
        }
        stats.url = url;
        try {
            var socket = new WebSocket(url);
            window.__sentraNativeWs = socket;
            stats.readyState = socket.readyState;
            socket.onopen = function () {
                stats.opened += 1;
                stats.readyState = socket.readyState;
                stats.lastOpenAt = new Date().toISOString();
            };
            socket.onmessage = function (event) {
                var payload;
                try {
                    payload = typeof event.data === "string" ? JSON.parse(event.data) : event.data;
                } catch (err) {
                    return;
                }
                if (!payload || typeof payload !== "object") {
                    return;
                }
                payload._dashboard_received_ts = payload._dashboard_received_ts || new Date().toISOString();
                var token = payloadToken(payload);
                window.__sentraNativeSeen = window.__sentraNativeSeen && typeof window.__sentraNativeSeen === "object" ? window.__sentraNativeSeen : {};
                if (token && window.__sentraNativeSeen[token]) {
                    return;
                }
                if (token) {
                    window.__sentraNativeSeen[token] = true;
                }
                window.__sentraNativeQueue = Array.isArray(window.__sentraNativeQueue) ? window.__sentraNativeQueue : [];
                window.__sentraNativeQueue.push(payload);
                if (window.__sentraNativeQueue.length > MAX_QUEUE) {
                    window.__sentraNativeQueue = window.__sentraNativeQueue.slice(-Math.floor(MAX_QUEUE / 2));
                }
                stats.received += 1;
                stats.readyState = socket.readyState;
                stats.lastMessageAt = payload._dashboard_received_ts;
                stats.lastEventType = payload.event_type || "";
                if (window.SentraSplunkLiveTables && window.SentraSplunkLiveTables.applyPayload) {
                    try {
                        window.SentraSplunkLiveTables.applyPayload(payload);
                    } catch (renderErr) {}
                }
            };
            socket.onclose = function () {
                stats.closed += 1;
                stats.readyState = socket.readyState;
                stats.lastCloseAt = new Date().toISOString();
            };
            socket.onerror = function () {
                stats.errors += 1;
                stats.readyState = socket.readyState;
                stats.lastErrorAt = new Date().toISOString();
            };
        } catch (err) {
            stats.errors += 1;
            stats.lastErrorAt = new Date().toISOString();
        }
    }

    function textComponent(type, props) {
        return {type: type, namespace: "dash_html_components", props: props || {}};
    }

    function div(children, props) {
        return textComponent("Div", Object.assign({children: children}, props || {}));
    }

    function span(children, props) {
        return textComponent("Span", Object.assign({children: children}, props || {}));
    }

    function icon(cls, style) {
        return textComponent("I", {className: cls, style: style || {}});
    }

    function numberDiv(value) {
        return div(String(toInt(value)).replace(/\B(?=(\d{3})+(?!\d))/g, ","));
    }

    function rowTime(record) {
        var ts = parseTime(record);
        return isFinite(ts) ? ts : 0;
    }

    function latestFirst(records, limit) {
        return arr(records).slice().sort(function (a, b) {
            return rowTime(b) - rowTime(a);
        }).slice(0, limit || 60);
    }

    function renderStatusNode(state) {
        var sync = state && state._sync_meta || {};
        var recent = state && state.derived && arr(state.derived.recent_alerts) || [];
        var latest = recent.length ? recent[recent.length - 1] : null;
        var freshSync = isFreshTimestamp(sync.last_threat_event_ts);
        var conf = latest ? confidencePct(latest, 0) : (freshSync ? confidencePct({}, sync.last_threat_confidence_pct || 0) : 0);
        var sev = String((latest && latest.severity) || (freshSync ? sync.last_threat_severity : "") || "").toLowerCase();
        var active = recent.length > 0 || freshSync;
        var sevText = "INACTIVE";
        var sevColor = "#00e676";
        if (active) {
            if (sev === "critical" || conf >= 86) {
                sevText = "CRITICAL";
                sevColor = "#ff1744";
            } else if (sev === "high" || conf >= 61) {
                sevText = "HIGH";
                sevColor = "#ff1744";
            } else if (sev === "medium" || conf >= 31) {
                sevText = "MEDIUM";
                sevColor = "#ffc107";
            } else {
                sevText = "ACTIVE";
                sevColor = "#ff1744";
            }
        }
        return div([
            icon(active ? "bx bx-shield-quarter me-2" : "bx bx-shield me-2", {color: sevColor, fontSize: "22px"}),
            span(" SYSTEM STATUS: ", {style: {marginRight: "8px", fontWeight: "bold", color: "#b4c5e4"}}),
            span(sevText, {
                className: active ? "status-pill status-pill-active" : "status-pill status-pill-idle",
                style: {
                    color: "white",
                    backgroundColor: sevColor,
                    padding: "2px 10px",
                    borderRadius: "4px",
                    fontSize: "11px",
                    fontWeight: "800",
                    boxShadow: active ? "0 0 15px " + sevColor + "80" : "none"
                }
            })
        ], {style: {display: "flex", alignItems: "center"}});
    }

    function feedRow(alert) {
        var attack = alert.attack_type || alert.attack_category || "Threat Detection";
        var conf = confidencePct(alert, 100);
        var srcIp = alert.src_ip || "Unknown";
        var target = alert.target_system || alert.dest_ip || "HQ";
        var blocked = isBlocked(alert);
        var color = blocked ? "#ff1744" : "#ffab00";
        var blockedBy = String(alert.blocked_by || "").toLowerCase();
        var attrText = blockedBy.indexOf("human") >= 0 ? "Blocked by Human" : (blockedBy.indexOf("model") >= 0 ? "Blocked by Model" : (blocked ? "Blocked" : ""));
        return div([
            div([
                icon(blocked ? "bx bx-block me-2" : "bx bx-target-lock me-2", {color: color}),
                span(attack + " - Confidence: " + conf.toFixed(2) + "%", {style: {color: color, fontWeight: "700"}})
            ]),
            div([
                span(srcIp + " -> " + target, {style: {fontSize: "12px", color: "#8b9bb4", fontFamily: "Courier New"}}),
                span(attrText ? " [" + attrText + "]" : "", {style: {fontSize: "11px", fontWeight: "800", color: color}})
            ])
        ], {className: "list-row"});
    }

    function blockedRow(alert) {
        var srcIp = alert.src_ip || "Unknown";
        var blockedBy = String(alert.blocked_by || "").toLowerCase();
        var label = blockedBy.indexOf("human") >= 0 ? "Human" : (blockedBy.indexOf("model") >= 0 ? "Model" : "Blocked");
        return div([
            div([
                icon("bx bx-block me-2", {color: "#ff1744"}),
                span(srcIp, {style: {fontFamily: "Courier New", fontWeight: "700"}})
            ]),
            span(label, {className: "ip-block-badge"})
        ], {className: "list-row"});
    }

    function notificationSeverityColor(record) {
        var sev = String(record && record.severity || "Medium").toLowerCase();
        if (sev === "critical") { return "#ff1744"; }
        if (sev === "high") { return "#ffab00"; }
        if (sev === "medium") { return "#ff6d00"; }
        return "#00e676";
    }

    function notificationTime(record) {
        var ts = rowTime(record);
        if (!ts) {
            return "now";
        }
        try {
            return new Date(ts).toLocaleTimeString("en-GB", {hour12: false});
        } catch (err) {
            return "now";
        }
    }

    function notificationRow(record) {
        var sev = String(record.severity || "Medium").toUpperCase();
        var color = notificationSeverityColor(record);
        var srcIp = record.src_ip || "Unknown";
        var country = record.country || record.target_system || "Unknown";
        var attack = record.attack_type || record.attack_category || record.details || "Threat Detection";
        return div([
            div([
                div(String(attack), {className: "notification-title"}),
                div(srcIp + " / " + country, {className: "notification-meta"})
            ]),
            div([
                div(sev, {className: "notification-severity", style: {color: color}}),
                div(notificationTime(record), {className: "notification-time"})
            ])
        ], {className: "notification-card", style: {borderLeftColor: color}});
    }

    function notificationEmptyRow() {
        return div([
            div("No active notifications", {className: "notification-title"}),
            div("New realtime alerts will appear here as soon as they are received.", {className: "notification-meta"})
        ], {className: "notification-empty"});
    }

    function clearedNotificationSet(notificationStore) {
        var cleared = {};
        if (notificationStore && Array.isArray(notificationStore.cleared_ids)) {
            notificationStore.cleared_ids.forEach(function (item) {
                if (item) {
                    cleared[String(item)] = true;
                }
            });
        }
        return cleared;
    }

    function renderNotifications(state, notificationStore) {
        var liveState = prepareState(state);
        liveState.derived = buildDerived(liveState.alerts, liveState.blocked_alerts);
        var source = notificationInbox();
        if (!source.length) {
            source = arr(liveState.derived && liveState.derived.recent_alerts);
        }
        var cleared = clearedNotificationSet(notificationStore);
        var seen = {};
        var visible = latestFirst(source, 100).filter(function (record) {
            var key = notificationId(record);
            if (!key || cleared[key] || seen[key]) {
                return false;
            }
            seen[key] = true;
            return true;
        });
        return {
            rows: visible.length ? visible.slice(0, 10).map(notificationRow) : [notificationEmptyRow()],
            badge: visible.length > 99 ? "99+" : String(visible.length),
            ids: latestFirst(source, 200).map(notificationId).filter(Boolean)
        };
    }

    function renderFeedRows(state) {
        var source = arr(state && state.derived && state.derived.recent_alerts).length ? arr(state.derived.recent_alerts) : arr(state && state.alerts);
        var seen = {};
        return latestFirst(source, 60).filter(function (alert) {
            var key = alertId(alert);
            if (!key || seen[key]) { return false; }
            seen[key] = true;
            return true;
        }).map(feedRow);
    }

    function renderBlockedRows(state) {
        var source = arr(state && state.blocked_alerts).length ? arr(state.blocked_alerts) : arr(state && state.alerts).filter(isBlocked);
        var seen = {};
        return latestFirst(source, 60).filter(function (alert) {
            var key = alert.src_ip || alertId(alert);
            if (!key || seen[key]) { return false; }
            seen[key] = true;
            return true;
        }).map(blockedRow);
    }

    function authRows(records, limit) {
        return latestFirst(records, limit || 100).map(function (record) {
            return clone(record);
        });
    }

    function baseLayout(title, isLight) {
        return {
            title: {text: title || "", font: {color: isLight ? "#111827" : "#ffffff", size: 12}},
            margin: {l: 40, r: 20, t: 24, b: 34},
            paper_bgcolor: isLight ? "#ffffff" : "#111d35",
            plot_bgcolor: isLight ? "#ffffff" : "#111d35",
            font: {color: isLight ? "#111827" : "#b4c5e4", family: "Plus Jakarta Sans, sans-serif"},
            uirevision: "sentra-realtime"
        };
    }

    function normalizeThreatCategory(value) {
        var name = String(value || "").trim();
        if (!name) { return ""; }
        var lower = name.toLowerCase();
        if (lower === "syn flood" || lower === "syn-flood" || lower === "tcp syn flood") { return "SYN Flood"; }
        if (lower === "land attack" || lower === "land" || lower === "land flood" || lower === "land mark") { return "Land Attack"; }
        if (lower === "tcp syn scan" || lower === "syn scan" || lower === "tcp scan" || lower === "nmap syn scan") { return "TCP SYN Scan"; }
        if (lower === "icmp flood" || lower === "ping flood" || lower === "icmp-flood") { return "ICMP Flood"; }
        if (lower === "null flood" || lower === "null scan" || lower === "null-flood") { return "NULL Flood"; }
        if (lower === "udp flood" || lower === "udp-flood") { return "UDP Flood"; }
        if (lower === "http get flood" || lower === "http flood" || lower === "get flood" || lower === "slowloris") { return "HTTP GET Flood"; }
        if (name === "Abnormal Attack" || name === "Anomalies Traffic" || name === "Unknown Attack") {
            return "Abnormal Traffic";
        }
        if (STRICT_THREAT_CATEGORIES.indexOf(name) >= 0) { return name; }
        return "Abnormal Traffic";
    }

    function attackCategoriesFromEngine() {
        return STRICT_THREAT_CATEGORIES.slice();
    }

    function threatBarColor(value, maxValue, label) {
        if (!value) { return "rgba(0,229,255,0.24)"; }
        if (maxValue >= 10 && value === maxValue) { return "#ff1744"; }
        return THREAT_CATEGORY_COLORS[label] || "#00e5ff";
    }

    function wrapCategoryLabel(label) {
        return String(label || "").replace(" / ", "<br>/ ").replace(" ", "<br>");
    }

    function buildBreakdownFigure(state, isLight) {
        var rawBreakdown = clone(state && state.stats && state.stats.attack_breakdown);
        var breakdown = {};
        Object.keys(rawBreakdown).forEach(function (rawKey) {
            var key = normalizeThreatCategory(rawKey);
            if (!key || key === "Normal Traffic") { return; }
            breakdown[key] = toInt(breakdown[key]) + toInt(rawBreakdown[rawKey]);
        });
        if (!Object.keys(breakdown).length) {
            arr(state && state.alerts).forEach(function (alert) {
                var key = normalizeThreatCategory(alert.attack_type || alert.attack_category || "Threat Detection");
                if (!key || key === "Normal Traffic") { return; }
                breakdown[key] = toInt(breakdown[key]) + 1;
            });
        }
        var labels = attackCategoriesFromEngine();
        var values = labels.map(function (label) { return toInt(breakdown[label]); });
        var total = values.reduce(function (sum, value) { return sum + value; }, 0);
        var maxValue = values.reduce(function (max, value) { return Math.max(max, value); }, 0);
        var colors = values.map(function (value, index) { return threatBarColor(value, maxValue, labels[index]); });
        var percentages = values.map(function (value) { return total ? Math.round((value / total) * 1000) / 10 : 0; });
        return {
            data: [{
                type: "bar",
                x: labels,
                y: values,
                customdata: percentages,
                marker: {color: colors, line: {color: "rgba(255,255,255,0.42)", width: 0.8}},
                text: values.map(function (value) { return value ? String(value) : ""; }),
                textposition: "outside",
                textfont: {color: isLight ? "#111827" : "#d9e6ff", size: 11, family: "Plus Jakarta Sans"},
                width: 0.46,
                hovertemplate: "<b>%{x}</b><br>Events: %{y}<br>Share: %{customdata:.1f}%<extra></extra>"
            }, {
                type: "scatter",
                mode: "markers",
                x: labels,
                y: values,
                marker: {
                    size: values.map(function (value) { return value ? Math.min(22, 7 + value * 1.6) : 4; }),
                    color: colors,
                    opacity: values.map(function (value) { return value ? 0.55 : 0.12; }),
                    line: {width: 0}
                },
                hoverinfo: "skip",
                showlegend: false
            }],
            layout: Object.assign(baseLayout("", isLight), {
                margin: {l: 40, r: 22, t: 22, b: 88},
                showlegend: false,
                bargap: 0.38,
                transition: {duration: 260, easing: "cubic-in-out"},
                hoverlabel: {
                    bgcolor: isLight ? "#ffffff" : "#071120",
                    bordercolor: "rgba(0,229,255,0.45)",
                    font: {color: isLight ? "#111827" : "#d9e6ff", family: "Plus Jakarta Sans", size: 12}
                },
                xaxis: {
                    type: "category",
                    showgrid: false,
                    tickmode: "array",
                    tickvals: labels,
                    ticktext: labels.map(wrapCategoryLabel),
                    tickfont: {color: isLight ? "#111827" : "#d9e6ff", size: 10, family: "Plus Jakarta Sans"},
                    fixedrange: true,
                    automargin: true,
                    showline: true,
                    linecolor: "rgba(0,229,255,0.28)",
                    linewidth: 1
                },
                yaxis: {
                    title: {text: "Events", font: {color: isLight ? "#111827" : "#d9e6ff", size: 11}},
                    gridcolor: isLight ? "rgba(15,23,42,0.12)" : "rgba(116,147,194,0.14)",
                    zeroline: false,
                    fixedrange: true,
                    range: [0, Math.max(maxValue * 1.35, 5)]
                }
            })
        };
    }

    function buildGaugeFigure(state, isLight) {
        var sync = state && state._sync_meta || {};
        var recent = state && state.derived && arr(state.derived.recent_alerts) || [];
        var latest = recent.length ? recent[recent.length - 1] : null;
        var freshSync = isFreshTimestamp(sync.last_threat_event_ts);
        var value = latest ? confidencePct(latest, 0) : (freshSync ? confidencePct({}, sync.last_threat_confidence_pct || 0) : 0);
        return {
            data: [{
                type: "indicator",
                mode: "gauge+number",
                value: value,
                number: {suffix: "%", font: {size: 30, color: value >= 86 ? "#ff1744" : "#00e676"}},
                gauge: {
                    axis: {range: [0, 100], tickwidth: 1, tickcolor: isLight ? "#111827" : "#b4c5e4"},
                    bar: {color: value >= 86 ? "#ff1744" : "#00e676"},
                    bgcolor: isLight ? "#f8fafc" : "#0b1426",
                    borderwidth: 1,
                    bordercolor: isLight ? "#dbe7f5" : "#192b4d",
                    steps: [
                        {range: [0, 30], color: "rgba(0,230,118,0.18)"},
                        {range: [30, 61], color: "rgba(255,193,7,0.18)"},
                        {range: [61, 86], color: "rgba(255,109,0,0.2)"},
                        {range: [86, 100], color: "rgba(255,23,68,0.22)"}
                    ]
                }
            }],
            layout: Object.assign(baseLayout("", isLight), {margin: {l: 20, r: 20, t: 10, b: 10}})
        };
    }

    function buildRadarFigure(state, isLight) {
        var recent = arr(state && state.derived && state.derived.recent_alerts);
        var counts = {Critical: 0, High: 0, Medium: 0, Low: 0};
        recent.forEach(function (alert) {
            var sev = String(alert.severity || "").toLowerCase();
            if (sev === "critical") { counts.Critical += 1; }
            else if (sev === "high") { counts.High += 1; }
            else if (sev === "medium") { counts.Medium += 1; }
            else if (sev === "low") { counts.Low += 1; }
        });
        var values = [counts.Critical, counts.High, counts.Medium, counts.Low];
        var maxValue = Math.max.apply(null, values.concat([1]));
        var active = recent.length > 0;
        return {
            data: [{
                type: "scatterpolar",
                r: values.concat([values[0]]),
                theta: ["Critical", "High", "Medium", "Low", "Critical"],
                fill: "toself",
                fillcolor: active ? "rgba(0, 255, 204, 0.16)" : "rgba(0,0,0,0)",
                line: {color: active ? "#00ffcc" : "#999999", width: 3}
            }],
            layout: Object.assign(baseLayout("", isLight), {
                polar: {
                    bgcolor: "rgba(0,0,0,0)",
                    radialaxis: {
                        visible: true,
                        range: [0, Math.max(5, maxValue + Math.ceil(maxValue * 0.2))],
                        showticklabels: false,
                        gridcolor: isLight ? "#bbbbbb" : "#22375d"
                    },
                    angularaxis: {
                        gridcolor: isLight ? "#bbbbbb" : "#22375d",
                        tickfont: {color: isLight ? "#111111" : "#ffffff", size: 11},
                        linecolor: isLight ? "#111111" : "#ffffff"
                    }
                },
                margin: {t: 30, b: 20, l: 30, r: 30},
                showlegend: false
            })
        };
    }

    function buildNetworkFigure(state, isLight) {
        var history = state && state.history || {time: [], normal: [], threat: []};
        var times = Array.isArray(history.time) ? history.time : [];
        return {
            data: [
                {type: "scatter", mode: "lines+markers", name: "Normal", x: times, y: history.normal || [], line: {color: "#00e676", width: 2}},
                {type: "scatter", mode: "lines+markers", name: "Threat", x: times, y: history.threat || [], line: {color: "#ff1744", width: 2}}
            ],
            layout: Object.assign(baseLayout("", isLight), {
                margin: {l: 28, r: 12, t: 10, b: 28},
                xaxis: {showgrid: false},
                yaxis: {gridcolor: isLight ? "#e5e7eb" : "#1f3458", rangemode: "tozero"},
                showlegend: false
            })
        };
    }

    function targetLocation(clientLocation) {
        var loc = clientLocation && typeof clientLocation === "object" ? clientLocation : {};
        var lat = Number(loc.lat);
        var lon = Number(loc.lon);
        if (!isFinite(lat) || !isFinite(lon) || (lat === 0 && lon === 0)) {
            return {lat: 30.0444, lon: 31.2357, label: "Cairo SOC"};
        }
        return {
            lat: lat,
            lon: lon,
            label: loc.location_title || loc.map_label || loc.city || "Viewer location"
        };
    }

    function buildMapFigure(state, isLight, clientLocation) {
        var target = targetLocation(clientLocation);
        var alerts = latestFirst(arr(state && state.derived && state.derived.recent_alerts), 20)
            .filter(function (alert) {
                var lat = Number(alert.lat);
                var lon = Number(alert.lon);
                var ts = parseTime(alert);
                var age = isFinite(ts) ? Date.now() - ts : 0;
                return isFinite(lat) && isFinite(lon) && (lat !== 0 || lon !== 0) && age <= MAP_FADE_MS && age >= -FUTURE_GRACE_MS;
            });
        var hqLon = target.lon;
        var hqLat = target.lat;
        var data = [{
            type: "scattergeo",
            lon: [hqLon],
            lat: [hqLat],
            mode: "markers+text",
            text: [target.label],
            textposition: "top right",
            marker: {size: 14, color: "#00e5ff", symbol: "diamond", line: {color: "#ffffff", width: 1.5}},
            hovertemplate: "<b>" + escapeHtml(target.label) + "</b><br>Target command center<extra></extra>"
        }];
        if (alerts.length) {
            alerts.forEach(function (alert) {
                var lon = Number(alert.lon);
                var lat = Number(alert.lat);
                var severity = String(alert.severity || "High").toLowerCase();
                var color = severity === "critical" ? "#ff1744" : (severity === "medium" ? "#ffc107" : "#ff6d00");
                var ringSize = severity === "critical" ? 21 : 18;
                var markerSize = severity === "critical" ? 12 : 10;
                var city = alert.city || alert.threat_city || "";
                var country = alert.country || alert.threat_country || "";
                var geoLabel = [city, country].filter(Boolean).join(", ") || "Unknown origin";
                var text = [
                    "<b>" + (alert.attack_type || "Threat") + "</b>",
                    "Source: " + (alert.src_ip || "Unknown"),
                    "Destination: " + (alert.dest_ip || alert.dst_ip || "Viewer"),
                    "Confidence: " + Math.round(confidencePct(alert, 0)) + "%",
                    "Origin: " + geoLabel,
                    "Coordinates: " + lat.toFixed(3) + ", " + lon.toFixed(3),
                    "Severity: " + (alert.severity || "High")
                ].join("<br>");
                data.push({
                    type: "scattergeo",
                    lon: [lon, hqLon],
                    lat: [lat, hqLat],
                    mode: "lines",
                    line: {width: severity === "critical" ? 3.2 : 2.4, color: "#ff1744"},
                    opacity: 0.68,
                    hovertemplate: text + "<extra></extra>"
                });
                data.push({
                    type: "scattergeo",
                    lon: [hqLon],
                    lat: [hqLat],
                    mode: "markers",
                    marker: {size: 13, color: "#ff1744", symbol: "triangle-right", line: {color: "#ffffff", width: 0.8}},
                    hovertemplate: text + "<extra></extra>"
                });
                data.push({
                    type: "scattergeo",
                    lon: [lon],
                    lat: [lat],
                    mode: "markers",
                    marker: {size: ringSize, color: "rgba(0,0,0,0)", opacity: 0.55, line: {color: color, width: 1.4}},
                    hoverinfo: "skip"
                });
                data.push({
                    type: "scattergeo",
                    lon: [lon],
                    lat: [lat],
                    mode: "markers",
                    text: [text],
                    marker: {size: markerSize, color: color, line: {color: "#ffffff", width: 1.2}},
                    hovertemplate: "%{text}<extra></extra>"
                });
            });
        }
        return {
            data: data,
            layout: Object.assign(baseLayout("", isLight), {
                margin: {l: 0, r: 0, t: 0, b: 0},
                geo: {
                    projection: {type: "equirectangular"},
                    showland: true,
                    landcolor: isLight ? "#f1f5f9" : "#15223a",
                    showocean: true,
                    oceancolor: isLight ? "#e0f2fe" : "#091528",
                    showcountries: true,
                    countrycolor: isLight ? "#cbd5e1" : "#2e4a7a",
                    showlakes: true,
                    lakecolor: isLight ? "#dbeafe" : "#0d1b31",
                    showframe: false,
                    lataxis: {range: [-60, 90]},
                    bgcolor: "rgba(0,0,0,0)"
                },
                showlegend: false,
                transition: {duration: 260, easing: "cubic-in-out"}
            })
        };
    }

    function renderDashboardState(state, theme, clientLocation) {
        var liveState = prepareState(state);
        liveState.derived = buildDerived(liveState.alerts, liveState.blocked_alerts);
        var stats = liveState.stats || {};
        var isLight = theme === "light-theme" || theme === "light";
        var threatCount = toInt(stats.threats || stats.threat_requests);
        var maliciousTotal = toInt(liveState.derived && liveState.derived.malicious_total);
        return {
            totalTraffic: numberDiv(stats.total || stats.total_requests),
            normalTraffic: numberDiv(stats.normal || stats.normal_requests),
            threatTraffic: numberDiv(threatCount),
            maliciousTotal: numberDiv(maliciousTotal),
            threatBreakdownFigure: buildBreakdownFigure(liveState, isLight),
            radarFigure: buildRadarFigure(liveState, isLight),
            gaugeFigure: buildGaugeFigure(liveState, isLight),
            networkFigure: buildNetworkFigure(liveState, isLight),
            mapFigure: buildMapFigure(liveState, isLight, clientLocation),
            statusNode: renderStatusNode(liveState),
            loginRows: authRows(liveState.user_logins, 100),
            failureRows: authRows(liveState.login_failures, 100),
            feedRows: renderFeedRows(liveState),
            blockedRows: renderBlockedRows(liveState)
        };
    }

    window.SentraRealtimeBridge = {
        drain: function (wsUrl, currentState) {
            var stats = nativeStats();
            try {
                ensureSocket(wsUrl);
            } catch (err) {
                stats.lastDrainError = String(err && err.stack || err);
                return noUpdate();
            }
            try {
                window.__sentraNativeQueue = Array.isArray(window.__sentraNativeQueue) ? window.__sentraNativeQueue : [];
                if (!window.__sentraNativeQueue.length) {
                    return noUpdate();
                }
                var batch = window.__sentraNativeQueue.splice(0, 80);
                var state = prepareState(currentState);
                var counters = {normal: 0, threat: 0, alertsChanged: false};
                batch.forEach(function (payload) {
                    applyPayload(state, payload, counters);
                });
                var finalized = finalizeState(state, counters);
                stats.lastDrainAt = new Date().toISOString();
                stats.lastDrainCount = batch.length;
                stats.lastStateCounts = {
                    alerts: arr(finalized.alerts).length,
                    logs: arr(finalized.logs).length,
                    user_logins: arr(finalized.user_logins).length,
                    login_failures: arr(finalized.login_failures).length,
                    threats: toInt(finalized.stats && finalized.stats.threats),
                    total: toInt(finalized.stats && finalized.stats.total)
                };
                stats.lastDrainError = "";
                return finalized;
            } catch (err) {
                stats.lastDrainError = String(err && err.stack || err);
                return noUpdate();
            }
        },
        stats: function () {
            ensureSocket(window.__sentraNativeWsStats && window.__sentraNativeWsStats.url);
            return clone(nativeStats());
        },
        currentState: function (currentState) {
            return prepareState(currentState);
        },
        renderDashboardState: renderDashboardState,
        renderNotifications: renderNotifications,
        notificationIds: function () {
            return renderNotifications(prepareState({}), {cleared_ids: []}).ids;
        }
    };
})();
