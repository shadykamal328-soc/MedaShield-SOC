(function () {
    "use strict";

    var MAX_ROWS = 100;
    var MAX_RECORDS = 180;
    var POLL_MS = 1000;
    var RECONNECT_MS = 1000;
    var socket = null;
    var socketUrl = "";
    var historyInFlight = false;
    var lastRenderedSignature = "";
    var reconnectTimer = null;

    function now() {
        return window.performance && performance.now ? performance.now() : Date.now();
    }

    function timing(stage, detail) {
        window.__sentraSplunkTimings = Array.isArray(window.__sentraSplunkTimings) ? window.__sentraSplunkTimings : [];
        window.__sentraSplunkTimings.push(Object.assign({
            stage: stage,
            t: now(),
            wall: new Date().toISOString()
        }, detail || {}));
        if (window.__sentraSplunkTimings.length > 300) {
            window.__sentraSplunkTimings = window.__sentraSplunkTimings.slice(-220);
        }
    }

    function isSplunkPage() {
        return window.location && window.location.pathname === "/splunk-detection";
    }

    function nested(record, key) {
        var sources = [record && record.event_data, record && record.splunk_correlation, record && record.packet_details];
        for (var i = 0; i < sources.length; i += 1) {
            var src = sources[i];
            if (typeof src === "string" && src.trim().charAt(0) === "{") {
                try { src = JSON.parse(src); } catch (e) { src = null; }
            }
            if (src && typeof src === "object" && src[key] !== undefined && src[key] !== null && src[key] !== "") {
                return src[key];
            }
        }
        return record && record[key];
    }

    function field(record, keys, fallback) {
        for (var i = 0; i < keys.length; i += 1) {
            var value = nested(record, keys[i]);
            if (value !== undefined && value !== null && String(value).trim() !== "" && String(value).toLowerCase() !== "nan") {
                return String(value);
            }
        }
        return fallback || "Unknown";
    }

    function sortValue(record) {
        var raw = field(record, ["_dashboard_received_ts", "event_ts", "timestamp", "last_seen", "time"], "");
        var parsed = Date.parse(raw);
        return isNaN(parsed) ? 0 : parsed;
    }

    function recordId(record) {
        if (!record || typeof record !== "object") return "";
        return [
            record._splunk_realtime_id || "",
            record.alert_id || record.event_id || record.id || "",
            field(record, ["event_ts", "timestamp", "last_seen", "time"], ""),
            field(record, ["src_ip", "source_ip", "host"], ""),
            field(record, ["attack_type", "attack_category", "alert_name", "Alert_Type"], "")
        ].join("|");
    }

    function isSplunkRecord(record) {
        if (!record || typeof record !== "object") return false;
        var source = [
            record.source,
            record.protocol,
            record.status_code,
            record.status,
            record.blocked_by,
            record.attack_type,
            record.attack_category,
            nested(record, "Alert_Type"),
            nested(record, "Failed_Logins"),
            nested(record, "failed_sudo_sessions")
        ].join(" ").toLowerCase();
        return /splunk|brute|privilege|sudo|failed login|credential|unauthorized/.test(source);
    }

    function kind(record) {
        var attack = field(record, ["attack_type", "attack_category", "alert_name", "Alert_Type"], "Detection").toLowerCase();
        if (/(brute force|compromised|attempt|failed login|credential|unauthorized)/.test(attack)) return "brute";
        if (/(privilege|sudo|escalation)/.test(attack)) return "privilege";
        return "";
    }

    function values(record, recordKind) {
        if (recordKind === "brute") {
            return [
                field(record, ["time_display", "last_seen", "time", "timestamp", "event_ts"], "Unknown"),
                field(record, ["src_ip", "source_ip", "host"]),
                field(record, ["target_user", "user", "username"]),
                field(record, ["dest_ip", "dst_ip", "target_system", "Target_System", "machine"]),
                field(record, ["failed_logins", "Failed_Logins"])
            ];
        }
        if (recordKind === "privilege") {
            return [
                field(record, ["time_display", "last_seen", "time", "timestamp", "event_ts"], "Unknown"),
                field(record, ["host", "src_ip", "source_ip"]),
                field(record, ["user", "target_user", "username"]),
                field(record, ["dest_ip", "dst_ip", "Target_System", "target_system"], "Internal"),
                field(record, ["failed_sudo_sessions", "Failed_Sudo_Sessions"])
            ];
        }
        return [];
    }

    function makeRow(rowValues, id) {
        var tr = document.createElement("tr");
        tr.setAttribute("data-splunk-id", id || "");
        rowValues.forEach(function (value) {
            var td = document.createElement("td");
            td.textContent = value;
            tr.appendChild(td);
        });
        return tr;
    }

    function bodyFor(recordKind) {
        return document.getElementById(recordKind === "brute" ? "brute-force-live-table-body" : "privilege-escalation-live-table-body");
    }

    function insertImmediate(record, source) {
        if (!isSplunkPage() || !isSplunkRecord(record)) return false;
        var recordKind = kind(record);
        if (!recordKind) return false;
        var body = bodyFor(recordKind);
        if (!body) return false;

        var id = recordId(record) || JSON.stringify(record);
        window.__sentraSplunkInsertedIds = window.__sentraSplunkInsertedIds && typeof window.__sentraSplunkInsertedIds === "object" ? window.__sentraSplunkInsertedIds : {};
        if (window.__sentraSplunkInsertedIds[id]) return false;
        window.__sentraSplunkInsertedIds[id] = true;

        var started = now();
        Array.prototype.slice.call(body.querySelectorAll(".splunk-live-empty")).forEach(function (row) {
            row.remove();
        });
        body.insertBefore(makeRow(values(record, recordKind), id), body.firstChild);
        body.setAttribute("data-last-splunk-id", id);
        body.setAttribute("data-last-splunk-source", source || "");
        body.setAttribute("data-last-splunk-wall", new Date().toISOString());
        while (body.children.length > MAX_ROWS) {
            body.removeChild(body.lastChild);
        }
        remember(record);
        timing("dom_insert", {
            id: id,
            kind: recordKind,
            source: source || "",
            duration_ms: Math.round((now() - started) * 100) / 100
        });
        requestAnimationFrame(function () {
            timing("paint_after_insert", {
                id: id,
                kind: recordKind,
                source: source || "",
                since_insert_ms: Math.round((now() - started) * 100) / 100
            });
        });
        return true;
    }

    function remember(record) {
        if (!isSplunkRecord(record)) return;
        var id = recordId(record) || JSON.stringify(record);
        var rows = Array.isArray(window.__sentraSplunkLiveRecords) ? window.__sentraSplunkLiveRecords.slice() : [];
        var replaced = false;
        for (var i = 0; i < rows.length; i += 1) {
            if ((recordId(rows[i]) || JSON.stringify(rows[i])) === id) {
                rows[i] = record;
                replaced = true;
                break;
            }
        }
        if (!replaced) rows.push(record);
        rows.sort(function (a, b) { return sortValue(b) - sortValue(a); });
        window.__sentraSplunkLiveRecords = rows.slice(0, MAX_RECORDS);
    }

    function renderAll(records) {
        if (!isSplunkPage()) return "";
        (records || []).forEach(remember);
        var rows = Array.isArray(window.__sentraSplunkLiveRecords) ? window.__sentraSplunkLiveRecords.slice() : [];
        var signature = JSON.stringify(rows.slice(0, 120).map(recordId));
        if (signature === lastRenderedSignature) return signature;
        lastRenderedSignature = signature;

        var brute = [];
        var privilege = [];
        rows.forEach(function (record) {
            var recordKind = kind(record);
            if (recordKind === "brute") brute.push(values(record, recordKind));
            else if (recordKind === "privilege") privilege.push(values(record, recordKind));
        });
        renderBody("brute", brute, "No brute force alerts yet");
        renderBody("privilege", privilege, "No privilege escalation alerts yet");
        window.__sentraSplunkInsertedIds = {};
        rows.slice(0, 120).forEach(function (record) {
            window.__sentraSplunkInsertedIds[recordId(record) || JSON.stringify(record)] = true;
        });
        return signature;
    }

    function renderBody(recordKind, rows, emptyText) {
        var body = bodyFor(recordKind);
        if (!body) return;
        body.innerHTML = "";
        if (!rows.length) {
            var emptyRow = document.createElement("tr");
            emptyRow.className = "splunk-live-empty";
            var cell = document.createElement("td");
            cell.colSpan = 5;
            cell.textContent = emptyText;
            emptyRow.appendChild(cell);
            body.appendChild(emptyRow);
            return;
        }
        rows.slice(0, MAX_ROWS).forEach(function (rowValues) {
            body.appendChild(makeRow(rowValues, ""));
        });
    }

    function wsUrl() {
        var protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
        return protocol + "//" + window.location.hostname + ":8000/ws/alerts?no_snapshot=1&splunk_fast=1";
    }

    function scheduleReconnect() {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = window.setTimeout(ensureSocket, RECONNECT_MS);
    }

    function ensureSocket() {
        if (!isSplunkPage() || window.__sentraDashboardStandby) {
            if (socket) {
                try { socket.close(); } catch (e) {}
                socket = null;
            }
            return;
        }
        var url = wsUrl();
        if (socket && socketUrl === url && (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)) {
            return;
        }
        try {
            if (socket) socket.close();
        } catch (closeErr) {}
        socketUrl = url;
        try {
            socket = new WebSocket(url);
            timing("fast_ws_connecting", {url: url});
            socket.onopen = function () { timing("fast_ws_open", {url: url}); };
            socket.onmessage = function (event) {
                var received = now();
                var payload;
                try {
                    payload = typeof event.data === "string" ? JSON.parse(event.data) : event.data;
                } catch (parseErr) {
                    timing("fast_ws_parse_error", {});
                    return;
                }
                timing("fast_ws_message", {
                    event_type: payload && payload.event_type || "",
                    parse_ms: Math.round((now() - received) * 100) / 100
                });
                if (payload && payload.alert) {
                    insertImmediate(payload.alert, "fast_ws");
                } else if (payload && payload.event_type === "snapshot" && Array.isArray(payload.splunk_alerts)) {
                    payload.splunk_alerts.forEach(function (record) {
                        insertImmediate(record, "fast_ws_snapshot");
                    });
                }
            };
            socket.onclose = function () {
                timing("fast_ws_close", {});
                scheduleReconnect();
            };
            socket.onerror = function () {
                timing("fast_ws_error", {});
            };
        } catch (err) {
            timing("fast_ws_create_error", {});
            scheduleReconnect();
        }
    }

    async function refreshHistory() {
        if (!isSplunkPage() || document.hidden || historyInFlight) return;
        if (!document.getElementById("splunk-detection-tables")) return;
        historyInFlight = true;
        try {
            var apiBase = window.location.protocol + "//" + window.location.hostname + ":8000";
            var response = await fetch(apiBase + "/history/splunk_alerts?limit=120", {cache: "no-store"});
            if (!response.ok) return;
            var records = await response.json();
            if (Array.isArray(records)) renderAll(records);
        } catch (e) {
        } finally {
            historyInFlight = false;
        }
    }

    function boot() {
        window.SentraSplunkLiveTables = {
            applyPayload: function (payload) {
                if (!payload || typeof payload !== "object") return "";
                var records = [];
                if (payload.event_type === "snapshot" && Array.isArray(payload.splunk_alerts)) {
                    records = payload.splunk_alerts;
                } else if (payload.alert) {
                    records = [payload.alert];
                }
                records.forEach(function (record) {
                    insertImmediate(record, "shared_ws");
                });
                return records.length ? (recordId(records[records.length - 1]) || lastRenderedSignature) : "";
            },
            renderState: function (state) {
                state = state && typeof state === "object" ? state : {};
                var records = Array.isArray(state.splunk_alerts) && state.splunk_alerts.length
                    ? state.splunk_alerts
                    : (Array.isArray(state.alerts) ? state.alerts : []);
                return renderAll(records);
            },
            refresh: refreshHistory,
            timings: function () { return (window.__sentraSplunkTimings || []).slice(); }
        };
        timing("fast_renderer_ready", {});
        ensureSocket();
        refreshHistory();
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", boot, {once: true});
    } else {
        boot();
    }
    window.addEventListener("popstate", function () {
        window.setTimeout(function () {
            ensureSocket();
            refreshHistory();
        }, 40);
    });
    window.setInterval(ensureSocket, RECONNECT_MS);
    window.setInterval(refreshHistory, POLL_MS);
})();
