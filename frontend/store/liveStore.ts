"use client";

import { create } from "zustand";
import type { AlertRecord, AuthEvent, ConnectionStatus, LogRecord, StatsPayload } from "@/types/soc";
import { recordId, recordTimeValue, timeToMs } from "@/lib/format";

type LiveStore = {
  alerts: AlertRecord[];
  logs: LogRecord[];
  splunkAlerts: AlertRecord[];
  blockedAlerts: AlertRecord[];
  userLogins: AuthEvent[];
  loginFailures: AuthEvent[];
  stats: StatsPayload;
  connectionStatus: ConnectionStatus;
  wsLatencyMs: number | null;
  lastMessageAt: string | null;
  reconnects: number;
  setConnectionStatus: (status: ConnectionStatus) => void;
  setWsLatency: (latency: number | null) => void;
  noteReconnect: () => void;
  hydrate: (payload: Partial<LiveCollections>) => void;
  applyWsPayload: (payload: Record<string, unknown>) => void;
};

type LiveCollections = {
  alerts: AlertRecord[];
  logs: LogRecord[];
  splunkAlerts: AlertRecord[];
  blockedAlerts: AlertRecord[];
  userLogins: AuthEvent[];
  loginFailures: AuthEvent[];
  stats: StatsPayload;
};

function mergeByIdentity<T extends Record<string, unknown>>(existing: T[], incoming: T[], limit: number): T[] {
  const seen = new Set<string>();
  const merged: T[] = [];
  [...incoming, ...existing].forEach((item, index) => {
    const id = recordId(item, String(index));
    if (seen.has(id)) return;
    seen.add(id);
    merged.push(item);
  });
  return merged.slice(0, limit);
}

function asArray<T>(value: unknown): T[] {
  return Array.isArray(value) ? (value as T[]) : [];
}

function eventName(payload: Record<string, unknown>): string {
  return String(payload.event || payload.event_type || payload.type || "").toLowerCase();
}

function eventBody(payload: Record<string, unknown>): Record<string, unknown> {
  const data = payload.data;
  return data && typeof data === "object" && !Array.isArray(data) ? (data as Record<string, unknown>) : payload;
}

function nestedBody(payload: Record<string, unknown>, key: string): Record<string, unknown> {
  const value = payload[key];
  if (value && typeof value === "object" && !Array.isArray(value)) return value as Record<string, unknown>;
  return eventBody(payload);
}

function eventTimestamp(payload: Record<string, unknown>): number | null {
  const candidate = recordTimeValue(payload) || recordTimeValue(eventBody(payload));
  if (!candidate) return null;
  return timeToMs(candidate);
}

export const useLiveStore = create<LiveStore>((set) => ({
  alerts: [],
  logs: [],
  splunkAlerts: [],
  blockedAlerts: [],
  userLogins: [],
  loginFailures: [],
  stats: {},
  connectionStatus: "closed",
  wsLatencyMs: null,
  lastMessageAt: null,
  reconnects: 0,
  setConnectionStatus: (status) => set({ connectionStatus: status }),
  setWsLatency: (latency) => set({ wsLatencyMs: latency }),
  noteReconnect: () => set((state) => ({ reconnects: state.reconnects + 1 })),
  hydrate: (payload) =>
    set((state) => ({
      alerts: payload.alerts ? mergeByIdentity([], payload.alerts, 1000) : state.alerts,
      logs: payload.logs ? mergeByIdentity([], payload.logs, 600) : state.logs,
      splunkAlerts: payload.splunkAlerts ? mergeByIdentity([], payload.splunkAlerts, 400) : state.splunkAlerts,
      blockedAlerts: payload.blockedAlerts ? mergeByIdentity([], payload.blockedAlerts, 400) : state.blockedAlerts,
      userLogins: payload.userLogins ? mergeByIdentity([], payload.userLogins, 400) : state.userLogins,
      loginFailures: payload.loginFailures ? mergeByIdentity([], payload.loginFailures, 400) : state.loginFailures,
      stats: payload.stats ? { ...payload.stats } : state.stats
    })),
  applyWsPayload: (payload) =>
    set((state) => {
      const now = new Date().toISOString();
      const latencyAt = eventTimestamp(payload);
      const nextLatency = latencyAt ? Math.max(0, Date.now() - latencyAt) : state.wsLatencyMs;
      const event = eventName(payload);
      const body = eventBody(payload);

      let next: Partial<LiveStore> = {
        lastMessageAt: now,
        wsLatencyMs: nextLatency
      };

      if (Array.isArray(payload.alerts)) next.alerts = mergeByIdentity(state.alerts, asArray<AlertRecord>(payload.alerts), 1000);
      if (Array.isArray(payload.logs)) next.logs = mergeByIdentity(state.logs, asArray<LogRecord>(payload.logs), 600);
      if (Array.isArray(payload.splunk_alerts)) next.splunkAlerts = mergeByIdentity(state.splunkAlerts, asArray<AlertRecord>(payload.splunk_alerts), 400);
      if (Array.isArray(payload.blocked_alerts)) next.blockedAlerts = mergeByIdentity(state.blockedAlerts, asArray<AlertRecord>(payload.blocked_alerts), 400);
      if (Array.isArray(payload.user_logins)) next.userLogins = mergeByIdentity(state.userLogins, asArray<AuthEvent>(payload.user_logins), 400);
      if (Array.isArray(payload.login_failures)) next.loginFailures = mergeByIdentity(state.loginFailures, asArray<AuthEvent>(payload.login_failures), 400);
      if (payload.stats && typeof payload.stats === "object") next.stats = { ...state.stats, ...(payload.stats as StatsPayload) };

      if (event === "alert" || event === "threat" || event === "prediction" || event === "victim_response") {
        next.alerts = mergeByIdentity(state.alerts, [nestedBody(payload, "alert") as AlertRecord], 1000);
      }
      if (event === "log" || event === "threat" || event === "victim_response") next.logs = mergeByIdentity(state.logs, [nestedBody(payload, "log") as LogRecord], 600);
      if (event === "splunk_alert") next.splunkAlerts = mergeByIdentity(state.splunkAlerts, [nestedBody(payload, "alert") as AlertRecord], 400);
      if (event === "blocked_alert" || event === "manual_block") next.blockedAlerts = mergeByIdentity(state.blockedAlerts, [nestedBody(payload, "alert") as AlertRecord], 400);
      if (event === "user_login") next.userLogins = mergeByIdentity(state.userLogins, [body as AuthEvent], 400);
      if (event === "login_failure") next.loginFailures = mergeByIdentity(state.loginFailures, [body as AuthEvent], 400);

      return next;
    })
}));
