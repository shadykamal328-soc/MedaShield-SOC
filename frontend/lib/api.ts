import type { AlertRecord, AuthEvent, HealthPayload, LogRecord, NetworkDevicesPayload, ReportRecord, StatsPayload } from "@/types/soc";

const etags = new Map<string, string>();
const cache = new Map<string, unknown>();

function toQuery(params?: Record<string, string | number | boolean | undefined>): string {
  const search = new URLSearchParams();
  Object.entries(params || {}).forEach(([key, value]) => {
    if (value !== undefined) search.set(key, String(value));
  });
  const rendered = search.toString();
  return rendered ? `?${rendered}` : "";
}

export async function backendGet<T>(path: string, params?: Record<string, string | number | boolean | undefined>): Promise<T> {
  const url = `/api/backend${path}${toQuery(params)}`;
  const headers: HeadersInit = {};
  const knownEtag = etags.get(url);
  if (knownEtag) headers["if-none-match"] = knownEtag;

  const response = await fetch(url, { headers, cache: "no-store" });
  if (response.status === 304 && cache.has(url)) return cache.get(url) as T;
  if (!response.ok) {
    throw new Error(`${response.status} ${response.statusText} for ${url}`);
  }

  const etag = response.headers.get("etag");
  if (etag) etags.set(url, etag);
  const payload = (await response.json()) as T;
  cache.set(url, payload);
  return payload;
}

export async function backendPost<T>(path: string, body: Record<string, unknown>): Promise<T> {
  const url = `/api/backend${path}`;
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    cache: "no-store"
  });

  if (!response.ok) {
    const detail = await response.text().catch(() => "");
    throw new Error(`${response.status} ${response.statusText} for ${url}${detail ? `: ${detail}` : ""}`);
  }

  etags.clear();
  cache.clear();
  return (await response.json()) as T;
}

export const api = {
  health: () => backendGet<HealthPayload>("/health/live"),
  healthDiag: () => backendGet<Record<string, unknown>>("/health/diag"),
  networkDevices: () => backendGet<NetworkDevicesPayload>("/network/devices"),
  wsMetrics: () => backendGet<Record<string, unknown>>("/metrics/ws"),
  stats: () => backendGet<StatsPayload>("/mobile/stats"),
  alerts: (limit = 500) => backendGet<AlertRecord[]>("/history/alerts", { limit }),
  logs: (limit = 300) => backendGet<LogRecord[]>("/history/logs", { limit }),
  splunkAlerts: (limit = 160) => backendGet<AlertRecord[]>("/history/splunk_alerts", { limit }),
  blockedAlerts: (limit = 160) => backendGet<AlertRecord[]>("/history/blocked_alerts", { limit }),
  userLogins: (limit = 160) => backendGet<AuthEvent[]>("/history/user_logins", { limit }),
  loginFailures: (limit = 160) => backendGet<AuthEvent[]>("/history/login_failures", { limit }),
  reports: () => backendGet<ReportRecord[]>("/mobile/reports"),
  blockIp: (ip: string) =>
    backendPost<Record<string, unknown>>("/mobile/approve_block", {
      ip,
      request_source: "dashboard_splunk_manual_block"
    })
};
