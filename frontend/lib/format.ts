import type { AlertRecord, AuthEvent, LogRecord } from "@/types/soc";

const TIME_FIELDS = ["timestamp", "datetime", "time", "event_ts", "last_seen", "created_at", "_time"];

export function recordTimeValue(record: Record<string, unknown>): unknown {
  for (const field of TIME_FIELDS) {
    const value = record[field];
    if (value) return value;
  }

  const splunk = record.splunk_correlation;
  if (splunk && typeof splunk === "object" && !Array.isArray(splunk)) {
    return (splunk as Record<string, unknown>)._time;
  }

  return undefined;
}

export function recordId(record: Record<string, unknown>, fallback: string): string {
  const time = recordTimeValue(record);
  const semantic = recordFingerprint(record);
  if (semantic) return semantic;
  return String(
    record.alert_id ||
      record.id ||
      record.event_id ||
      record.filename ||
      `${time || ""}-${record.src_ip || record.ip || ""}-${fallback}`
  );
}

export function recordFingerprint(record: Record<string, unknown>): string {
  const time = recordTimeValue(record);
  const type = record.attack_type || record.event_type || record.event || record.type || "";
  const src = record.src_ip || record.ip || record.source_ip || record.host || "";
  const dest = record.dest_ip || record.dst_ip || record.target_system || record.Target_System || "";
  const user = record.user || record.username || record.target_user || "";
  const status = record.status || record.status_code || "";
  const parts = [time, type, src, dest, user, status].map((part) => String(part || "").trim().toLowerCase());
  const hasIdentity = parts.slice(1).some(Boolean);
  return time && hasIdentity ? parts.join("|") : "";
}

export function uniqueRecords<T extends Record<string, unknown>>(rows: T[]): T[] {
  const seen = new Set<string>();
  return rows.filter((row, index) => {
    const key = recordFingerprint(row) || recordId(row, String(index));
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export function recordTime(record: AlertRecord | LogRecord | AuthEvent): string {
  return String(recordTimeValue(record) || "");
}

function parsedDate(value: unknown): Date | null {
  const raw = String(value).trim();
  if (!raw) return null;

  if (/^-?\d+(\.\d+)?$/.test(raw)) {
    const numeric = Number(raw);
    const date = new Date(Math.abs(numeric) < 1_000_000_000_000 ? numeric * 1000 : numeric);
    return Number.isNaN(date.getTime()) ? null : date;
  }

  const direct = new Date(raw);
  if (!Number.isNaN(direct.getTime())) return direct;

  const normalized = raw.replace(/^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})$/, "$1T$2");
  const date = new Date(normalized);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function timeToMs(value: unknown): number | null {
  const date = parsedDate(value);
  return date ? date.getTime() : null;
}

export function displayTime(value: unknown): string {
  const candidate = value && typeof value === "object" && !Array.isArray(value) ? recordTimeValue(value as Record<string, unknown>) : value;
  if (!candidate) return "Unknown";
  const date = parsedDate(candidate);
  if (!date) return String(candidate);
  return date.toLocaleString();
}

export function pct(value: unknown): string {
  const numeric = Number(value || 0);
  if (!Number.isFinite(numeric)) return "0%";
  const normalized = numeric <= 1 ? numeric * 100 : numeric;
  return `${normalized.toFixed(1)}%`;
}

export function numberCompact(value: unknown): string {
  const numeric = Number(value || 0);
  if (!Number.isFinite(numeric)) return "0";
  return new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 }).format(numeric);
}

export function attackType(record: AlertRecord | LogRecord): string {
  return String(record.attack_type || record.event_type || record.event || "Unknown");
}

export function sourceIp(record: AlertRecord | LogRecord | AuthEvent): string {
  return String(record.src_ip || record.ip || record.source_ip || record.host || "Unknown");
}
