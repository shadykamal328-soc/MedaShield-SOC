export type Severity = "Critical" | "High" | "Medium" | "Low" | string;

export type AlertRecord = {
  alert_id?: string;
  id?: string;
  timestamp?: string;
  datetime?: string;
  src_ip?: string;
  dest_ip?: string;
  src_port?: string | number;
  dest_port?: string | number;
  proto?: string;
  protocol?: string;
  attack_type?: string;
  status?: string;
  severity?: Severity;
  probability?: number;
  confidence?: number;
  confidence_score?: number;
  blocked_by?: string;
  report_url?: string;
  [key: string]: unknown;
};

export type LogRecord = {
  id?: string;
  timestamp?: string;
  datetime?: string;
  event?: string;
  event_type?: string;
  message?: string;
  status?: string;
  src_ip?: string;
  attack_type?: string;
  severity?: Severity;
  [key: string]: unknown;
};

export type AuthEvent = {
  id?: string;
  timestamp?: string;
  datetime?: string;
  username?: string;
  user?: string;
  ip?: string;
  src_ip?: string;
  status?: string;
  reason?: string;
  [key: string]: unknown;
};

export type StatsPayload = {
  total?: number;
  threats?: number;
  normal?: number;
  threat_percentage?: number;
  ai_confidence?: number;
  last_ai_confidence?: number;
  [key: string]: unknown;
};

export type ReportRecord = {
  filename?: string;
  title?: string;
  created_at?: string;
  source_ip?: string;
  status?: string;
  download_url?: string;
  public_url?: string;
  [key: string]: unknown;
};

export type HealthPayload = {
  status?: string;
  transport?: string;
  [key: string]: unknown;
};

export type NetworkDeviceRecord = {
  ip: string;
  name: string;
  hostname?: string;
  status: string;
  cpu?: number | null;
  ram?: number | null;
  disk?: number | null;
  uptime?: string;
  updated_at?: string;
  snmp_available?: boolean;
  [key: string]: unknown;
};

export type NetworkDevicesPayload = {
  status?: string;
  snmp_available?: boolean;
  community?: string;
  updated_at?: string;
  devices?: NetworkDeviceRecord[];
  [key: string]: unknown;
};

export type ConnectionStatus = "connecting" | "open" | "closed" | "degraded";
