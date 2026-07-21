"use client";

import { useQuery } from "@tanstack/react-query";
import { Activity, AlertTriangle, ArrowRight, BarChart2, Cpu, Database, FileText, HeartPulse, LogIn, Monitor, Network, Search, Settings, Shield, User, X } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { api } from "@/lib/api";
import { attackType, displayTime, recordId, sourceIp, uniqueRecords } from "@/lib/format";
import { notifyQueryNavigation } from "@/hooks/useQueryFilterParam";
import { useLiveStore } from "@/store/liveStore";
import type { AlertRecord, LogRecord, NetworkDeviceRecord, ReportRecord } from "@/types/soc";

type ResultKind = "page" | "alert" | "splunk" | "blocked" | "log" | "device" | "report";

type SearchResult = {
  id: string;
  kind: ResultKind;
  title: string;
  subtitle: string;
  href: string;
  icon: ReactNode;
  scoreText: string;
};

const PAGES: SearchResult[] = [
  page("overview", "SOC Overview", "Live threat posture, AI confidence, and realtime feed", "/dashboard/overview", <Monitor size={15} />, "soc overview dashboard home"),
  page("network", "Network", "Infrastructure health, broker status, and telemetry queues", "/dashboard/network", <Network size={15} />, "network infrastructure websocket queue redis"),
  page("network-devices", "Live Network Devices", "SNMP device health and monitored inventory", "/dashboard/network-devices", <Cpu size={15} />, "devices snmp inventory cpu ram disk"),
  page("alerts", "Live Alerts", "Virtualized incident stream with operator filtering", "/dashboard/alerts", <AlertTriangle size={15} />, "alerts incidents threats attacks"),
  page("analytics", "Analytics", "Attack distribution, timelines, and source intelligence", "/dashboard/analytics", <BarChart2 size={15} />, "analytics charts severity timeline"),
  page("data", "Data Explorer", "Unified historical alerts and operational logs", "/dashboard/data", <Database size={15} />, "data logs explorer history"),
  page("blocked", "Blocked IPs", "Blocked source monitoring and response evidence", "/dashboard/blocked", <Shield size={15} />, "blocked ips firewall contain response"),
  page("reports", "Reports", "Generated PDF reports with cached listing", "/dashboard/reports", <FileText size={15} />, "reports pdf evidence export"),
  page("auth", "Authentication Events", "Login success and failure audit trail", "/dashboard/auth-events", <LogIn size={15} />, "authentication login audit brute force"),
  page("splunk", "Splunk Detection", "Splunk-driven brute force and privilege detections", "/dashboard/splunk", <Activity size={15} />, "splunk siem detection brute force privilege"),
  page("health", "Health", "Backend, WebSocket, and queue diagnostics", "/dashboard/health", <HeartPulse size={15} />, "health status websocket metrics"),
  page("settings", "Settings", "Operator preferences and platform controls", "/dashboard/settings", <Settings size={15} />, "settings preferences sound notifications"),
  page("profile", "Profile", "Current account, role, and access scope", "/dashboard/profile", <User size={15} />, "profile account user role")
];

const KIND_LABELS: Record<ResultKind, string> = {
  page: "Page",
  alert: "Alert",
  splunk: "Splunk",
  blocked: "Blocked",
  log: "Log",
  device: "Device",
  report: "Report"
};

function page(id: string, title: string, subtitle: string, href: string, icon: ReactNode, scoreText: string): SearchResult {
  return { id: `page-${id}`, kind: "page", title, subtitle, href, icon, scoreText: `${title} ${subtitle} ${scoreText}` };
}

function encodedQuery(query: string): string {
  return encodeURIComponent(query.trim());
}

function withQuery(path: string, query: string): string {
  const trimmed = query.trim();
  return trimmed ? `${path}?q=${encodedQuery(trimmed)}` : path;
}

function score(text: string, query: string): number {
  const haystack = text.toLowerCase();
  const needle = query.trim().toLowerCase();
  if (!needle) return 1;
  if (haystack === needle) return 100;
  if (haystack.startsWith(needle)) return 80;
  if (haystack.includes(` ${needle}`)) return 65;
  if (haystack.includes(needle)) return 45;
  return 0;
}

function recordText(record: Record<string, unknown>): string {
  return JSON.stringify(record).toLowerCase();
}

function alertResult(alert: AlertRecord, index: number, kind: "alert" | "splunk" | "blocked", query: string): SearchResult {
  const ip = sourceIp(alert);
  const attack = attackType(alert);
  const basePath = kind === "splunk" ? "/dashboard/splunk" : kind === "blocked" ? "/dashboard/blocked" : "/dashboard/alerts";
  return {
    id: `${kind}-${recordId(alert, String(index))}`,
    kind,
    title: ip,
    subtitle: `${attack} | ${alert.severity || "Unknown severity"} | ${displayTime(alert)}`,
    href: withQuery(basePath, query || ip),
    icon: kind === "blocked" ? <Shield size={15} /> : <AlertTriangle size={15} />,
    scoreText: `${ip} ${attack} ${alert.severity || ""} ${alert.status || ""} ${recordText(alert)}`
  };
}

function logResult(log: LogRecord, index: number, query: string): SearchResult {
  const title = sourceIp(log);
  return {
    id: `log-${recordId(log, String(index))}`,
    kind: "log",
    title,
    subtitle: `${attackType(log)} | ${displayTime(log)}`,
    href: withQuery("/dashboard/data", query || title),
    icon: <Database size={15} />,
    scoreText: `${title} ${attackType(log)} ${log.status || ""} ${recordText(log)}`
  };
}

function deviceResult(device: NetworkDeviceRecord, index: number, query: string): SearchResult {
  const title = String(device.name || device.hostname || device.ip || `Device ${index + 1}`);
  return {
    id: `device-${device.ip || title}-${index}`,
    kind: "device",
    title,
    subtitle: `${device.ip || "Unknown IP"} | ${device.status || "Unknown status"}`,
    href: withQuery("/dashboard/network-devices", query || title),
    icon: <Cpu size={15} />,
    scoreText: `${title} ${device.hostname || ""} ${device.ip || ""} ${device.status || ""} ${recordText(device)}`
  };
}

function reportResult(report: ReportRecord, index: number, query: string): SearchResult {
  const title = String(report.filename || report.title || `Report ${index + 1}`);
  return {
    id: `report-${title}-${index}`,
    kind: "report",
    title,
    subtitle: `${report.source_ip || "Unknown source"} | ${report.status || "Ready"} | ${displayTime(report.created_at)}`,
    href: withQuery("/dashboard/reports", query || title),
    icon: <FileText size={15} />,
    scoreText: `${title} ${report.source_ip || ""} ${report.status || ""} ${recordText(report)}`
  };
}

export function GlobalSearch({ open, onClose }: { open: boolean; onClose: () => void }) {
  const router = useRouter();
  const inputRef = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(0);
  const alerts = useLiveStore((state) => state.alerts);
  const logs = useLiveStore((state) => state.logs);
  const splunkAlerts = useLiveStore((state) => state.splunkAlerts);
  const blockedAlerts = useLiveStore((state) => state.blockedAlerts);
  const devices = useQuery({ queryKey: ["network-devices"], queryFn: api.networkDevices, enabled: open, retry: false, staleTime: 5000 });
  const reports = useQuery({ queryKey: ["reports"], queryFn: api.reports, enabled: open, retry: false, staleTime: 10000 });

  const results = useMemo(() => {
    const trimmed = query.trim();
    if (!trimmed) return PAGES.slice(0, 8);

    const dynamicResults: SearchResult[] = [
      ...uniqueRecords(alerts).slice(0, 250).map((alert, index) => alertResult(alert, index, "alert", trimmed)),
      ...uniqueRecords(splunkAlerts).slice(0, 160).map((alert, index) => alertResult(alert, index, "splunk", trimmed)),
      ...uniqueRecords(blockedAlerts).slice(0, 160).map((alert, index) => alertResult(alert, index, "blocked", trimmed)),
      ...uniqueRecords(logs).slice(0, 180).map((log, index) => logResult(log, index, trimmed)),
      ...(devices.data?.devices || []).map((device, index) => deviceResult(device, index, trimmed)),
      ...(reports.data || []).slice(0, 180).map((report, index) => reportResult(report, index, trimmed))
    ];

    return [...PAGES.map((result) => ({ ...result, href: withQuery(result.href, trimmed) })), ...dynamicResults]
      .map((result) => ({ result, score: score(result.scoreText, trimmed) }))
      .filter((item) => item.score > 0)
      .sort((a, b) => b.score - a.score)
      .map((item) => item.result)
      .slice(0, 12);
  }, [alerts, blockedAlerts, devices.data?.devices, logs, query, reports.data, splunkAlerts]);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setSelected(0);
    window.setTimeout(() => inputRef.current?.focus(), 20);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    setSelected(0);
  }, [open, query]);

  useEffect(() => {
    if (!open) return;
    function onKey(event: KeyboardEvent) {
      if (event.key === "Escape") onClose();
      if (event.key === "ArrowDown") {
        event.preventDefault();
        setSelected((current) => Math.min(current + 1, Math.max(0, results.length - 1)));
      }
      if (event.key === "ArrowUp") {
        event.preventDefault();
        setSelected((current) => Math.max(0, current - 1));
      }
      if (event.key === "Enter" && results[selected]) {
        event.preventDefault();
        navigate(results[selected]);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose, results, selected]);

  function navigate(result: SearchResult) {
    notifyQueryNavigation(result.href);
    router.push(result.href);
    onClose();
  }

  if (!open) return null;

  return (
    <>
      <button className="global-search-backdrop" aria-label="Close search" onClick={onClose} />
      <div className="global-search" role="dialog" aria-modal="true" aria-label="Global search">
        <div className="global-search-input-row">
          <Search size={18} />
          <input
            ref={inputRef}
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search pages, IPs, attacks, devices, reports..."
            aria-label="Search dashboard"
          />
          {devices.isFetching || reports.isFetching ? <span className="global-search-loading">Syncing</span> : null}
          {query ? (
            <button className="global-search-clear" onClick={() => setQuery("")} aria-label="Clear search">
              <X size={15} />
            </button>
          ) : null}
          <kbd>Esc</kbd>
        </div>
        <div className="global-search-list">
          {!query ? <div className="global-search-section">Quick navigation</div> : null}
          {results.length ? (
            results.map((result, index) => (
              <button
                key={result.id}
                className={`global-search-result ${index === selected ? "selected" : ""}`}
                onMouseEnter={() => setSelected(index)}
                onClick={() => navigate(result)}
              >
                <span className="global-search-icon">{result.icon}</span>
                <span className="global-search-copy">
                  <strong>{result.title}</strong>
                  <small>{result.subtitle}</small>
                </span>
                <span className={`global-search-kind kind-${result.kind}`}>{KIND_LABELS[result.kind]}</span>
                <ArrowRight size={15} />
              </button>
            ))
          ) : (
            <div className="global-search-empty">No results for "{query}".</div>
          )}
        </div>
      </div>
    </>
  );
}
