"use client";

import { useQuery } from "@tanstack/react-query";
import { Cpu, HardDrive, MemoryStick, Router, TimerReset } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import { DataTable } from "@/components/tables/DataTable";
import { MetricCard } from "@/components/widgets/MetricCard";
import { PageHeader } from "@/components/widgets/PageHeader";
import { useQueryFilterParam } from "@/hooks/useQueryFilterParam";
import type { NetworkDeviceRecord } from "@/types/soc";

function pct(value: unknown): string {
  if (value === null || value === undefined || value === "") return "--";
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) return "--";
  return `${numeric.toFixed(numeric % 1 === 0 ? 0 : 1)}%`;
}

function statusTone(status: unknown): "green" | "yellow" | "red" {
  const normalized = String(status || "").toLowerCase();
  if (normalized.includes("online")) return "green";
  if (normalized.includes("wait")) return "yellow";
  return "red";
}

export default function NetworkDevicesPage() {
  const urlQuery = useQueryFilterParam();
  const devices = useQuery({ queryKey: ["network-devices"], queryFn: api.networkDevices, refetchInterval: 5000 });
  const [query, setQuery] = useState("");
  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return (devices.data?.devices || []).filter((device) => !needle || JSON.stringify(device).toLowerCase().includes(needle));
  }, [devices.data?.devices, query]);
  const online = rows.filter((device) => /online/i.test(device.status)).length;
  const offline = rows.filter((device) => /offline/i.test(device.status)).length;
  const avgCpu =
    rows.length > 0
      ? rows.reduce((sum, device) => sum + (Number(device.cpu) || 0), 0) / Math.max(1, rows.filter((device) => device.cpu !== null && device.cpu !== undefined).length)
      : 0;

  useEffect(() => {
    setQuery(urlQuery);
  }, [urlQuery]);

  return (
    <div data-testid="network-devices-ready">
      <PageHeader kicker="SNMP" title="Live Network Devices" copy="Device health polled from the original SNMP inventory." />
      <div className="grid four metrics">
        <MetricCard label="Devices" value={String(rows.length)} note={devices.data?.snmp_available ? "SNMP poller active" : "SNMP unavailable"} icon={<Router size={22} />} tone="blue" />
        <MetricCard label="Online" value={String(online)} note="Responding to SNMP" icon={<Cpu size={22} />} tone="green" />
        <MetricCard label="Offline" value={String(offline)} note="No SNMP response" icon={<HardDrive size={22} />} tone={offline ? "red" : "green"} />
        <MetricCard label="Avg CPU" value={pct(avgCpu)} note={devices.data?.updated_at || "Waiting for poll"} icon={<MemoryStick size={22} />} tone="yellow" />
      </div>
      <section className="panel" style={{ marginTop: 14 }}>
        <h3 className="panel-title">Device inventory</h3>
        <div className="toolbar" style={{ marginTop: 12 }}>
          <input className="field" placeholder="Search devices" value={query} onChange={(event) => setQuery(event.target.value)} />
        </div>
        <DataTable<NetworkDeviceRecord>
          rows={rows}
          emptyLabel={devices.isLoading ? "Polling SNMP devices..." : "No SNMP device telemetry available."}
          columns={[
            { key: "status", label: "Status", render: (row) => <span className={`status-pill ${statusTone(row.status) === "green" ? "open" : statusTone(row.status) === "yellow" ? "connecting" : "closed"}`}>{row.status}</span> },
            { key: "name", label: "Device", render: (row) => row.name },
            { key: "ip", label: "IP", render: (row) => row.ip },
            { key: "host", label: "Hostname", render: (row) => String(row.hostname || row.name) },
            { key: "cpu", label: "CPU", render: (row) => pct(row.cpu) },
            { key: "ram", label: "RAM", render: (row) => pct(row.ram) },
            { key: "disk", label: "Disk", render: (row) => pct(row.disk) },
            { key: "uptime", label: "Uptime", render: (row) => String(row.uptime || "--") },
            { key: "updated", label: "Updated", render: (row) => row.updated_at || <TimerReset size={15} /> }
          ]}
        />
      </section>
    </div>
  );
}
