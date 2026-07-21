"use client";

import { useEffect, useMemo, useState } from "react";
import { PageHeader } from "@/components/widgets/PageHeader";
import { VirtualizedAlertsTable } from "@/components/tables/VirtualizedAlertsTable";
import { useQueryFilterParam } from "@/hooks/useQueryFilterParam";
import { useLiveStore } from "@/store/liveStore";
import { attackType, sourceIp, uniqueRecords } from "@/lib/format";

export default function AlertsPage() {
  const urlQuery = useQueryFilterParam();
  const alerts = useLiveStore((state) => state.alerts);
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("all");

  useEffect(() => {
    setQuery(urlQuery);
  }, [urlQuery]);

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return uniqueRecords(alerts).filter((alert) => {
      const severityOk = severity === "all" || String(alert.severity || "").toLowerCase().includes(severity);
      const queryOk =
        !needle ||
        [sourceIp(alert), alert.dest_ip, attackType(alert), alert.status, alert.severity].some((value) =>
          String(value || "").toLowerCase().includes(needle)
        );
      return severityOk && queryOk;
    });
  }, [alerts, query, severity]);

  return (
    <div data-testid="alerts-ready">
      <PageHeader kicker="Incident stream" title="Live Alerts" copy={`${filtered.length} of ${alerts.length} alerts visible after filtering.`} />
      <div className="panel">
        <div className="toolbar">
          <input className="field" placeholder="Search IP, attack, status" value={query} onChange={(event) => setQuery(event.target.value)} />
          <select className="field" value={severity} onChange={(event) => setSeverity(event.target.value)}>
            <option value="all">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
        <VirtualizedAlertsTable alerts={filtered} />
      </div>
    </div>
  );
}
