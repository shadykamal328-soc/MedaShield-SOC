"use client";

import { useEffect, useMemo, useState } from "react";
import { DataTable } from "@/components/tables/DataTable";
import { PageHeader } from "@/components/widgets/PageHeader";
import { SeverityBadge } from "@/components/widgets/SeverityBadge";
import { useQueryFilterParam } from "@/hooks/useQueryFilterParam";
import { attackType, displayTime, sourceIp, uniqueRecords } from "@/lib/format";
import { useLiveStore } from "@/store/liveStore";

export default function DataPage() {
  const urlQuery = useQueryFilterParam();
  const alerts = useLiveStore((state) => state.alerts);
  const logs = useLiveStore((state) => state.logs);
  const [kind, setKind] = useState<"alerts" | "logs">("alerts");
  const [query, setQuery] = useState("");

  useEffect(() => {
    setQuery(urlQuery);
  }, [urlQuery]);

  const rows = useMemo(() => {
    const source = uniqueRecords(kind === "alerts" ? alerts : logs);
    const needle = query.trim().toLowerCase();
    return source.filter((row) => !needle || JSON.stringify(row).toLowerCase().includes(needle)).slice(0, 250);
  }, [alerts, kind, logs, query]);

  return (
    <div data-testid="data-ready">
      <PageHeader kicker="Records" title="Data Explorer" copy="Unified historical alerts and logs with quick local filtering." />
      <div className="panel">
        <div className="toolbar">
          <select className="field" value={kind} onChange={(event) => setKind(event.target.value as "alerts" | "logs")}>
            <option value="alerts">Alerts</option>
            <option value="logs">Logs</option>
          </select>
          <input className="field" placeholder="Filter current result set" value={query} onChange={(event) => setQuery(event.target.value)} />
        </div>
        {kind === "alerts" ? (
          <DataTable
            rows={rows}
            emptyLabel="No alert rows available."
            columns={[
              { key: "time", label: "Time", render: (row) => displayTime(row), width: "170px" },
              { key: "src", label: "Source", render: (row) => sourceIp(row) },
              { key: "type", label: "Type", render: (row) => attackType(row) },
              { key: "severity", label: "Severity", render: (row) => <SeverityBadge severity={String(row.severity || "Low")} /> },
              { key: "status", label: "Status", render: (row) => String(row.status || "Detected") }
            ]}
          />
        ) : (
          <DataTable
            rows={rows}
            emptyLabel="No log rows available."
            columns={[
              { key: "time", label: "Time", render: (row) => displayTime(row), width: "170px" },
              { key: "event", label: "Event", render: (row) => attackType(row) },
              { key: "source", label: "Source", render: (row) => sourceIp(row) },
              { key: "status", label: "Status", render: (row) => String(row.status || row.message || "Recorded") }
            ]}
          />
        )}
      </div>
    </div>
  );
}
