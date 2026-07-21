"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { ShieldBan } from "lucide-react";
import { api } from "@/lib/api";
import { DataTable } from "@/components/tables/DataTable";
import { PageHeader } from "@/components/widgets/PageHeader";
import { SeverityBadge } from "@/components/widgets/SeverityBadge";
import { useQueryFilterParam } from "@/hooks/useQueryFilterParam";
import { attackType, displayTime, sourceIp, uniqueRecords } from "@/lib/format";
import { useLiveStore } from "@/store/liveStore";

export default function SplunkPage() {
  const urlQuery = useQueryFilterParam();
  const splunkAlerts = useLiveStore((state) => state.splunkAlerts);
  const [query, setQuery] = useState("");
  const visibleAlerts = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return uniqueRecords(splunkAlerts).filter((alert) => !needle || JSON.stringify(alert).toLowerCase().includes(needle));
  }, [query, splunkAlerts]);
  const [ip, setIp] = useState("");
  const queryClient = useQueryClient();
  const blockIp = useMutation({
    mutationFn: () => api.blockIp(ip.trim()),
    onSuccess: () => {
      setIp("");
      queryClient.invalidateQueries({ queryKey: ["blocked-alerts"] });
      queryClient.invalidateQueries({ queryKey: ["splunk-alerts"] });
    }
  });
  const validIp = /^([0-9]{1,3}\.){3}[0-9]{1,3}$/.test(ip.trim());

  useEffect(() => {
    setQuery(urlQuery);
  }, [urlQuery]);

  return (
    <div data-testid="splunk-ready">
      <PageHeader kicker="SIEM" title="Splunk Detection" copy={`${visibleAlerts.length} Splunk-related detections retained in the live store.`} />
      <section className="panel" style={{ marginBottom: 14 }}>
        <h3 className="panel-title">Manual Splunk block</h3>
        <div className="toolbar">
          <input className="field" placeholder="IP address to block" value={ip} onChange={(event) => setIp(event.target.value)} />
          <button className="command-button" disabled={!validIp || blockIp.isPending} onClick={() => blockIp.mutate()}>
            <ShieldBan size={16} />
            {blockIp.isPending ? "Blocking..." : "Block IP"}
          </button>
        </div>
        {blockIp.isError ? <div className="form-error">{blockIp.error.message}</div> : null}
        {blockIp.isSuccess ? <div className="form-success">Block request sent to the API and queued for Splunk action telemetry.</div> : null}
      </section>
      <section className="panel">
        <div className="toolbar">
          <input className="field" placeholder="Search Splunk detections" value={query} onChange={(event) => setQuery(event.target.value)} />
        </div>
        <DataTable
          rows={visibleAlerts}
          emptyLabel="No Splunk detections are currently available."
          columns={[
            { key: "time", label: "Time", render: (row) => displayTime(row), width: "170px" },
            { key: "source", label: "Source", render: (row) => sourceIp(row) },
            { key: "type", label: "Detection", render: (row) => attackType(row) },
            { key: "severity", label: "Severity", render: (row) => <SeverityBadge severity={String(row.severity || "Medium")} /> },
            { key: "status", label: "Status", render: (row) => String(row.status || "Detected") }
          ]}
        />
      </section>
    </div>
  );
}
