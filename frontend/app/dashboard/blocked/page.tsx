"use client";

import { useEffect, useMemo, useState } from "react";
import { DataTable } from "@/components/tables/DataTable";
import { PageHeader } from "@/components/widgets/PageHeader";
import { SeverityBadge } from "@/components/widgets/SeverityBadge";
import { useQueryFilterParam } from "@/hooks/useQueryFilterParam";
import { attackType, displayTime, sourceIp } from "@/lib/format";
import { useLiveStore } from "@/store/liveStore";

export default function BlockedPage() {
  const urlQuery = useQueryFilterParam();
  const blocked = useLiveStore((state) => state.blockedAlerts);
  const [query, setQuery] = useState("");
  const visibleBlocked = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return blocked.filter((row) => !needle || JSON.stringify(row).toLowerCase().includes(needle));
  }, [blocked, query]);

  useEffect(() => {
    setQuery(urlQuery);
  }, [urlQuery]);

  return (
    <div data-testid="blocked-ready">
      <PageHeader kicker="Response" title="Blocked IPs" copy={`${visibleBlocked.length} of ${blocked.length} blocked or manually approved source records are visible.`} />
      <section className="panel">
        <div className="toolbar">
          <input className="field" placeholder="Search blocked IPs" value={query} onChange={(event) => setQuery(event.target.value)} />
        </div>
        <DataTable
          rows={visibleBlocked}
          emptyLabel="No blocked IP records are currently available."
          columns={[
            { key: "time", label: "Time", render: (row) => displayTime(row), width: "170px" },
            { key: "source", label: "Source IP", render: (row) => sourceIp(row) },
            { key: "attack", label: "Attack", render: (row) => attackType(row) },
            { key: "severity", label: "Severity", render: (row) => <SeverityBadge severity={String(row.severity || "Low")} /> },
            { key: "actor", label: "Blocked By", render: (row) => String(row.blocked_by || "System") }
          ]}
        />
      </section>
    </div>
  );
}
