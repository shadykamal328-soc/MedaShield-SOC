"use client";

import { useQuery } from "@tanstack/react-query";
import { Activity, DatabaseZap, RadioTower, Server } from "lucide-react";
import { api } from "@/lib/api";
import { DataTable } from "@/components/tables/DataTable";
import { MetricCard } from "@/components/widgets/MetricCard";
import { PageHeader } from "@/components/widgets/PageHeader";
import { useLiveStore } from "@/store/liveStore";

function readPath(source: Record<string, unknown> | undefined, path: string[]): unknown {
  return path.reduce<unknown>((value, key) => {
    if (!value || typeof value !== "object") return undefined;
    return (value as Record<string, unknown>)[key];
  }, source);
}

function queueRows(diag: Record<string, unknown> | undefined) {
  const queues = (diag?.queues || {}) as Record<string, unknown>;
  return Object.entries(queues).map(([name, value]) => ({ name, value: String(value) }));
}

export default function NetworkPage() {
  const health = useQuery({ queryKey: ["network-health"], queryFn: api.health, refetchInterval: 3000 });
  const diag = useQuery({ queryKey: ["network-diag"], queryFn: api.healthDiag, refetchInterval: 5000 });
  const connectionStatus = useLiveStore((state) => state.connectionStatus);
  const wsLatencyMs = useLiveStore((state) => state.wsLatencyMs);

  return (
    <div data-testid="network-ready">
      <PageHeader kicker="Infrastructure" title="Network Health" copy="Transport, Redis, worker, and queue status from the live backend." />
      <div className="grid four metrics">
        <MetricCard label="API status" value={health.data?.status || "Unknown"} note={health.data?.transport || "No transport"} icon={<Server size={22} />} tone="green" />
        <MetricCard label="Browser WS" value={connectionStatus} note={wsLatencyMs === null ? "Awaiting events" : `${Math.round(wsLatencyMs)} ms latency`} icon={<RadioTower size={22} />} tone="blue" />
        <MetricCard
          label="Redis enabled"
          value={String(readPath(diag.data, ["runtime", "redis_enabled"]) || false)}
          note="Backend runtime flag"
          icon={<DatabaseZap size={22} />}
        />
        <MetricCard
          label="Threads"
          value={String(readPath(diag.data, ["runtime", "threads"]) || 0)}
          note="FastAPI process"
          icon={<Activity size={22} />}
          tone="yellow"
        />
      </div>
      <section className="panel" style={{ marginTop: 14 }}>
        <h3 className="panel-title">Queue depths</h3>
        <DataTable
          rows={queueRows(diag.data)}
          emptyLabel={diag.isLoading ? "Loading backend diagnostics..." : "No queue diagnostics available."}
          columns={[
            { key: "name", label: "Queue", render: (row) => row.name },
            { key: "value", label: "Value", render: (row) => row.value }
          ]}
        />
      </section>
    </div>
  );
}
