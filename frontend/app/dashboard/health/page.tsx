"use client";

import { useQuery } from "@tanstack/react-query";
import { Activity, RadioTower, Server, Workflow } from "lucide-react";
import { api } from "@/lib/api";
import { MetricCard } from "@/components/widgets/MetricCard";
import { PageHeader } from "@/components/widgets/PageHeader";
import { useLiveStore } from "@/store/liveStore";

function readPath(source: Record<string, unknown> | undefined, path: string[]): unknown {
  return path.reduce<unknown>((value, key) => {
    if (!value || typeof value !== "object") return undefined;
    return (value as Record<string, unknown>)[key];
  }, source);
}

export default function HealthPage() {
  const health = useQuery({ queryKey: ["health-live"], queryFn: api.health, refetchInterval: 3000 });
  const diag = useQuery({ queryKey: ["health-diag"], queryFn: api.healthDiag, refetchInterval: 5000 });
  const metrics = useQuery({ queryKey: ["ws-metrics"], queryFn: api.wsMetrics, refetchInterval: 5000 });
  const connectionStatus = useLiveStore((state) => state.connectionStatus);
  const reconnects = useLiveStore((state) => state.reconnects);

  return (
    <div data-testid="health-ready">
      <PageHeader kicker="Observability" title="Runtime Health" copy="FastAPI, WebSocket broker, queue depth, and frontend stream diagnostics." />
      <div className="grid four metrics">
        <MetricCard label="Backend" value={health.data?.status || "Unknown"} note={health.data?.transport || "No transport"} icon={<Server size={22} />} tone="green" />
        <MetricCard label="Frontend WS" value={connectionStatus} note={`${reconnects} reconnects in this session`} icon={<RadioTower size={22} />} tone="blue" />
        <MetricCard
          label="Ingest queue"
          value={String(readPath(diag.data, ["queues", "ingest_depth"]) || 0)}
          note="FastAPI diagnostic endpoint"
          icon={<Workflow size={22} />}
        />
        <MetricCard
          label="WS clients"
          value={String(readPath(metrics.data, ["ws", "active_connections"]) || readPath(metrics.data, ["websocket", "active_connections"]) || 0)}
          note="Backend websocket metrics"
          icon={<Activity size={22} />}
          tone="yellow"
        />
      </div>
      <section className="panel" style={{ marginTop: 14 }}>
        <div className="panel-header">
          <h3 className="panel-title">Raw diagnostics</h3>
        </div>
        <pre style={{ whiteSpace: "pre-wrap", overflowX: "auto", margin: 0, color: "var(--muted)", fontSize: 12 }}>
          {JSON.stringify({ health: health.data, diag: diag.data, metrics: metrics.data }, null, 2)}
        </pre>
      </section>
    </div>
  );
}
