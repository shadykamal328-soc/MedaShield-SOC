"use client";

import { Activity, Globe2, ShieldAlert, Siren } from "lucide-react";
import { AttackTypeChart } from "@/components/charts/AttackTypeChart";
import { RealtimeTrafficChart } from "@/components/charts/RealtimeTrafficChart";
import { SeverityChart } from "@/components/charts/SeverityChart";
import { ThreatMap } from "@/components/charts/ThreatMap";
import { ConnectionBadge } from "@/components/widgets/ConnectionBadge";
import { MetricCard } from "@/components/widgets/MetricCard";
import { PageHeader } from "@/components/widgets/PageHeader";
import { ThreatFeed } from "@/components/widgets/ThreatFeed";
import { numberCompact, pct } from "@/lib/format";
import { useLiveStore } from "@/store/liveStore";

export default function OverviewPage() {
  const alerts = useLiveStore((state) => state.alerts);
  const stats = useLiveStore((state) => state.stats);
  const totalTraffic = Number(stats.total || stats.total_requests || 0);
  const normalTraffic = Number(stats.normal || stats.normal_requests || 0);
  const maliciousTraffic = Number(stats.threats || stats.threat_requests || 0);
  const incidentTraffic = Number(stats.incidents || stats.incident_traffic || alerts.length || maliciousTraffic);

  return (
    <div data-testid="soc-ready">
      <PageHeader
        kicker="Command center"
        title="SOC Overview"
        copy="Realtime streaming, cached API hydration, and operator KPIs in one screen."
        action={<ConnectionBadge />}
      />
      <div className="grid metrics">
        <MetricCard label="Total traffic" value={numberCompact(totalTraffic)} note="All observed events" icon={<Activity size={22} />} />
        <MetricCard label="Normal traffic" value={numberCompact(normalTraffic)} note="Allowed baseline events" icon={<Globe2 size={22} />} tone="green" />
        <MetricCard label="Malicious traffic" value={numberCompact(maliciousTraffic)} note={`${pct(stats.threat_percentage)} threat ratio`} icon={<ShieldAlert size={22} />} tone="red" />
        <MetricCard label="Incident traffic" value={numberCompact(incidentTraffic)} note="Active incident stream" icon={<Siren size={22} />} tone="yellow" />
      </div>
      <div className="grid two" style={{ marginTop: 14 }}>
        <section className="panel">
          <div className="panel-header">
            <h3 className="panel-title">Realtime traffic</h3>
          </div>
          <RealtimeTrafficChart alerts={alerts} stats={stats} />
        </section>
        <section className="panel">
          <div className="panel-header">
            <h3 className="panel-title">Attack source map</h3>
          </div>
          <ThreatMap alerts={alerts} />
        </section>
      </div>
      <div className="grid two" style={{ marginTop: 14 }}>
        <section className="panel">
          <div className="panel-header">
            <h3 className="panel-title">Attack types</h3>
          </div>
          <AttackTypeChart alerts={alerts} />
        </section>
        <section className="panel">
          <div className="panel-header">
            <h3 className="panel-title">Severity mix</h3>
          </div>
          <SeverityChart alerts={alerts} />
        </section>
      </div>
      <section className="panel" style={{ marginTop: 14 }}>
        <div className="panel-header">
          <h3 className="panel-title">Live threat feed</h3>
        </div>
        <ThreatFeed alerts={alerts} />
      </section>
    </div>
  );
}
