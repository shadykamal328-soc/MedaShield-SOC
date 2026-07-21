"use client";

import { BarChart3, Globe2, ShieldAlert } from "lucide-react";
import { AttackTypeChart } from "@/components/charts/AttackTypeChart";
import { SeverityChart } from "@/components/charts/SeverityChart";
import { TimelineChart } from "@/components/charts/TimelineChart";
import { DataTable } from "@/components/tables/DataTable";
import { MetricCard } from "@/components/widgets/MetricCard";
import { PageHeader } from "@/components/widgets/PageHeader";
import { attackType, numberCompact, recordTime, sourceIp } from "@/lib/format";
import { useLiveStore } from "@/store/liveStore";
import type { AlertRecord } from "@/types/soc";

function topSources(alerts: AlertRecord[]) {
  const counts = new Map<string, { ip: string; count: number; latest: string }>();
  alerts.forEach((alert) => {
    const ip = sourceIp(alert);
    const item = counts.get(ip) || { ip, count: 0, latest: "" };
    item.count += 1;
    item.latest = recordTime(alert) || item.latest;
    counts.set(ip, item);
  });
  return [...counts.values()].sort((a, b) => b.count - a.count).slice(0, 12);
}

export default function AnalyticsPage() {
  const alerts = useLiveStore((state) => state.alerts);
  const stats = useLiveStore((state) => state.stats);
  const highRisk = alerts.filter((alert) => /critical|high/i.test(String(alert.severity || ""))).length;

  return (
    <div data-testid="analytics-ready">
      <PageHeader kicker="Analysis" title="Threat Analytics" copy="Aggregated timelines, attack categories, and top source intelligence." />
      <div className="grid three">
        <MetricCard label="Analyzed alerts" value={numberCompact(alerts.length)} note="Hydrated plus live records" icon={<BarChart3 size={22} />} />
        <MetricCard label="High risk" value={numberCompact(highRisk)} note="Critical and high severity" icon={<ShieldAlert size={22} />} tone="red" />
        <MetricCard label="Normal traffic" value={numberCompact(stats.normal)} note="Backend event classifier" icon={<Globe2 size={22} />} tone="green" />
      </div>
      <div className="grid two" style={{ marginTop: 14 }}>
        <section className="panel">
          <h3 className="panel-title">Timeline analytics</h3>
          <TimelineChart alerts={alerts} />
        </section>
        <section className="panel">
          <h3 className="panel-title">Attack distribution</h3>
          <AttackTypeChart alerts={alerts} />
        </section>
      </div>
      <div className="grid two" style={{ marginTop: 14 }}>
        <section className="panel">
          <h3 className="panel-title">Confidence by severity</h3>
          <SeverityChart alerts={alerts} />
        </section>
        <section className="panel">
          <h3 className="panel-title">Top source IPs</h3>
          <DataTable
            rows={topSources(alerts)}
            emptyLabel="No source intelligence available."
            columns={[
              { key: "ip", label: "Source IP", render: (row) => row.ip },
              { key: "count", label: "Alerts", render: (row) => row.count },
              {
                key: "latest",
                label: "Dominant Type",
                render: (row) => attackType(alerts.find((alert) => sourceIp(alert) === row.ip) || {})
              }
            ]}
          />
        </section>
      </div>
    </div>
  );
}
