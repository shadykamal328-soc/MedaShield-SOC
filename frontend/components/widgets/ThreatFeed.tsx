import type { AlertRecord } from "@/types/soc";
import { attackType, displayTime, sourceIp } from "@/lib/format";
import { SeverityBadge } from "@/components/widgets/SeverityBadge";
import { EmptyState } from "@/components/widgets/EmptyState";

export function ThreatFeed({ alerts }: { alerts: AlertRecord[] }) {
  if (!alerts.length) return <EmptyState label="No live alerts have arrived yet." />;
  return (
    <div className="threat-feed" data-testid="threat-feed">
      {alerts.slice(0, 8).map((alert, index) => (
        <article className="feed-item" key={`${alert.alert_id || alert.id || index}`}>
          <div className="feed-title">
            <span>{attackType(alert)}</span>
            <SeverityBadge severity={String(alert.severity || "Low")} />
          </div>
          <div className="feed-meta">
            {sourceIp(alert)} to {String(alert.dest_ip || "Unknown")} | {displayTime(alert)}
          </div>
        </article>
      ))}
    </div>
  );
}
