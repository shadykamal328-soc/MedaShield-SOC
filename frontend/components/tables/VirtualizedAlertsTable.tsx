"use client";

import { FixedSizeList, ListChildComponentProps } from "react-window";
import type { AlertRecord } from "@/types/soc";
import { attackType, displayTime, sourceIp } from "@/lib/format";
import { SeverityBadge } from "@/components/widgets/SeverityBadge";
import { EmptyState } from "@/components/widgets/EmptyState";

function Row({ data, index, style }: ListChildComponentProps<AlertRecord[]>) {
  const alert = data[index];
  return (
    <div className="virtual-row" style={style}>
      <div className="virtual-cell">{displayTime(alert)}</div>
      <div className="virtual-cell">{sourceIp(alert)}</div>
      <div className="virtual-cell">{attackType(alert)}</div>
      <div className="virtual-cell">{String(alert.dest_ip || "Unknown")}</div>
      <div className="virtual-cell">
        <SeverityBadge severity={String(alert.severity || "Low")} />
      </div>
      <div className="virtual-cell">{String(alert.status || "Detected")}</div>
    </div>
  );
}

export function VirtualizedAlertsTable({ alerts, height = 520 }: { alerts: AlertRecord[]; height?: number }) {
  if (!alerts.length) return <EmptyState label="No alerts match the selected filters." />;
  return (
    <div className="table-shell" data-testid="alerts-table">
      <div className="virtual-row" style={{ height: 40, minHeight: 40, color: "var(--muted)", background: "var(--panel-2)" }}>
        <div className="virtual-cell">Time</div>
        <div className="virtual-cell">Source</div>
        <div className="virtual-cell">Attack</div>
        <div className="virtual-cell">Destination</div>
        <div className="virtual-cell">Severity</div>
        <div className="virtual-cell">Status</div>
      </div>
      <FixedSizeList height={height} width="100%" itemCount={alerts.length} itemSize={46} itemData={alerts}>
        {Row}
      </FixedSizeList>
    </div>
  );
}
