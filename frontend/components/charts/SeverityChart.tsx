"use client";

import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import type { AlertRecord } from "@/types/soc";

const colors: Record<string, string> = {
  Critical: "#b91c1c",
  High: "#fb923c",
  Medium: "#fbbf24",
  Low: "#4ade80"
};

function label(severity: unknown): string {
  const raw = String(severity || "Low");
  if (/critical/i.test(raw)) return "Critical";
  if (/high/i.test(raw)) return "High";
  if (/medium/i.test(raw)) return "Medium";
  return "Low";
}

export function SeverityChart({ alerts }: { alerts: AlertRecord[] }) {
  const counts = new Map<string, number>();
  alerts.forEach((alert) => counts.set(label(alert.severity), (counts.get(label(alert.severity)) || 0) + 1));
  const data = [...counts.entries()].map(([name, value]) => ({ name, value }));

  return (
    <ResponsiveContainer width="100%" height={260}>
      <PieChart>
        <Pie data={data} dataKey="value" nameKey="name" innerRadius={58} outerRadius={92} paddingAngle={2}>
          {data.map((entry) => (
            <Cell key={entry.name} fill={colors[entry.name]} />
          ))}
        </Pie>
        <Tooltip
          contentStyle={{ backgroundColor: "#1f2937", borderColor: "#374151" }}
          itemStyle={{ color: "#ffffff" }}
          labelStyle={{ color: "#9ca3af" }}
        />
      </PieChart>
    </ResponsiveContainer>
  );
}
