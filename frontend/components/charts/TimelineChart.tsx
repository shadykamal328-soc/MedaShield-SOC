"use client";

import { Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis, CartesianGrid } from "recharts";
import type { AlertRecord } from "@/types/soc";
import { recordTimeValue, timeToMs } from "@/lib/format";

function bucket(alerts: AlertRecord[]) {
  const counts = new Map<string, number>();
  alerts.forEach((alert) => {
    const raw = recordTimeValue(alert);
    const ms = raw ? timeToMs(raw) : null;
    const date = ms === null ? null : new Date(ms);
    if (!date || Number.isNaN(date.getTime())) return;
    const key = `${date.getHours().toString().padStart(2, "0")}:${Math.floor(date.getMinutes() / 10) * 10}`.padEnd(5, "0");
    counts.set(key, (counts.get(key) || 0) + 1);
  });
  return [...counts.entries()].slice(-18).map(([time, value]) => ({ time, value }));
}

export function TimelineChart({ alerts }: { alerts: AlertRecord[] }) {
  return (
    <ResponsiveContainer width="100%" height={260}>
      <LineChart data={bucket(alerts)} margin={{ left: -18, right: 14, top: 8, bottom: 6 }}>
        <CartesianGrid stroke="rgba(255,255,255,0.08)" vertical={false} />
        <XAxis dataKey="time" tick={{ fill: "#9dafbf", fontSize: 11 }} />
        <YAxis tick={{ fill: "#9dafbf", fontSize: 11 }} />
        <Tooltip contentStyle={{ background: "#0d1822", border: "1px solid #263848", color: "#f3f7fb" }} />
        <Line type="monotone" dataKey="value" stroke="#60a5fa" strokeWidth={2} dot={false} />
      </LineChart>
    </ResponsiveContainer>
  );
}
