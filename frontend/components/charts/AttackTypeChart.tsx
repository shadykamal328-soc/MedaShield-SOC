"use client";

import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { AlertRecord } from "@/types/soc";
import { attackType } from "@/lib/format";

function data(alerts: AlertRecord[]) {
  const counts = new Map<string, number>();
  alerts.forEach((alert) => {
    const key = attackType(alert);
    counts.set(key, (counts.get(key) || 0) + 1);
  });
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([name, value]) => ({ name, value }));
}

export function AttackTypeChart({ alerts }: { alerts: AlertRecord[] }) {
  return (
    <ResponsiveContainer width="100%" height={260}>
      <BarChart data={data(alerts)} margin={{ left: -18, right: 8, top: 8, bottom: 20 }}>
        <CartesianGrid stroke="rgba(255,255,255,0.08)" vertical={false} />
        <XAxis dataKey="name" tick={{ fill: "#9dafbf", fontSize: 11 }} interval={0} angle={-18} textAnchor="end" height={56} />
        <YAxis tick={{ fill: "#9dafbf", fontSize: 11 }} />
        <Tooltip contentStyle={{ background: "#0d1822", border: "1px solid #263848", color: "#f3f7fb" }} />
        <Bar dataKey="value" fill="#32d9c4" radius={[4, 4, 0, 0]} />
      </BarChart>
    </ResponsiveContainer>
  );
}
