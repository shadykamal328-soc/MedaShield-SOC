"use client";

import { useEffect, useRef, useState } from "react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { AlertRecord, StatsPayload } from "@/types/soc";

type TrafficPoint = {
  time: string;
  normal: number;
  attack: number;
};

type CounterSnapshot = {
  normal: number;
  attack: number;
};

function counterValue(stats: StatsPayload, ...keys: string[]): number {
  for (const key of keys) {
    const value = Number(stats[key] || 0);
    if (Number.isFinite(value) && value > 0) return value;
  }
  return 0;
}

function currentCounters(stats: StatsPayload, alerts: AlertRecord[]): CounterSnapshot {
  return {
    normal: counterValue(stats, "normal", "normal_requests", "normal_traffic"),
    attack: counterValue(stats, "threats", "threat_requests", "malicious", "malicious_traffic") || alerts.length
  };
}

function nowLabel(): string {
  return new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function RealtimeTrafficChart({ alerts, stats }: { alerts: AlertRecord[]; stats: StatsPayload }) {
  const [points, setPoints] = useState<TrafficPoint[]>([]);
  const previous = useRef<CounterSnapshot | null>(null);

  useEffect(() => {
    const next = currentCounters(stats, alerts);
    const last = previous.current;
    previous.current = next;

    if (!last) {
      setPoints([{ time: nowLabel(), normal: 0, attack: 0 }]);
      return;
    }

    const firstHydration = last.normal === 0 && last.attack === 0 && next.normal + next.attack > 25;
    const normalDelta = firstHydration ? 0 : Math.max(0, next.normal - last.normal);
    const attackDelta = firstHydration ? 0 : Math.max(0, next.attack - last.attack);

    setPoints((existing) =>
      [...existing, { time: nowLabel(), normal: normalDelta, attack: attackDelta }].slice(-36)
    );
  }, [alerts, stats]);

  return (
    <ResponsiveContainer width="100%" height={260}>
      <AreaChart data={points} margin={{ left: -18, right: 14, top: 8, bottom: 6 }}>
        <defs>
          <linearGradient id="normalTrafficWave" x1="0" x2="0" y1="0" y2="1">
            <stop offset="0%" stopColor="#4ade80" stopOpacity={0.45} />
            <stop offset="100%" stopColor="#4ade80" stopOpacity={0.03} />
          </linearGradient>
          <linearGradient id="attackTrafficWave" x1="0" x2="0" y1="0" y2="1">
            <stop offset="0%" stopColor="#f87171" stopOpacity={0.45} />
            <stop offset="100%" stopColor="#f87171" stopOpacity={0.03} />
          </linearGradient>
        </defs>
        <CartesianGrid stroke="rgba(255,255,255,0.08)" vertical={false} />
        <XAxis dataKey="time" tick={{ fill: "#9dafbf", fontSize: 11 }} minTickGap={18} />
        <YAxis allowDecimals={false} tick={{ fill: "#9dafbf", fontSize: 11 }} />
        <Tooltip contentStyle={{ background: "#0d1822", border: "1px solid #263848", color: "#f3f7fb" }} />
        <Area
          type="monotone"
          dataKey="normal"
          name="Normal traffic"
          stroke="#4ade80"
          strokeWidth={2.4}
          fill="url(#normalTrafficWave)"
          dot={false}
          activeDot={{ r: 4 }}
          isAnimationActive={false}
        />
        <Area
          type="monotone"
          dataKey="attack"
          name="Attack traffic"
          stroke="#f87171"
          strokeWidth={2.4}
          fill="url(#attackTrafficWave)"
          dot={false}
          activeDot={{ r: 4 }}
          isAnimationActive={false}
        />
      </AreaChart>
    </ResponsiveContainer>
  );
}
