"use client";

import { useLiveStore } from "@/store/liveStore";
import { numberCompact } from "@/lib/format";

export function StatusBar() {
  const connectionStatus = useLiveStore((state) => state.connectionStatus);
  const wsLatencyMs = useLiveStore((state) => state.wsLatencyMs);
  const reconnects = useLiveStore((state) => state.reconnects);
  const lastMessageAt = useLiveStore((state) => state.lastMessageAt);
  const stats = useLiveStore((state) => state.stats);

  return (
    <footer className="statusbar">
      <div className="statusbar-item">
        WebSocket
        <strong>{connectionStatus}</strong>
      </div>
      <div className="statusbar-item">
        WS latency
        <strong>{wsLatencyMs === null ? "Waiting" : `${Math.round(wsLatencyMs)} ms`}</strong>
      </div>
      <div className="statusbar-item">
        Reconnects
        <strong>{reconnects}</strong>
      </div>
      <div className="statusbar-item">
        Last event
        <strong>{lastMessageAt ? new Date(lastMessageAt).toLocaleTimeString() : "No message"}</strong>
      </div>
      <div className="statusbar-item">
        Events
        <strong>{numberCompact(stats.total)}</strong>
      </div>
    </footer>
  );
}
