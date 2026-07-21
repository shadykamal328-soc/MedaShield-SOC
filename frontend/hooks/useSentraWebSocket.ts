"use client";

import { useEffect, useRef } from "react";
import { useLiveStore } from "@/store/liveStore";
import { playAttackTone, shouldPlayAttackSound } from "@/lib/attackSound";

let socket: WebSocket | null = null;
let ownerCount = 0;

async function configuredWsUrl(): Promise<string> {
  try {
    const response = await fetch("/api/config", { cache: "no-store" });
    if (response.ok) {
      const payload = (await response.json()) as { wsUrl?: string };
      if (payload.wsUrl) return payload.wsUrl;
    }
  } catch {
    // Fall through to same-origin reverse-proxy convention.
  }
  if (typeof window === "undefined") return "ws://127.0.0.1/ws/alerts";
  const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${protocol}//${window.location.host}/ws/alerts`;
}

async function wsToken(): Promise<string> {
  try {
    const response = await fetch("/api/auth/ws-token", { cache: "no-store" });
    if (!response.ok) return "";
    const payload = (await response.json()) as { token?: string };
    return payload.token || "";
  } catch {
    return "";
  }
}

async function withSession(url: string, sessionId: string, attempt: number): Promise<string> {
  const next = new URL(url, window.location.origin);
  next.searchParams.set("dash_session", sessionId);
  next.searchParams.set("client", "next-clone");
  next.searchParams.set("attempt", String(attempt));
  const token = await wsToken();
  if (token) next.searchParams.set("token", token);
  return next.toString();
}

export function useSentraWebSocket() {
  const setConnectionStatus = useLiveStore((state) => state.setConnectionStatus);
  const applyWsPayload = useLiveStore((state) => state.applyWsPayload);
  const noteReconnect = useLiveStore((state) => state.noteReconnect);
  const attemptRef = useRef(0);
  const sessionRef = useRef(`next-${Math.random().toString(36).slice(2)}-${Date.now()}`);
  const reconnectTimerRef = useRef<number | null>(null);

  useEffect(() => {
    ownerCount += 1;
    let active = true;

    const clearReconnect = () => {
      if (reconnectTimerRef.current) {
        window.clearTimeout(reconnectTimerRef.current);
        reconnectTimerRef.current = null;
      }
    };

    const connect = async () => {
      if (!active) return;
      if (socket && (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)) return;

      setConnectionStatus("connecting");
      const url = await withSession(await configuredWsUrl(), sessionRef.current, attemptRef.current);
      socket = new WebSocket(url);

      socket.onopen = () => {
        attemptRef.current = 0;
        setConnectionStatus("open");
      };

      socket.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data) as Record<string, unknown>;
          applyWsPayload(payload);
          if (shouldPlayAttackSound(payload)) playAttackTone();
        } catch {
          setConnectionStatus("degraded");
        }
      };

      socket.onerror = () => {
        setConnectionStatus("degraded");
      };

      socket.onclose = () => {
        socket = null;
        if (!active) {
          setConnectionStatus("closed");
          return;
        }
        setConnectionStatus("closed");
        attemptRef.current += 1;
        noteReconnect();
        const delay = Math.min(15000, 500 * 2 ** Math.min(attemptRef.current, 5));
        reconnectTimerRef.current = window.setTimeout(connect, delay);
      };
    };

    connect();

    return () => {
      ownerCount -= 1;
      active = false;
      clearReconnect();
      if (ownerCount <= 0 && socket) {
        socket.close();
        socket = null;
      }
    };
  }, [applyWsPayload, noteReconnect, setConnectionStatus]);
}
