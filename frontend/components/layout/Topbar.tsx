"use client";

import { useEffect, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import { LogOut, RefreshCw, Search, Volume2, VolumeX } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { GlobalSearch } from "@/components/layout/GlobalSearch";
import { isAttackSoundEnabled, playAttackTone, setAttackSoundEnabled } from "@/lib/attackSound";

const titles: Record<string, { title: string; subtitle: string }> = {
  "/dashboard/overview": { title: "SOC Overview", subtitle: "Live threat posture, AI confidence, and realtime feed" },
  "/dashboard/network": { title: "Network", subtitle: "Infrastructure health, broker status, and telemetry queues" },
  "/dashboard/network-devices": { title: "Live Network Devices", subtitle: "SNMP device health and monitored inventory" },
  "/dashboard/alerts": { title: "Live Alerts", subtitle: "Virtualized incident stream with operator filtering" },
  "/dashboard/analytics": { title: "Analytics", subtitle: "Attack distribution, timelines, and source intelligence" },
  "/dashboard/data": { title: "Data Explorer", subtitle: "Unified historical alerts and operational logs" },
  "/dashboard/blocked": { title: "Blocked IPs", subtitle: "Blocked source monitoring and response evidence" },
  "/dashboard/reports": { title: "Reports", subtitle: "Generated PDF reports with cached listing" },
  "/dashboard/auth-events": { title: "Authentication Events", subtitle: "Login success and failure audit trail" },
  "/dashboard/splunk": { title: "Splunk Detection", subtitle: "Splunk-driven brute force and privilege detections" },
  "/dashboard/health": { title: "Health", subtitle: "Backend, WebSocket, and queue diagnostics" },
  "/dashboard/settings": { title: "Settings", subtitle: "Operator preferences and platform controls" },
  "/dashboard/profile": { title: "Profile", subtitle: "Current account, role, and access scope" }
};

export function Topbar() {
  const pathname = usePathname();
  const router = useRouter();
  const queryClient = useQueryClient();
  const meta = titles[pathname] || titles["/dashboard/overview"];
  const [searchOpen, setSearchOpen] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [soundEnabled, setSoundEnabled] = useState(false);

  useEffect(() => {
    setSoundEnabled(isAttackSoundEnabled());
  }, []);

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setSearchOpen((open) => !open);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  async function logout() {
    await fetch("/api/auth/logout", { method: "POST" });
    router.push("/login");
  }

  async function refreshData() {
    setRefreshing(true);
    await queryClient.invalidateQueries();
    window.setTimeout(() => setRefreshing(false), 600);
  }

  function toggleSound() {
    const next = !soundEnabled;
    setSoundEnabled(next);
    setAttackSoundEnabled(next);
    if (next) playAttackTone();
  }

  return (
    <>
      <header className="topbar">
        <div>
          <h1>{meta.title}</h1>
          <div className="topbar-meta">{meta.subtitle}</div>
        </div>
        <div className="topbar-actions">
          <button className="icon-button" title="Global search (Ctrl+K)" aria-label="Global search" onClick={() => setSearchOpen(true)}>
            <Search size={18} />
          </button>
          <button
            className={`icon-button ${soundEnabled ? "sound-enabled" : ""}`}
            title={soundEnabled ? "Disable attack sound" : "Enable attack sound"}
            aria-label={soundEnabled ? "Disable attack sound" : "Enable attack sound"}
            aria-pressed={soundEnabled}
            onClick={toggleSound}
          >
            {soundEnabled ? <Volume2 size={18} /> : <VolumeX size={18} />}
          </button>
          <button className="icon-button" title="Refresh data" aria-label="Refresh data" onClick={refreshData}>
            <RefreshCw className={refreshing ? "spin-once" : ""} size={18} />
          </button>
          <button className="command-button" onClick={logout}>
            <LogOut size={17} />
            Logout
          </button>
        </div>
      </header>
      <GlobalSearch open={searchOpen} onClose={() => setSearchOpen(false)} />
    </>
  );
}
