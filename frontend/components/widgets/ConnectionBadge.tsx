"use client";

import { Wifi } from "lucide-react";
import { useLiveStore } from "@/store/liveStore";

export function ConnectionBadge() {
  const status = useLiveStore((state) => state.connectionStatus);
  return (
    <span className={`status-pill ${status}`}>
      <Wifi size={13} />
      {status}
    </span>
  );
}
