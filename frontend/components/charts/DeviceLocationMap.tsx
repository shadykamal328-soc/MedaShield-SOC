"use client";

import { useMemo } from "react";
import { useDashboardLocation, type DashboardLocation } from "./useDashboardLocation";

function mapUrl(location: DashboardLocation): string {
  const delta = 2.2;
  const left = location.lon - delta;
  const right = location.lon + delta;
  const bottom = location.lat - delta;
  const top = location.lat + delta;
  const params = new URLSearchParams({
    bbox: `${left.toFixed(4)},${bottom.toFixed(4)},${right.toFixed(4)},${top.toFixed(4)}`,
    layer: "mapnik",
    marker: `${location.lat.toFixed(4)},${location.lon.toFixed(4)}`
  });
  return `https://www.openstreetmap.org/export/embed.html?${params.toString()}`;
}

export function DeviceLocationMap() {
  const location = useDashboardLocation();
  const src = useMemo(() => mapUrl(location), [location]);

  return (
    <div className="device-location-map" data-testid="device-location-map">
      <div className="device-location-meta">
        <div>
          <div className="map-kicker">Dashboard Device</div>
          <strong>{location.label}</strong>
        </div>
        <span>{location.ip || location.source}</span>
      </div>
      <iframe title="Dashboard device IP location" src={src} loading="lazy" referrerPolicy="no-referrer" />
    </div>
  );
}
