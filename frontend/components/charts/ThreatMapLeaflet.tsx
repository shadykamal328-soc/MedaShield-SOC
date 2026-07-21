"use client";

import { useEffect, useRef } from "react";
import type { LayerGroup, Map as LeafletMap } from "leaflet";
import type { ThreatMapPoint } from "./ThreatMap";
import type { DashboardLocation } from "./useDashboardLocation";

const WORLD_CENTER: [number, number] = [20, 0];
const WORLD_BOUNDS: [[number, number], [number, number]] = [
  [-85, -180],
  [85, 180]
];

type LeafletModule = typeof import("leaflet");
type Coordinate = [number, number];

function severityColor(severity: string): string {
  if (/critical/i.test(severity)) return "#ef4444";
  if (/high/i.test(severity)) return "#fb923c";
  if (/medium/i.test(severity)) return "#fbbf24";
  return "#4ade80";
}

function sourceLabel(source: DashboardLocation["source"]): string {
  if (source === "browser") return "Browser geolocation";
  if (source === "ip") return "Public IP geolocation";
  return "Configured SOC fallback";
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function attackPopupHtml(point: ThreatMapPoint, destination: DashboardLocation): string {
  const rows = [
    ["Source", point.sourceIp],
    ["Severity", point.severity],
    ["Confidence", point.confidence],
    ["Status", point.status],
    ["Location", point.location],
    ["Route target", destination.label],
    ["Time", point.time]
  ];
  return `<div class="map-popup"><strong>${escapeHtml(point.attack)}</strong>${rows
    .map(([label, value]) => `<span>${escapeHtml(label)}: ${escapeHtml(value)}</span>`)
    .join("")}</div>`;
}

function targetPopupHtml(destination: DashboardLocation): string {
  const rows = [
    ["Target", destination.label],
    ["Source", sourceLabel(destination.source)],
    ["Status", destination.status],
    ...(destination.ip ? [["IP", destination.ip]] : []),
    ...(destination.accuracyMeters ? [["Accuracy", `${destination.accuracyMeters} m`]] : [])
  ];
  return `<div class="map-popup"><strong>Dashboard target location</strong>${rows
    .map(([label, value]) => `<span>${escapeHtml(label)}: ${escapeHtml(value)}</span>`)
    .join("")}</div>`;
}

function bearingDegrees(from: Coordinate, to: Coordinate): number {
  const fromLat = (from[0] * Math.PI) / 180;
  const toLat = (to[0] * Math.PI) / 180;
  const deltaLon = ((to[1] - from[1]) * Math.PI) / 180;
  const y = Math.sin(deltaLon) * Math.cos(toLat);
  const x = Math.cos(fromLat) * Math.sin(toLat) - Math.sin(fromLat) * Math.cos(toLat) * Math.cos(deltaLon);
  return (Math.atan2(y, x) * 180) / Math.PI;
}

function routeArrowPosition(from: Coordinate, to: Coordinate): Coordinate {
  const ratio = 0.82;
  return [from[0] + (to[0] - from[0]) * ratio, from[1] + (to[1] - from[1]) * ratio];
}

function routeArrowIcon(L: LeafletModule, color: string, from: Coordinate, to: Coordinate) {
  const angle = bearingDegrees(from, to) - 90;
  return L.divIcon({
    className: "attack-route-arrow",
    html: `<span data-testid="attack-route-arrow" style="--route-color: ${color}; transform: rotate(${angle.toFixed(1)}deg);"></span>`,
    iconSize: [24, 24],
    iconAnchor: [12, 12]
  });
}

function dashboardIcon(L: LeafletModule) {
  return L.divIcon({
    className: "dashboard-target-marker",
    html: '<span data-testid="dashboard-target-marker" class="dashboard-target-core"></span><span class="dashboard-target-ring"></span>',
    iconSize: [34, 34],
    iconAnchor: [17, 17]
  });
}

function renderDestination(L: LeafletModule, layer: LayerGroup, destination: DashboardLocation) {
  const target: Coordinate = [destination.lat, destination.lon];
  L.marker(target, { icon: dashboardIcon(L), keyboard: false })
    .bindTooltip(`Dashboard target | ${sourceLabel(destination.source)}`, { direction: "top", offset: [0, -14] })
    .bindPopup(targetPopupHtml(destination))
    .addTo(layer);
}

function fitRouteView(map: LeafletMap, points: ThreatMapPoint[], destination: DashboardLocation) {
  if (!points.length) {
    map.fitBounds(WORLD_BOUNDS, { padding: [0, 0] });
    return;
  }

  const target: Coordinate = [destination.lat, destination.lon];
  const bounds: Coordinate[] = [target, ...points.map((point) => [point.lat, point.lon] as Coordinate)];
  map.fitBounds(bounds, { padding: [34, 34], maxZoom: 2 });
}

function renderPoints(L: LeafletModule, map: LeafletMap, layer: LayerGroup, points: ThreatMapPoint[], destination: DashboardLocation) {
  layer.clearLayers();

  const target: Coordinate = [destination.lat, destination.lon];

  points.forEach((point) => {
    const color = severityColor(point.severity);
    const source: Coordinate = [point.lat, point.lon];

    L.polyline([source, target], {
      color,
      weight: 2,
      opacity: 0.72,
      dashArray: "7 8",
      className: "attack-route-line"
    }).addTo(layer);

    L.marker(routeArrowPosition(source, target), {
      icon: routeArrowIcon(L, color, source, target),
      interactive: false,
      keyboard: false
    }).addTo(layer);

    L.circleMarker(source, {
      radius: 8,
      color,
      fillColor: color,
      fillOpacity: 0.8,
      opacity: 0.95,
      weight: 2,
      className: "attack-source-marker"
    })
      .bindTooltip(`${point.sourceIp} | ${point.attack}`, { direction: "top", offset: [0, -8] })
      .bindPopup(attackPopupHtml(point, destination))
      .addTo(layer);
  });

  renderDestination(L, layer, destination);
  fitRouteView(map, points, destination);
}

export function ThreatMapLeaflet({ points, destination }: { points: ThreatMapPoint[]; destination: DashboardLocation }) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const mapRef = useRef<LeafletMap | null>(null);
  const layerRef = useRef<LayerGroup | null>(null);
  const leafletRef = useRef<LeafletModule | null>(null);
  const pointsRef = useRef(points);
  const destinationRef = useRef(destination);

  useEffect(() => {
    pointsRef.current = points;
    destinationRef.current = destination;
    const L = leafletRef.current;
    const map = mapRef.current;
    const layer = layerRef.current;
    if (L && map && layer) renderPoints(L, map, layer, points, destination);
  }, [destination, points]);

  useEffect(() => {
    let cancelled = false;

    async function initMap() {
      const container = containerRef.current;
      if (!container || mapRef.current) return;

      const L = (await import("leaflet")).default;
      if (cancelled || !containerRef.current) return;

      const liveContainer = containerRef.current;
      if ((liveContainer as unknown as { _leaflet_id?: number })._leaflet_id) {
        delete (liveContainer as unknown as { _leaflet_id?: number })._leaflet_id;
        liveContainer.replaceChildren();
      }

      const map = L.map(liveContainer, {
        center: WORLD_CENTER,
        zoom: 2,
        minZoom: 1,
        maxZoom: 8,
        scrollWheelZoom: false,
        worldCopyJump: true
      });

      L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
        attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
      }).addTo(map);

      const layer = L.layerGroup().addTo(map);
      leafletRef.current = L;
      mapRef.current = map;
      layerRef.current = layer;
      renderPoints(L, map, layer, pointsRef.current, destinationRef.current);
    }

    void initMap();

    return () => {
      cancelled = true;
      layerRef.current?.clearLayers();
      mapRef.current?.remove();
      mapRef.current = null;
      layerRef.current = null;
    };
  }, []);

  return <div ref={containerRef} className="leaflet-threat-map" data-testid="leaflet-threat-map" aria-label="Live global attack route map" />;
}
