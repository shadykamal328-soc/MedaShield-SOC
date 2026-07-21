import type { AlertRecord } from "@/types/soc";
import { attackType, displayTime, sourceIp, uniqueRecords } from "@/lib/format";
import { ThreatMapLeaflet } from "./ThreatMapLeaflet";
import { useDashboardLocation } from "./useDashboardLocation";

export type ThreatMapPoint = {
  id: string;
  lat: number;
  lon: number;
  severity: string;
  sourceIp: string;
  attack: string;
  status: string;
  confidence: string;
  time: string;
  location: string;
};

const LAT_FIELDS = ["latitude", "lat", "source_latitude", "source_lat", "src_latitude", "src_lat", "geo_lat", "geoip_latitude"];
const LON_FIELDS = ["longitude", "lon", "lng", "source_longitude", "source_lon", "src_longitude", "src_lon", "src_lng", "geo_lon", "geoip_longitude"];

function readNested(record: Record<string, unknown>, path: string[]): unknown {
  return path.reduce<unknown>((value, key) => {
    if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
    return (value as Record<string, unknown>)[key];
  }, record);
}

function readFirstNumber(record: Record<string, unknown>, fields: string[]): number | null {
  for (const field of fields) {
    const value = field.includes(".") ? readNested(record, field.split(".")) : record[field];
    const numeric = Number(value);
    if (Number.isFinite(numeric)) return numeric;
  }
  return null;
}

function validCoordinate(lat: number | null, lon: number | null): lat is number {
  return lat !== null && lon !== null && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180;
}

function confidence(alert: AlertRecord): string {
  const raw = alert.confidence_score ?? alert.confidence ?? alert.probability;
  if (raw === null || raw === undefined) return "Unknown";
  const numeric = Number(raw);
  if (!Number.isFinite(numeric)) return String(raw);
  const percentage = numeric <= 1 ? numeric * 100 : numeric;
  return `${percentage.toFixed(1)}%`;
}

function locationLabel(alert: AlertRecord): string {
  const city = String(alert.city || alert.source_city || alert.geo_city || "").trim();
  const country = String(alert.country || alert.source_country || alert.geo_country || alert.country_name || "").trim();
  return [city, country].filter(Boolean).join(", ") || "Resolved coordinates";
}

function pointForAlert(alert: AlertRecord, index: number): ThreatMapPoint | null {
  const lat = readFirstNumber(alert, LAT_FIELDS);
  const lon = readFirstNumber(alert, LON_FIELDS);
  if (!validCoordinate(lat, lon)) return null;
  const ip = sourceIp(alert);
  return {
    id: String(alert.alert_id || alert.id || `${ip}-${lat}-${lon}-${index}`),
    lat,
    lon: lon as number,
    severity: String(alert.severity || "Low"),
    sourceIp: ip,
    attack: attackType(alert),
    status: String(alert.status || "Detected"),
    confidence: confidence(alert),
    time: displayTime(alert),
    location: locationLabel(alert)
  };
}

export function ThreatMap({ alerts }: { alerts: AlertRecord[] }) {
  const records = uniqueRecords(alerts).slice(0, 180);
  const mapped = records.map((alert, index) => ({ alert, point: pointForAlert(alert, index) }));
  const points = mapped.map(({ point }) => point).filter((point): point is ThreatMapPoint => Boolean(point));
  const unknown = mapped.filter(({ point }) => !point).map(({ alert }) => alert).slice(0, 6);
  const dashboardLocation = useDashboardLocation();
  const unresolvedCount = Math.max(0, records.length - points.length);
  const targetLabel =
    dashboardLocation.status === "resolving" ? "resolving dashboard location" : `${dashboardLocation.label} (${dashboardLocation.source})`;

  return (
    <div className="threat-map" data-testid="threat-map">
      <ThreatMapLeaflet points={points} destination={dashboardLocation} />
      <div className="map-legend">
        <span>{points.length} geolocated attack sources</span>
        <span>{points.length} active route arrows</span>
        <span>{unresolvedCount} unknown source locations</span>
        <span data-testid="dashboard-location-source">Target: {targetLabel}</span>
      </div>
      {unknown.length ? (
        <div className="unknown-geo-list" aria-label="Attacks without source coordinates">
          <div className="unknown-geo-title">Unknown source location</div>
          {unknown.map((alert, index) => (
            <div className="unknown-geo-row" key={String(alert.alert_id || alert.id || `${sourceIp(alert)}-${index}`)}>
              <span>{sourceIp(alert)}</span>
              <strong>{attackType(alert)}</strong>
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}
