"use client";

import { useEffect, useState } from "react";

export type DashboardLocationSource = "browser" | "ip" | "fallback";
export type DashboardLocationStatus = "resolving" | "resolved" | "fallback";

export type DashboardLocation = {
  label: string;
  lat: number;
  lon: number;
  source: DashboardLocationSource;
  status: DashboardLocationStatus;
  ip?: string;
  accuracyMeters?: number;
};

export const FALLBACK_DASHBOARD_LOCATION: DashboardLocation = {
  label: "Configured hospital SOC location",
  lat: 31.1107,
  lon: 30.9388,
  source: "fallback",
  status: "fallback"
};

const resolvingLocation: DashboardLocation = {
  ...FALLBACK_DASHBOARD_LOCATION,
  label: "Resolving dashboard location",
  status: "resolving"
};

function readString(payload: Record<string, unknown>, key: string): string {
  const value = payload[key];
  return typeof value === "string" ? value.trim() : "";
}

function readNumber(payload: Record<string, unknown>, key: string): number {
  const value = payload[key];
  if (typeof value === "number") return value;
  if (typeof value === "string") return Number(value);
  return Number.NaN;
}

function firstFinite(...values: number[]): number {
  return values.find(Number.isFinite) ?? Number.NaN;
}

function validCoordinate(lat: number, lon: number): boolean {
  return Number.isFinite(lat) && Number.isFinite(lon) && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180;
}

function locationLabel(payload: Record<string, unknown>): string {
  const city = readString(payload, "city");
  const country = readString(payload, "country_name") || readString(payload, "country");
  if (city && country) return `${city}, ${country}`;
  return city || country || "Dashboard IP location";
}

function browserLocation(): Promise<DashboardLocation> {
  return new Promise((resolve, reject) => {
    if (typeof navigator === "undefined" || !navigator.geolocation) {
      reject(new Error("Browser geolocation is unavailable."));
      return;
    }

    navigator.geolocation.getCurrentPosition(
      (position) => {
        const { latitude, longitude, accuracy } = position.coords;
        if (!validCoordinate(latitude, longitude)) {
          reject(new Error("Browser geolocation returned invalid coordinates."));
          return;
        }
        resolve({
          label: "Dashboard browser location",
          lat: latitude,
          lon: longitude,
          source: "browser",
          status: "resolved",
          accuracyMeters: Number.isFinite(accuracy) ? Math.round(accuracy) : undefined
        });
      },
      (error) => reject(error),
      { enableHighAccuracy: true, timeout: 8000, maximumAge: 60000 }
    );
  });
}

async function ipLocation(signal: AbortSignal): Promise<DashboardLocation | null> {
  const providers = ["https://ipapi.co/json/", "https://ipwho.is/"];

  for (const provider of providers) {
    try {
      const response = await fetch(provider, { signal, cache: "no-store" });
      if (!response.ok) continue;
      const payload = (await response.json()) as Record<string, unknown>;
      const lat = firstFinite(readNumber(payload, "latitude"), readNumber(payload, "lat"));
      const lon = firstFinite(readNumber(payload, "longitude"), readNumber(payload, "lon"));
      if (!validCoordinate(lat, lon)) continue;

      return {
        ip: readString(payload, "ip") || "Unknown IP",
        label: locationLabel(payload),
        lat,
        lon,
        source: "ip",
        status: "resolved"
      };
    } catch {
      if (signal.aborted) throw new DOMException("Aborted", "AbortError");
    }
  }

  return null;
}

export async function resolveDashboardLocation(signal: AbortSignal): Promise<DashboardLocation> {
  try {
    const location = await browserLocation();
    if (!signal.aborted) return location;
  } catch {
    // Browser permission can be denied; IP lookup keeps the map usable.
  }

  const fromIp = await ipLocation(signal);
  if (fromIp) return fromIp;

  return FALLBACK_DASHBOARD_LOCATION;
}

export function useDashboardLocation(): DashboardLocation {
  const [location, setLocation] = useState<DashboardLocation>(resolvingLocation);

  useEffect(() => {
    let active = true;
    const controller = new AbortController();

    resolveDashboardLocation(controller.signal)
      .then((nextLocation) => {
        if (active) setLocation(nextLocation);
      })
      .catch(() => {
        if (active) setLocation(FALLBACK_DASHBOARD_LOCATION);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, []);

  return location;
}
