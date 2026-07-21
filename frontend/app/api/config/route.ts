import { NextResponse } from "next/server";

export const dynamic = "force-dynamic";

function websocketFromHttp(base: string): string {
  if (base.startsWith("https://")) return `wss://${base.slice("https://".length).replace(/\/$/u, "")}/ws/alerts`;
  if (base.startsWith("http://")) return `ws://${base.slice("http://".length).replace(/\/$/u, "")}/ws/alerts`;
  return base;
}

export async function GET() {
  const explicitWs = process.env.FASTAPI_WS_URL || process.env.NEXT_PUBLIC_FASTAPI_WS_URL;
  const configuredApiBase = process.env.FASTAPI_BASE_URL || process.env.NEXT_PUBLIC_FASTAPI_BASE_URL || "";
  const apiBase = configuredApiBase || "http://127.0.0.1:8000";
  const inferDefault = configuredApiBase ? "false" : "true";
  const inferFromApiBase = String(process.env.FASTAPI_WS_INFER_FROM_API_BASE || inferDefault).toLowerCase() === "true";
  const wsUrl = explicitWs || (inferFromApiBase && apiBase ? websocketFromHttp(apiBase) : "");
  return NextResponse.json({
    apiProxyBase: "/api/backend",
    wsUrl
  });
}
