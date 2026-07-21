import { NextRequest, NextResponse } from "next/server";

export const dynamic = "force-dynamic";

const DEFAULT_LOCAL_BACKEND = "http://127.0.0.1:8000";

function backendBase(): string {
  return process.env.FASTAPI_BASE_URL || process.env.NEXT_PUBLIC_FASTAPI_BASE_URL || DEFAULT_LOCAL_BACKEND;
}

function targetUrl(request: NextRequest, pathParts: string[]): string {
  const backend = backendBase();
  const target = new URL(pathParts.join("/"), `${backend.replace(/\/$/u, "")}/`);
  request.nextUrl.searchParams.forEach((value, key) => {
    target.searchParams.append(key, value);
  });
  return target.toString();
}

type RouteContext = { params: Promise<{ path: string[] }> };

async function proxy(request: NextRequest, context: RouteContext) {
  const params = await context.params;
  let url: string;
  try {
    url = targetUrl(request, params.path || []);
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "Backend is not configured" }, { status: 503 });
  }
  const headers = new Headers(request.headers);
  headers.delete("host");
  headers.delete("connection");

  let response: Response;
  try {
    response = await fetch(url, {
      method: request.method,
      headers,
      body: request.method === "GET" || request.method === "HEAD" ? undefined : await request.arrayBuffer(),
      cache: "no-store"
    });
  } catch (error) {
    return NextResponse.json(
      {
        error: "FastAPI backend is unavailable",
        target: url,
        detail: error instanceof Error ? error.message : String(error)
      },
      { status: 503 }
    );
  }

  const passthrough = new Headers(response.headers);
  passthrough.delete("content-encoding");
  passthrough.delete("content-length");
  return new NextResponse(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: passthrough
  });
}

export async function GET(request: NextRequest, context: RouteContext) {
  return proxy(request, context);
}

export async function POST(request: NextRequest, context: RouteContext) {
  return proxy(request, context);
}
