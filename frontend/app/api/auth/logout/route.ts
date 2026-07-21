import { NextResponse } from "next/server";

export const runtime = "edge";

function shouldUseSecureCookie(request: Request): boolean {
  const override = process.env.SENTRAIQ_COOKIE_SECURE?.trim().toLowerCase();
  if (override) return ["1", "true", "yes", "on"].includes(override);

  const forwardedProto = request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase();
  if (forwardedProto) return forwardedProto === "https";

  try {
    return new URL(request.url).protocol === "https:";
  } catch {
    return false;
  }
}

export async function POST(request: Request) {
  const response = NextResponse.json({ ok: true });
  response.cookies.set("sentra_session", "", {
    httpOnly: true,
    sameSite: "lax",
    secure: shouldUseSecureCookie(request),
    path: "/",
    maxAge: 0
  });
  return response;
}
