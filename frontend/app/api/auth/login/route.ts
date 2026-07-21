import { NextResponse } from "next/server";
import { authenticate, createSessionToken } from "@/lib/auth";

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
  let body: { username?: string; password?: string };
  try {
    body = (await request.json()) as { username?: string; password?: string };
  } catch {
    return NextResponse.json({ error: "Malformed login payload" }, { status: 400 });
  }

  const user = authenticate(String(body.username || ""), String(body.password || ""));
  if (!user) {
    return NextResponse.json({ error: "Invalid credentials" }, { status: 401 });
  }

  const token = await createSessionToken(user);
  const response = NextResponse.json({ user });
  response.cookies.set("sentra_session", token, {
    httpOnly: true,
    sameSite: "lax",
    secure: shouldUseSecureCookie(request),
    path: "/",
    maxAge: 60 * 60 * 8
  });
  return response;
}
