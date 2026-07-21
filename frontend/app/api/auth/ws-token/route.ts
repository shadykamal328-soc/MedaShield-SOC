import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import { createSessionToken, verifySessionToken } from "@/lib/auth";

export const runtime = "edge";

export async function GET() {
  const cookieStore = await cookies();
  const user = await verifySessionToken(cookieStore.get("sentra_session")?.value);
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  return NextResponse.json({
    token: await createSessionToken(user)
  });
}
