import { NextRequest, NextResponse } from "next/server";
import { canAccessPath, verifySessionToken } from "@/lib/auth";

export async function proxy(request: NextRequest) {
  const { pathname } = request.nextUrl;

  if (!pathname.startsWith("/dashboard")) {
    return NextResponse.next();
  }

  const token = request.cookies.get("sentra_session")?.value;
  const user = await verifySessionToken(token);
  if (!user) {
    const login = request.nextUrl.clone();
    login.pathname = "/login";
    login.searchParams.set("next", pathname);
    return NextResponse.redirect(login);
  }

  if (!canAccessPath(user.role, pathname)) {
    const fallback = request.nextUrl.clone();
    fallback.pathname = user.role === "viewer" ? "/dashboard/overview" : "/dashboard/overview";
    fallback.searchParams.set("denied", pathname);
    return NextResponse.redirect(fallback);
  }

  const response = NextResponse.next();
  response.headers.set("x-sentra-role", user.role);
  return response;
}

export const config = {
  matcher: ["/dashboard/:path*"]
};
