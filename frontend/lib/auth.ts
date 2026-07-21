export type Role = "admin" | "analyst" | "viewer";

export type SessionUser = {
  username: string;
  role: Role;
  displayName: string;
};

type TokenPayload = SessionUser & {
  exp: number;
};

const encoder = new TextEncoder();

const USERS: Record<string, { password: string; role: Role; displayName: string }> = {
  admin_sentra: { password: "admin_sentra", role: "admin", displayName: "System Admin" },
  analyst_sentra: { password: "analyst_sentra", role: "analyst", displayName: "SOC Analyst" },
  viewer_sentra: { password: "viewer_sentra", role: "viewer", displayName: "Read Only Viewer" }
};

function base64UrlEncode(input: string | Uint8Array): string {
  const bytes = typeof input === "string" ? encoder.encode(input) : input;
  let binary = "";
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlDecode(input: string): string {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), "=");
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

async function signingKey(): Promise<CryptoKey> {
  const secret = process.env.AUTH_SECRET || "sentraiq-local-development-secret";
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function sign(data: string): Promise<string> {
  const signature = await crypto.subtle.sign("HMAC", await signingKey(), encoder.encode(data));
  return base64UrlEncode(new Uint8Array(signature));
}

export function authenticate(username: string, password: string): SessionUser | null {
  const record = USERS[username];
  if (!record || record.password !== password) return null;
  return { username, role: record.role, displayName: record.displayName };
}

export async function createSessionToken(user: SessionUser): Promise<string> {
  const payload: TokenPayload = {
    ...user,
    exp: Math.floor(Date.now() / 1000) + 60 * 60 * 8
  };
  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  return `${encodedPayload}.${await sign(encodedPayload)}`;
}

export async function verifySessionToken(token: string | undefined | null): Promise<SessionUser | null> {
  if (!token || !token.includes(".")) return null;
  const [encodedPayload, providedSignature] = token.split(".");
  if (!encodedPayload || !providedSignature) return null;
  const expectedSignature = await sign(encodedPayload);
  if (expectedSignature !== providedSignature) return null;

  try {
    const payload = JSON.parse(base64UrlDecode(encodedPayload)) as TokenPayload;
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
    if (!["admin", "analyst", "viewer"].includes(payload.role)) return null;
    return {
      username: payload.username,
      role: payload.role,
      displayName: payload.displayName
    };
  } catch {
    return null;
  }
}

export function canAccessPath(role: Role, pathname: string): boolean {
  if (role === "admin") return true;
  if (role === "analyst") {
    return [
      "/dashboard/overview",
      "/dashboard/network",
      "/dashboard/network-devices",
      "/dashboard/alerts",
      "/dashboard/analytics",
      "/dashboard/reports"
    ].some((prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`));
  }
  return ["/dashboard/overview", "/dashboard/analytics"].some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`)
  );
}
