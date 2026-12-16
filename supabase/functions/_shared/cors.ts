const DEFAULT_ALLOWED_ORIGINS = [
  "https://domainpulses.netlify.app",
  "https://domainpulses.com",
  "https://www.domainpulses.com",
  "http://localhost:5173",
  "http://127.0.0.1:5173",
  "http://localhost:5174",
  "http://127.0.0.1:5174",
];

function getAllowedOrigins(): Set<string> {
  const allowed = new Set<string>(DEFAULT_ALLOWED_ORIGINS);
  const denoEnv = (globalThis as { Deno?: { env?: { get?: (k: string) => string | undefined } } }).Deno?.env;
  const extra = denoEnv?.get?.("ALLOWED_ORIGINS") ?? "";
  for (const item of extra.split(",")) {
    const cleaned = item.trim().replace(/\/+$/, "");
    if (cleaned) allowed.add(cleaned);
  }
  return allowed;
}

export function isOriginAllowed(origin: string | null): boolean {
  if (!origin) return true; // Non-browser server-to-server / curl without Origin
  const normalized = origin.trim().replace(/\/+$/, "");
  return getAllowedOrigins().has(normalized);
}

export function buildCorsHeaders(req: Request): Record<string, string> {
  const origin = req.headers.get("Origin")?.trim().replace(/\/+$/, "") ?? "";
  const allowed = getAllowedOrigins();
  const headers: Record<string, string> = {
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
    "Vary": "Origin",
  };
  if (origin && allowed.has(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }
  return headers;
}

export function isJsonContentType(req: Request): boolean {
  const contentType = req.headers.get("content-type") ?? "";
  return contentType.toLowerCase().includes("application/json");
}
