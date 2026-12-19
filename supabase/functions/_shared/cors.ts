const DEFAULT_ALLOWED_ORIGINS = [
  "https://domainpulses.netlify.app",
  "https://domainpulses.com",
  "https://www.domainpulses.com",
  "http://localhost:5173",
  "http://127.0.0.1:5173",
  "http://localhost:5174",
  "http://127.0.0.1:5174",
];

// Allow local dev/preview ports (3000, 4173-4179, 5173-5189, 8080) and
// DomainPulses-only Netlify deploy/branch previews without opening arbitrary origins.
const LOCAL_DEV_ORIGIN_RE = /^http:\/\/(?:localhost|127\.0\.0\.1)(?::(?:3000|417[3-9]|517[3-9]|518[0-9]|8080))?$/;
const NETLIFY_PREVIEW_ORIGIN_RE = /^https:\/\/[a-z0-9-]+--domainpulses\.netlify\.app$/i;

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

function matchesAllowedOrigin(origin: string, allowed: Set<string>): boolean {
  const normalized = origin.trim().replace(/\/+$/, "");
  if (!normalized) return false;
  return (
    allowed.has(normalized) ||
    LOCAL_DEV_ORIGIN_RE.test(normalized) ||
    NETLIFY_PREVIEW_ORIGIN_RE.test(normalized)
  );
}

export function isOriginAllowed(origin: string | null): boolean {
  if (!origin) return true; // Non-browser server-to-server / curl without Origin
  return matchesAllowedOrigin(origin, getAllowedOrigins());
}

export function buildCorsHeaders(req: Request): Record<string, string> {
  const origin = req.headers.get("Origin")?.trim().replace(/\/+$/, "") ?? "";
  const allowed = getAllowedOrigins();
  const headers: Record<string, string> = {
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
    "Vary": "Origin",
  };
  if (origin && matchesAllowedOrigin(origin, allowed)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }
  return headers;
}

export function isJsonContentType(req: Request): boolean {
  const contentType = req.headers.get("content-type") ?? "";
  return contentType.toLowerCase().includes("application/json");
}
