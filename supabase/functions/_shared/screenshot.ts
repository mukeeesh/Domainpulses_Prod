import type { SupabaseClient } from "npm:@supabase/supabase-js@2.57.4";

export const MAX_SCREENSHOT_BYTES = 5 * 1024 * 1024; // 5 MiB storage cap

export const BROWSER_HEADERS: Record<string, string> = {
  "User-Agent":
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
  "Accept-Language": "en-US,en;q=0.9",
  "Cache-Control": "no-cache",
  Pragma: "no-cache",
  "Upgrade-Insecure-Requests": "1",
};

export function isBlockedIpAddress(ipRaw: string): boolean {
  const ip = ipRaw.trim().toLowerCase();
  if (!ip) return true;
  const ipv4 = ip.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (ipv4) {
    const [a, b, c, d] = [Number(ipv4[1]), Number(ipv4[2]), Number(ipv4[3]), Number(ipv4[4])];
    if (a > 255 || b > 255 || c > 255 || d > 255) return true;
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 198 && (b === 18 || b === 19)) ||
      a >= 224
    );
  }
  const clean6 = ip.replace(/^\[|\]$/g, "");
  if (
    clean6 === "::" ||
    clean6 === "::1" ||
    clean6.startsWith("fe80:") ||
    clean6.startsWith("fc") ||
    clean6.startsWith("fd") ||
    clean6.startsWith("ff") ||
    clean6 === "fd00:ec2::254"
  ) {
    return true;
  }
  const mappedV4 = clean6.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mappedV4) return isBlockedIpAddress(mappedV4[1]);
  return false;
}

export function isBlockedTargetHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/\.+$/, "");
  if (!h || !h.includes(".")) return true;
  if (
    h === "localhost" ||
    h === "localhost.localdomain" ||
    h === "metadata.google.internal" ||
    h === "metadata.goog" ||
    h === "metadata" ||
    h === "instance-data" ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h.endsWith(".localhost") ||
    h.endsWith(".home.arpa")
  ) {
    return true;
  }
  return isBlockedIpAddress(h);
}

export function validatePublicHttpUrlSyntax(
  rawUrl: string,
): { ok: true; hostname: string; url: string } | { ok: false; error: string } {
  try {
    const parsed = new URL(rawUrl);
    if (!["http:", "https:"].includes(parsed.protocol)) {
      return { ok: false, error: "Only HTTP and HTTPS destinations are permitted" };
    }
    if (parsed.username || parsed.password) {
      return { ok: false, error: "Embedded URL credentials are not allowed" };
    }
    if (isBlockedTargetHost(parsed.hostname)) {
      return { ok: false, error: "Localhost, private IP, or cloud metadata destinations are blocked" };
    }
    return { ok: true, hostname: parsed.hostname.toLowerCase(), url: parsed.toString() };
  } catch {
    return { ok: false, error: "Invalid HTTP/HTTPS domain URL" };
  }
}

export async function validatePublicUrlAndDns(
  rawUrl: string,
): Promise<{ ok: true; url: string; hostname: string; dnsSummary: string } | { ok: false; error: string }> {
  const syntax = validatePublicHttpUrlSyntax(rawUrl);
  if (!syntax.ok) return syntax;

  try {
    const [aResp, aaaaResp] = await Promise.all([
      fetch(`https://dns.google/resolve?name=${encodeURIComponent(syntax.hostname)}&type=A`, {
        signal: AbortSignal.timeout(4000),
      }),
      fetch(`https://dns.google/resolve?name=${encodeURIComponent(syntax.hostname)}&type=AAAA`, {
        signal: AbortSignal.timeout(4000),
      }),
    ]);

    const ips: string[] = [];
    let nxdomain = false;
    if (aResp.ok) {
      const aJson = await aResp.json() as { Status?: number; Answer?: Array<{ type?: number; data?: string }> };
      if (aJson.Status === 3) nxdomain = true;
      for (const ans of aJson.Answer ?? []) {
        if (ans.type === 1 && typeof ans.data === "string") ips.push(ans.data);
      }
    }
    if (aaaaResp.ok) {
      const aaaaJson = await aaaaResp.json() as { Answer?: Array<{ type?: number; data?: string }> };
      for (const ans of aaaaJson.Answer ?? []) {
        if (ans.type === 28 && typeof ans.data === "string") ips.push(ans.data);
      }
    }

    for (const ip of ips) {
      if (isBlockedIpAddress(ip)) {
        return {
          ok: false,
          error: `SSRF guard blocked ${syntax.hostname}: DNS resolved to internal/private IP (${ip})`,
        };
      }
    }

    if (nxdomain) {
      return { ok: true, url: syntax.url, hostname: syntax.hostname, dnsSummary: "NXDOMAIN (domain does not resolve)" };
    }
    if (ips.length === 0) {
      return { ok: true, url: syntax.url, hostname: syntax.hostname, dnsSummary: "No A/AAAA records found" };
    }
    return { ok: true, url: syntax.url, hostname: syntax.hostname, dnsSummary: `Resolved (${ips[0]})` };
  } catch (err) {
    return {
      ok: true,
      url: syntax.url,
      hostname: syntax.hostname,
      dnsSummary: `DNS lookup warning: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

export async function safePublicHttpFetch(
  initialUrl: string,
  method: "GET" | "HEAD" = "GET",
  timeoutMs = 12000,
  maxRedirects = 5,
  extraHeaders?: Record<string, string> | null,
): Promise<{
  response: Response | null;
  finalUrl: string;
  initialStatusCode: number | null;
  dnsSummary: string;
  ssrfError: string | null;
}> {
  const initialCheck = await validatePublicUrlAndDns(initialUrl);
  if (!initialCheck.ok) {
    return {
      response: null,
      finalUrl: initialUrl,
      initialStatusCode: null,
      dnsSummary: "Blocked",
      ssrfError: initialCheck.error,
    };
  }

  let currentUrl = initialCheck.url;
  let dnsSummary = initialCheck.dnsSummary;
  let initialStatusCode: number | null = null;
  const sanitizedHeaders: Record<string, string> = { ...BROWSER_HEADERS };
  if (extraHeaders && typeof extraHeaders === "object") {
    for (const [rawKey, rawVal] of Object.entries(extraHeaders)) {
      const k = rawKey.trim();
      const lower = k.toLowerCase();
      if (!k || typeof rawVal !== "string") continue;
      if (["host", "connection", "content-length", "transfer-encoding", "upgrade"].includes(lower)) continue;
      if (/^[\w-]+$/.test(k)) {
        sanitizedHeaders[k] = rawVal.slice(0, 500);
      }
    }
  }

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const resp = await fetch(currentUrl, {
      method,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
      headers: sanitizedHeaders,
    });

    if (initialStatusCode === null) {
      initialStatusCode = resp.status;
    }

    const isRedirect = resp.status === 301 || resp.status === 302 || resp.status === 303 || resp.status === 307 || resp.status === 308;
    const location = resp.headers.get("location");

    if (isRedirect && location) {
      if (hop >= maxRedirects) {
        return {
          response: resp,
          finalUrl: currentUrl,
          initialStatusCode,
          dnsSummary,
          ssrfError: null,
        };
      }
      let resolvedNext: string;
      try {
        resolvedNext = new URL(location, currentUrl).toString();
      } catch {
        return {
          response: resp,
          finalUrl: currentUrl,
          initialStatusCode,
          dnsSummary,
          ssrfError: `Invalid redirect location header: ${location}`,
        };
      }
      const nextCheck = await validatePublicUrlAndDns(resolvedNext);
      if (!nextCheck.ok) {
        return {
          response: null,
          finalUrl: resolvedNext,
          initialStatusCode,
          dnsSummary: "Blocked",
          ssrfError: `Redirect destination blocked: ${nextCheck.error}`,
        };
      }
      currentUrl = nextCheck.url;
      dnsSummary = nextCheck.dnsSummary;
      continue;
    }

    return {
      response: resp,
      finalUrl: currentUrl,
      initialStatusCode,
      dnsSummary,
      ssrfError: null,
    };
  }

  return {
    response: null,
    finalUrl: currentUrl,
    initialStatusCode,
    dnsSummary,
    ssrfError: "Too many redirects",
  };
}

export function isPngSignature(bytes: Uint8Array): boolean {
  return bytes.length >= 8 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47;
}

export function isJpegSignature(bytes: Uint8Array): boolean {
  return bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
}

export function isValidImageSignature(bytes: Uint8Array, format: "png" | "jpeg"): boolean {
  return format === "jpeg" ? isJpegSignature(bytes) : isPngSignature(bytes);
}

function uint8ToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function base64ToUint8Array(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function hmacSha256Hex(message: string, secret: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, "0")).join("");
}

export interface ScreenshotCaptureOptions {
  format?: "png" | "jpeg";
  fullPage?: boolean;
  quality?: number;
  viewportWidth?: number;
  viewportHeight?: number;
  timeoutMs?: number;
}

export interface ScreenshotCaptureOutcome {
  status: "captured" | "error_page_captured" | "failed" | "retry_scheduled";
  provider: "playwright" | "screenshotone" | "none";
  path: string | null;
  requestedAt: string;
  completedAt: string;
  durationMs: number;
  sizeBytes: number | null;
  format: "png" | "jpeg";
  error: string | null;
  signedUrl: string | null;
  base64Png: string | null;
  transientRetryable: boolean;
}

export interface ScreenshotEnvConfig {
  playwrightUrl: string;
  playwrightSecret: string;
  playwrightConfigured: boolean;
  screenshotOneAccessKey: string;
  screenshotOneSecretKey: string;
  screenshotOneConfigured: boolean;
}

export function resolveScreenshotEnvConfig(): ScreenshotEnvConfig {
  const envUrl = Deno.env.get("PLAYWRIGHT_SERVICE_URL")?.trim() || Deno.env.get("SCREENSHOT_SERVICE_URL")?.trim() || "";
  const isScreenshotOneProxy = envUrl.includes("screenshotone.com");
  const isNetlifyS1Proxy = envUrl.includes(".netlify/functions/");
  const playwrightUrl = !isScreenshotOneProxy && !isNetlifyS1Proxy ? envUrl : "";
  const playwrightSecret = Deno.env.get("PLAYWRIGHT_API_KEY")?.trim() || Deno.env.get("SCREENSHOT_API_KEY")?.trim() || "";

  const directS1Key = Deno.env.get("SCREENSHOTONE_ACCESS_KEY")?.trim() ?? "";
  const s1SecretKey = Deno.env.get("SCREENSHOTONE_SECRET_KEY")?.trim() || Deno.env.get("SCREENSHOT_API_KEY")?.trim() || "";
  const screenshotOneAccessKey = directS1Key || (isScreenshotOneProxy ? playwrightSecret : "");

  return {
    playwrightUrl,
    playwrightSecret,
    playwrightConfigured: Boolean(playwrightUrl && playwrightSecret),
    screenshotOneAccessKey,
    screenshotOneSecretKey: s1SecretKey,
    screenshotOneConfigured: Boolean(screenshotOneAccessKey),
  };
}

/**
 * Signs a ScreenshotOne `/take` URL using HMAC-SHA256 when a secret key is configured.
 */
export async function buildSignedScreenshotOneUrl(params: {
  targetUrl: string;
  accessKey: string;
  secretKey?: string;
  format: "png" | "jpeg";
  fullPage: boolean;
  viewportWidth: number;
  viewportHeight: number;
  ignoreHostErrors: boolean;
  timeoutSec?: number;
}): Promise<{ url: string; headers: Record<string, string> }> {
  const apiUrl = new URL("https://api.screenshotone.com/take");
  apiUrl.searchParams.set("access_key", params.accessKey);
  apiUrl.searchParams.set("url", params.targetUrl);
  apiUrl.searchParams.set("format", params.format);
  apiUrl.searchParams.set("viewport_width", String(params.viewportWidth));
  apiUrl.searchParams.set("viewport_height", String(params.viewportHeight));
  apiUrl.searchParams.set("full_page", params.fullPage ? "true" : "false");
  apiUrl.searchParams.set("cache", "false");
  apiUrl.searchParams.set("timeout", String(params.timeoutSec ?? 12));
  apiUrl.searchParams.set("ignore_host_errors", params.ignoreHostErrors ? "true" : "false");

  const secret = (params.secretKey ?? "").trim();
  if (secret) {
    const signature = await hmacSha256Hex(apiUrl.searchParams.toString(), secret);
    apiUrl.searchParams.set("signature", signature);
  }
  return { url: apiUrl.toString(), headers: { "X-Access-Key": params.accessKey } };
}

export function buildUniqueScreenshotPath(
  ownerId: string | null,
  incidentRef: string,
  format: "png" | "jpeg",
): string {
  const ownerFolder = ownerId ?? "unassigned";
  const safeRef = incidentRef.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 80) || "incident";
  const uniqueSuffix = typeof crypto.randomUUID === "function"
    ? crypto.randomUUID().slice(0, 8)
    : Math.random().toString(16).slice(2, 10);
  return `${ownerFolder}/${safeRef}/${Date.now()}-${uniqueSuffix}.${format === "jpeg" ? "jpg" : "png"}`;
}

async function uploadScreenshotToPrivateBucket(
  admin: SupabaseClient,
  ownerId: string | null,
  incidentRef: string,
  bytes: Uint8Array,
  format: "png" | "jpeg",
): Promise<{ path: string | null; signedUrl: string | null; error: string | null }> {
  if (bytes.length === 0) {
    return { path: null, signedUrl: null, error: "Captured screenshot payload was empty" };
  }
  if (bytes.length > MAX_SCREENSHOT_BYTES) {
    return { path: null, signedUrl: null, error: `Screenshot exceeded 5 MiB size limit (${bytes.length} bytes)` };
  }
  const storagePath = buildUniqueScreenshotPath(ownerId, incidentRef, format);
  const contentType = format === "jpeg" ? "image/jpeg" : "image/png";
  const { error: uploadErr } = await admin.storage
    .from("incident-screenshots")
    .upload(storagePath, bytes, { contentType, upsert: false });

  if (uploadErr) {
    return { path: null, signedUrl: null, error: `Screenshot storage upload failed: ${uploadErr.message}` };
  }

  const { data: signed } = await admin.storage
    .from("incident-screenshots")
    .createSignedUrl(storagePath, 60 * 60 * 24 * 7);

  return { path: storagePath, signedUrl: signed?.signedUrl ?? null, error: null };
}

async function readFallbackEnabled(admin: SupabaseClient): Promise<boolean> {
  try {
    const { data, error } = await admin
      .from("screenshot_provider_config")
      .select("fallback_enabled")
      .eq("id", 1)
      .maybeSingle();
    if (error || !data) return true;
    return (data as { fallback_enabled?: boolean }).fallback_enabled !== false;
  } catch {
    return true;
  }
}

async function tryPlaywrightPrimary(
  targetUrl: string,
  domainName: string,
  incidentRef: string,
  opts: Required<Pick<ScreenshotCaptureOptions, "format" | "fullPage" | "quality" | "viewportWidth" | "viewportHeight" | "timeoutMs">>,
  env: ScreenshotEnvConfig,
): Promise<{
  ok: boolean;
  isErrorPage: boolean;
  transient: boolean;
  bytes: Uint8Array | null;
  durationMs: number;
  error: string | null;
}> {
  const start = Date.now();
  if (!env.playwrightConfigured) {
    return {
      ok: false,
      isErrorPage: false,
      transient: false,
      bytes: null,
      durationMs: 0,
      error: "Self-hosted Playwright service is not configured (SCREENSHOT_SERVICE_URL / SCREENSHOT_API_KEY).",
    };
  }

  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const resp = await fetch(env.playwrightUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Screenshot-Secret": env.playwrightSecret,
        },
        body: JSON.stringify({
          url: targetUrl,
          domain_name: domainName,
          incident_ref: incidentRef,
          format: opts.format,
          quality: opts.quality,
          viewport_width: opts.viewportWidth,
          viewport_height: opts.viewportHeight,
          full_page: opts.fullPage,
          capture_error_page: true,
          timeout_ms: opts.timeoutMs,
        }),
        signal: AbortSignal.timeout(Math.min(35000, opts.timeoutMs + 8000)),
      });

      if (!resp.ok) {
        const txt = await resp.text();
        const transient = resp.status === 429 || resp.status >= 500;
        if (transient && attempt === 1) {
          await new Promise((r) => setTimeout(r, 1000));
          continue;
        }
        return {
          ok: false,
          isErrorPage: false,
          transient,
          bytes: null,
          durationMs: Date.now() - start,
          error: `Playwright HTTP ${resp.status}: ${txt.slice(0, 160)}`,
        };
      }

      const body = await resp.json() as {
        captured?: boolean;
        status?: string;
        image_base64?: string | null;
        duration_ms?: number | null;
        error?: string | null;
      };
      if (!body.captured || !body.image_base64) {
        const blocked = /ssrf|blocked/i.test(body.error ?? "");
        return {
          ok: false,
          isErrorPage: false,
          transient: !blocked && attempt === 1,
          bytes: null,
          durationMs: body.duration_ms ?? Date.now() - start,
          error: body.error ?? "Playwright service did not return an image.",
        };
      }

      const bytes = base64ToUint8Array(body.image_base64);
      if (!isValidImageSignature(bytes, opts.format)) {
        return {
          ok: false,
          isErrorPage: false,
          transient: false,
          bytes: null,
          durationMs: body.duration_ms ?? Date.now() - start,
          error: `Playwright returned invalid ${opts.format.toUpperCase()} bytes.`,
        };
      }

      return {
        ok: true,
        isErrorPage: body.status === "error_page_captured",
        transient: false,
        bytes,
        durationMs: body.duration_ms ?? Date.now() - start,
        error: body.error ?? null,
      };
    } catch (err) {
      if (attempt === 1) {
        await new Promise((r) => setTimeout(r, 1000));
        continue;
      }
      return {
        ok: false,
        isErrorPage: false,
        transient: true,
        bytes: null,
        durationMs: Date.now() - start,
        error: `Playwright service error: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  return {
    ok: false,
    isErrorPage: false,
    transient: true,
    bytes: null,
    durationMs: Date.now() - start,
    error: "Playwright capture exhausted retries.",
  };
}

async function tryScreenshotOneFallback(
  targetUrl: string,
  ignoreHostErrors: boolean,
  opts: Required<Pick<ScreenshotCaptureOptions, "format" | "fullPage" | "viewportWidth" | "viewportHeight" | "timeoutMs">>,
  env: ScreenshotEnvConfig,
): Promise<{
  ok: boolean;
  bytes: Uint8Array | null;
  transient: boolean;
  quotaExhausted: boolean;
  quotaInfo: Record<string, string | null>;
  durationMs: number;
  error: string | null;
}> {
  const start = Date.now();
  if (!env.screenshotOneConfigured) {
    return {
      ok: false,
      bytes: null,
      transient: false,
      quotaExhausted: false,
      quotaInfo: {},
      durationMs: 0,
      error: "ScreenshotOne fallback is not configured (SCREENSHOTONE_ACCESS_KEY).",
    };
  }

  const { url: signedUrl, headers } = await buildSignedScreenshotOneUrl({
    targetUrl,
    accessKey: env.screenshotOneAccessKey,
    secretKey: env.screenshotOneSecretKey,
    format: opts.format,
    fullPage: opts.fullPage,
    viewportWidth: opts.viewportWidth,
    viewportHeight: opts.viewportHeight,
    ignoreHostErrors,
    timeoutSec: Math.min(20, Math.max(5, Math.round(opts.timeoutMs / 1000))),
  });

  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const resp = await fetch(signedUrl, {
        method: "GET",
        headers,
        signal: AbortSignal.timeout(Math.min(25000, opts.timeoutMs + 5000)),
      });

      const quotaInfo: Record<string, string | null> = {
        rate_limit_remaining: resp.headers.get("x-ratelimit-remaining"),
        rate_limit_limit: resp.headers.get("x-ratelimit-limit"),
        content_type: resp.headers.get("content-type"),
      };

      if (resp.ok) {
        const buf = new Uint8Array(await resp.arrayBuffer());
        if (!isValidImageSignature(buf, opts.format)) {
          return {
            ok: false,
            bytes: null,
            transient: false,
            quotaExhausted: false,
            quotaInfo,
            durationMs: Date.now() - start,
            error: `ScreenshotOne returned invalid ${opts.format.toUpperCase()} response payload.`,
          };
        }
        return { ok: true, bytes: buf, transient: false, quotaExhausted: false, quotaInfo, durationMs: Date.now() - start, error: null };
      }

      const txt = await resp.text();
      let code = `http_${resp.status}`;
      let msg = `ScreenshotOne API error (${resp.status})`;
      try {
        const parsed = JSON.parse(txt) as { error_code?: string; error_message?: string };
        if (parsed.error_code) code = parsed.error_code;
        if (parsed.error_message) msg = `ScreenshotOne (${code}): ${parsed.error_message}`;
      } catch {
        if (txt) msg += `: ${txt.slice(0, 140)}`;
      }

      const quotaExhausted = code === "screenshots_limit_reached";
      const isTransient = !quotaExhausted && (resp.status === 429 || code === "concurrency_limit_reached" || code === "internal_application_error");

      if (isTransient && attempt === 1) {
        await new Promise((r) => setTimeout(r, 1500));
        continue;
      }

      return {
        ok: false,
        bytes: null,
        transient: isTransient,
        quotaExhausted,
        quotaInfo,
        durationMs: Date.now() - start,
        error: msg,
      };
    } catch (err) {
      if (attempt === 1) {
        await new Promise((r) => setTimeout(r, 1200));
        continue;
      }
      return {
        ok: false,
        bytes: null,
        transient: true,
        quotaExhausted: false,
        quotaInfo: {},
        durationMs: Date.now() - start,
        error: `ScreenshotOne request error: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  return {
    ok: false,
    bytes: null,
    transient: true,
    quotaExhausted: false,
    quotaInfo: {},
    durationMs: Date.now() - start,
    error: "ScreenshotOne fallback exhausted retries.",
  };
}

/**
 * Raw capture helper used by Admin test captures (does not write to customer incidents or storage).
 * Primary: Self-hosted Playwright. Optional fallback: ScreenshotOne (when enabled & configured).
 */
export async function captureScreenshotRaw(
  admin: SupabaseClient,
  params: {
    domainUrl: string;
    domainName?: string;
    incidentRef?: string;
    targetHttpStatus?: number | null;
    options?: ScreenshotCaptureOptions;
    forceAllowFallback?: boolean;
  },
): Promise<{
  ok: boolean;
  provider: "playwright" | "screenshotone" | "none";
  status: "captured" | "error_page_captured" | "failed" | "retry_scheduled";
  format: "png" | "jpeg";
  bytes: Uint8Array | null;
  durationMs: number;
  error: string | null;
  transientRetryable: boolean;
  playwrightError: string | null;
  fallbackError: string | null;
  fallbackQuotaInfo: Record<string, string | null>;
}> {
  const format = params.options?.format === "jpeg" ? "jpeg" : "png";
  const opts = {
    format,
    fullPage: Boolean(params.options?.fullPage),
    quality: Math.max(20, Math.min(95, params.options?.quality ?? 85)),
    viewportWidth: Math.max(320, Math.min(1920, params.options?.viewportWidth ?? 1280)),
    viewportHeight: Math.max(240, Math.min(1440, params.options?.viewportHeight ?? 720)),
    timeoutMs: Math.max(3000, Math.min(30000, params.options?.timeoutMs ?? 15000)),
  };

  const targetCheck = await validatePublicUrlAndDns(params.domainUrl);
  if (!targetCheck.ok) {
    return {
      ok: false,
      provider: "none",
      status: "failed",
      format,
      bytes: null,
      durationMs: 0,
      error: `SSRF protection blocked screenshot URL: ${targetCheck.error}`,
      transientRetryable: false,
      playwrightError: null,
      fallbackError: null,
      fallbackQuotaInfo: {},
    };
  }

  const env = resolveScreenshotEnvConfig();
  const domainName = params.domainName ?? targetCheck.hostname;
  const incidentRef = params.incidentRef ?? "TEST";

  // 1. Primary: Self-Hosted Playwright (never disabled by ScreenshotOne quota errors)
  const pw = await tryPlaywrightPrimary(targetCheck.url, domainName, incidentRef, opts, env);
  if (pw.ok && pw.bytes) {
    const isErrPage = pw.isErrorPage || (params.targetHttpStatus != null && params.targetHttpStatus >= 400);
    return {
      ok: true,
      provider: "playwright",
      status: isErrPage ? "error_page_captured" : "captured",
      format,
      bytes: pw.bytes,
      durationMs: pw.durationMs,
      error: pw.error,
      transientRetryable: false,
      playwrightError: null,
      fallbackError: null,
      fallbackQuotaInfo: {},
    };
  }

  // 2. Optional Fallback: ScreenshotOne (also used automatically when self-hosted Playwright is not configured)
  const fallbackAllowed =
    params.forceAllowFallback ?? (!env.playwrightConfigured || (await readFallbackEnabled(admin)));
  let s1Error: string | null = null;
  let s1Transient = false;
  let s1QuotaInfo: Record<string, string | null> = {};

  if (fallbackAllowed && env.screenshotOneConfigured) {
    const s1 = await tryScreenshotOneFallback(targetCheck.url, true, opts, env);
    s1QuotaInfo = s1.quotaInfo;
    if (s1.ok && s1.bytes) {
      const isErrPage = params.targetHttpStatus != null && params.targetHttpStatus >= 400;
      return {
        ok: true,
        provider: "screenshotone",
        status: isErrPage ? "error_page_captured" : "captured",
        format,
        bytes: s1.bytes,
        durationMs: s1.durationMs,
        error: null,
        transientRetryable: false,
        playwrightError: pw.error,
        fallbackError: null,
        fallbackQuotaInfo: s1QuotaInfo,
      };
    }
    s1Error = s1.error;
    s1Transient = s1.transient;
  } else if (!fallbackAllowed) {
    s1Error = "ScreenshotOne fallback is disabled by admin configuration.";
  }

  const combinedError = [pw.error, s1Error].filter(Boolean).join(" | ");
  const hasAnyProvider = env.playwrightConfigured || (fallbackAllowed && env.screenshotOneConfigured);
  const retryable = hasAnyProvider && (pw.transient || s1Transient);

  return {
    ok: false,
    provider: env.playwrightConfigured ? "playwright" : (fallbackAllowed && env.screenshotOneConfigured ? "screenshotone" : "none"),
    status: retryable ? "retry_scheduled" : "failed",
    format,
    bytes: null,
    durationMs: pw.durationMs,
    error: combinedError || "No screenshot provider configured.",
    transientRetryable: retryable,
    playwrightError: pw.error,
    fallbackError: s1Error,
    fallbackQuotaInfo: s1QuotaInfo,
  };
}

export async function captureIncidentScreenshot(
  admin: SupabaseClient,
  params: {
    domainUrl: string;
    domainName: string;
    ownerId: string | null;
    incidentRef: string;
    targetHttpStatus: number | null;
    options?: ScreenshotCaptureOptions;
  },
): Promise<ScreenshotCaptureOutcome> {
  const requestedAt = new Date().toISOString();
  const raw = await captureScreenshotRaw(admin, {
    domainUrl: params.domainUrl,
    domainName: params.domainName,
    incidentRef: params.incidentRef,
    targetHttpStatus: params.targetHttpStatus,
    options: params.options,
  });

  if (raw.ok && raw.bytes) {
    const uploaded = await uploadScreenshotToPrivateBucket(
      admin,
      params.ownerId,
      params.incidentRef,
      raw.bytes,
      raw.format,
    );
    const completedAt = new Date().toISOString();
    if (uploaded.path) {
      return {
        status: raw.status === "error_page_captured" ? "error_page_captured" : "captured",
        provider: raw.provider,
        path: uploaded.path,
        requestedAt,
        completedAt,
        durationMs: raw.durationMs,
        sizeBytes: raw.bytes.length,
        format: raw.format,
        error: raw.error,
        signedUrl: uploaded.signedUrl,
        base64Png: uint8ToBase64(raw.bytes),
        transientRetryable: false,
      };
    }
    return {
      status: "failed",
      provider: raw.provider,
      path: null,
      requestedAt,
      completedAt,
      durationMs: raw.durationMs,
      sizeBytes: raw.bytes.length,
      format: raw.format,
      error: uploaded.error,
      signedUrl: null,
      base64Png: null,
      transientRetryable: false,
    };
  }

  return {
    status: raw.status,
    provider: raw.provider,
    path: null,
    requestedAt,
    completedAt: new Date().toISOString(),
    durationMs: raw.durationMs,
    sizeBytes: null,
    format: raw.format,
    error: raw.error,
    signedUrl: null,
    base64Png: null,
    transientRetryable: raw.transientRetryable,
  };
}
