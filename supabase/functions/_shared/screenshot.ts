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
    clean6.startsWith("ff")
  ) {
    return true;
  }
  const mappedV4 = clean6.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mappedV4) return isBlockedIpAddress(mappedV4[1]);
  return false;
}

export function isBlockedTargetHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase();
  if (!h || !h.includes(".")) return true;
  if (
    h === "localhost" ||
    h === "localhost.localdomain" ||
    h === "metadata.google.internal" ||
    h === "metadata" ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h.endsWith(".localhost")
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

function isPngSignature(bytes: Uint8Array): boolean {
  return bytes.length >= 8 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47;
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

export interface ScreenshotCaptureOutcome {
  status: "captured" | "error_page_captured" | "failed" | "retry_scheduled";
  provider: "screenshotone" | "playwright" | "none";
  path: string | null;
  requestedAt: string;
  completedAt: string;
  error: string | null;
  signedUrl: string | null;
  base64Png: string | null;
  transientRetryable: boolean;
}

async function uploadScreenshotToPrivateBucket(
  admin: SupabaseClient,
  ownerId: string | null,
  incidentRef: string,
  pngBytes: Uint8Array,
): Promise<{ path: string | null; signedUrl: string | null; error: string | null }> {
  if (pngBytes.length === 0) {
    return { path: null, signedUrl: null, error: "Captured screenshot payload was empty" };
  }
  if (pngBytes.length > MAX_SCREENSHOT_BYTES) {
    return { path: null, signedUrl: null, error: `Screenshot exceeded 5 MiB size limit (${pngBytes.length} bytes)` };
  }
  const ownerFolder = ownerId ?? "unassigned";
  const storagePath = `${ownerFolder}/${incidentRef}/${Date.now()}.png`;
  const { error: uploadErr } = await admin.storage
    .from("incident-screenshots")
    .upload(storagePath, pngBytes, { contentType: "image/png", upsert: false });

  if (uploadErr) {
    return { path: null, signedUrl: null, error: `Screenshot storage upload failed: ${uploadErr.message}` };
  }

  const { data: signed } = await admin.storage
    .from("incident-screenshots")
    .createSignedUrl(storagePath, 60 * 60 * 24 * 7);

  return { path: storagePath, signedUrl: signed?.signedUrl ?? null, error: null };
}

async function tryScreenshotOne(
  targetUrl: string,
  ignoreHostErrors: boolean,
): Promise<{
  ok: boolean;
  bytes: Uint8Array | null;
  transient: boolean;
  networkUnreachable: boolean;
  quotaInfo: Record<string, string | null>;
  error: string | null;
}> {
  const serviceUrl = Deno.env.get("SCREENSHOT_SERVICE_URL")?.trim() ?? "";
  const serviceSecret = Deno.env.get("SCREENSHOT_API_KEY")?.trim() ?? "";
  const directKey = Deno.env.get("SCREENSHOTONE_ACCESS_KEY")?.trim() ?? "";
  const isScreenshotOneUrl = serviceUrl.includes("screenshotone.com");
  const accessKey = directKey || (isScreenshotOneUrl ? serviceSecret : "");

  if (!accessKey) {
    return {
      ok: false,
      bytes: null,
      transient: false,
      networkUnreachable: true,
      quotaInfo: {},
      error: "ScreenshotOne access key is not configured (SCREENSHOTONE_ACCESS_KEY).",
    };
  }

  const endpointBase = isScreenshotOneUrl && serviceUrl ? serviceUrl : "https://api.screenshotone.com/take";
  const apiUrl = new URL(endpointBase);
  apiUrl.searchParams.set("url", targetUrl);
  apiUrl.searchParams.set("format", "png");
  apiUrl.searchParams.set("viewport_width", "1280");
  apiUrl.searchParams.set("viewport_height", "720");
  apiUrl.searchParams.set("cache", "false");
  apiUrl.searchParams.set("timeout", "12");
  apiUrl.searchParams.set("ignore_host_errors", ignoreHostErrors ? "true" : "false");

  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const resp = await fetch(apiUrl.toString(), {
        method: "GET",
        headers: { "X-Access-Key": accessKey },
        signal: AbortSignal.timeout(15000),
      });

      const quotaInfo: Record<string, string | null> = {
        rate_limit_remaining: resp.headers.get("x-ratelimit-remaining"),
        rate_limit_limit: resp.headers.get("x-ratelimit-limit"),
        content_type: resp.headers.get("content-type"),
      };

      if (resp.ok) {
        const buf = new Uint8Array(await resp.arrayBuffer());
        if (!isPngSignature(buf)) {
          return {
            ok: false,
            bytes: null,
            transient: false,
            networkUnreachable: false,
            quotaInfo,
            error: "ScreenshotOne returned non-PNG response payload.",
          };
        }
        return { ok: true, bytes: buf, transient: false, networkUnreachable: false, quotaInfo, error: null };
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

      const isTransient = resp.status === 429 || code === "concurrency_limit_reached" || code === "internal_application_error";
      const isUnreachable = code === "name_not_resolved" || code === "network_error" || code === "timeout_error" || code === "host_returned_error";

      if (isTransient && attempt === 1) {
        await new Promise((r) => setTimeout(r, 1500));
        continue;
      }

      return {
        ok: false,
        bytes: null,
        transient: isTransient,
        networkUnreachable: isUnreachable,
        quotaInfo,
        error: msg,
      };
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      if (attempt === 1) {
        await new Promise((r) => setTimeout(r, 1200));
        continue;
      }
      return {
        ok: false,
        bytes: null,
        transient: true,
        networkUnreachable: true,
        quotaInfo: {},
        error: `ScreenshotOne request error: ${errMsg}`,
      };
    }
  }

  return {
    ok: false,
    bytes: null,
    transient: true,
    networkUnreachable: false,
    quotaInfo: {},
    error: "ScreenshotOne request exhausted retries",
  };
}

async function tryPlaywrightFallback(
  targetUrl: string,
  domainName: string,
  incidentRef: string,
): Promise<{
  ok: boolean;
  isErrorPage: boolean;
  bytes: Uint8Array | null;
  error: string | null;
}> {
  const serviceUrl = Deno.env.get("SCREENSHOT_SERVICE_URL")?.trim() ?? "";
  const serviceSecret = Deno.env.get("SCREENSHOT_API_KEY")?.trim() ?? "";
  if (!serviceUrl || !serviceSecret || serviceUrl.includes("screenshotone.com")) {
    return {
      ok: false,
      isErrorPage: false,
      bytes: null,
      error: serviceUrl.includes("screenshotone.com")
        ? "Playwright fallback service is not configured separately."
        : "Playwright / proxy service is not configured (SCREENSHOT_SERVICE_URL / SCREENSHOT_API_KEY).",
    };
  }

  try {
    const resp = await fetch(serviceUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Screenshot-Secret": serviceSecret,
      },
      body: JSON.stringify({
        url: targetUrl,
        domain_name: domainName,
        incident_ref: incidentRef,
        capture_error_page: true,
      }),
      signal: AbortSignal.timeout(15000),
    });
    if (!resp.ok) {
      const txt = await resp.text();
      return {
        ok: false,
        isErrorPage: false,
        bytes: null,
        error: `Playwright fallback HTTP ${resp.status}: ${txt.slice(0, 140)}`,
      };
    }
    const body = await resp.json() as {
      captured?: boolean;
      status?: string;
      image_base64?: string | null;
      error?: string | null;
    };
    if (!body.captured || !body.image_base64) {
      return {
        ok: false,
        isErrorPage: false,
        bytes: null,
        error: body.error ?? "Playwright service did not return an image",
      };
    }
    const bytes = base64ToUint8Array(body.image_base64);
    if (!isPngSignature(bytes)) {
      return { ok: false, isErrorPage: false, bytes: null, error: "Playwright returned invalid PNG bytes" };
    }
    return {
      ok: true,
      isErrorPage: body.status === "error_page_captured",
      bytes,
      error: body.error ?? null,
    };
  } catch (err) {
    return {
      ok: false,
      isErrorPage: false,
      bytes: null,
      error: `Playwright fallback error: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

export async function captureIncidentScreenshot(
  admin: SupabaseClient,
  params: {
    domainUrl: string;
    domainName: string;
    ownerId: string | null;
    incidentRef: string;
    targetHttpStatus: number | null;
  },
): Promise<ScreenshotCaptureOutcome> {
  const requestedAt = new Date().toISOString();

  const targetCheck = await validatePublicUrlAndDns(params.domainUrl);
  if (!targetCheck.ok) {
    return {
      status: "failed",
      provider: "none",
      path: null,
      requestedAt,
      completedAt: new Date().toISOString(),
      error: `SSRF protection blocked screenshot URL: ${targetCheck.error}`,
      signedUrl: null,
      base64Png: null,
      transientRetryable: false,
    };
  }

  // 1. Primary: ScreenshotOne (cache=false, ignore_host_errors=true)
  const s1 = await tryScreenshotOne(targetCheck.url, true);
  if (s1.ok && s1.bytes) {
    const uploaded = await uploadScreenshotToPrivateBucket(admin, params.ownerId, params.incidentRef, s1.bytes);
    const completedAt = new Date().toISOString();
    if (uploaded.path) {
      return {
        status: params.targetHttpStatus !== null && params.targetHttpStatus >= 400 ? "error_page_captured" : "captured",
        provider: "screenshotone",
        path: uploaded.path,
        requestedAt,
        completedAt,
        error: null,
        signedUrl: uploaded.signedUrl,
        base64Png: uint8ToBase64(s1.bytes),
        transientRetryable: false,
      };
    }
    return {
      status: "failed",
      provider: "screenshotone",
      path: null,
      requestedAt,
      completedAt,
      error: uploaded.error,
      signedUrl: null,
      base64Png: null,
      transientRetryable: false,
    };
  }

  // 2. Fallback: Server-side Playwright service (especially for unreachable hosts returning browser error page)
  const pw = await tryPlaywrightFallback(targetCheck.url, params.domainName, params.incidentRef);
  if (pw.ok && pw.bytes) {
    const uploaded = await uploadScreenshotToPrivateBucket(admin, params.ownerId, params.incidentRef, pw.bytes);
    const completedAt = new Date().toISOString();
    if (uploaded.path) {
      return {
        status: pw.isErrorPage ? "error_page_captured" : "captured",
        provider: "playwright",
        path: uploaded.path,
        requestedAt,
        completedAt,
        error: pw.error,
        signedUrl: uploaded.signedUrl,
        base64Png: uint8ToBase64(pw.bytes),
        transientRetryable: false,
      };
    }
    return {
      status: "failed",
      provider: "playwright",
      path: null,
      requestedAt,
      completedAt,
      error: uploaded.error,
      signedUrl: null,
      base64Png: null,
      transientRetryable: false,
    };
  }

  // 3. Honest failure reporting (retry_scheduled only on transient provider issues)
  const combinedError = [s1.error, pw.error].filter(Boolean).join(" | ");
  const hasAnyProvider = Boolean(Deno.env.get("SCREENSHOTONE_ACCESS_KEY")?.trim()) ||
    Boolean(Deno.env.get("SCREENSHOT_SERVICE_URL")?.trim() && Deno.env.get("SCREENSHOT_API_KEY")?.trim());

  return {
    status: s1.transient && hasAnyProvider ? "retry_scheduled" : "failed",
    provider: Deno.env.get("SCREENSHOTONE_ACCESS_KEY")?.trim() ? "screenshotone" : "none",
    path: null,
    requestedAt,
    completedAt: new Date().toISOString(),
    error: combinedError || "No screenshot provider configured.",
    signedUrl: null,
    base64Png: null,
    transientRetryable: s1.transient && hasAnyProvider,
  };
}
