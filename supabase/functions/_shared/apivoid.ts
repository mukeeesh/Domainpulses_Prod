export interface ApiVoidQuotaInfo {
  raw: string | null;
  available: number | null;
  call_usage: number | null;
  reset: string | null;
  overage_allowed: boolean | null;
  overage_limit: number | null;
  retry_after: string | null;
}

export type ApiVoidDiagnosisCode =
  | "ok"
  | "missing_key"
  | "invalid_host"
  | "auth_invalid"
  | "permission_denied"
  | "ip_restricted"
  | "insufficient_credits"
  | "rate_limited"
  | "bad_request"
  | "not_found"
  | "upstream_error"
  | "invalid_response"
  | "network_error";

export interface ApiVoidErrorDetails {
  code: ApiVoidDiagnosisCode;
  endpoint: string;
  timestamp: string;
  http_status: number | null;
  api_message: string | null;
  message: string;
  quota: ApiVoidQuotaInfo;
}

export interface ApiVoidCallResult<T> {
  ok: boolean;
  status: number | null;
  data: T | null;
  quota: ApiVoidQuotaInfo;
  error: string | null;
  errorDetails: ApiVoidErrorDetails | null;
}

export interface ApiVoidAccountInfoParsed {
  ok: boolean;
  status: number | null;
  authValid: boolean;
  planName: string | null;
  availableCredits: number | null;
  creditsUsed: number | null;
  rawSummary: Record<string, unknown> | null;
  quota: ApiVoidQuotaInfo;
  error: string | null;
  errorDetails: ApiVoidErrorDetails | null;
}

export interface ApiVoidParkedResponse {
  host?: string;
  parked_domain?: boolean;
  a_records_found?: boolean;
  ns_records_found?: boolean;
  mx_records_found?: boolean;
  txt_records_found?: boolean;
  elapsed_ms?: number;
}

export interface ApiVoidParkedParsed {
  ok: boolean;
  status: number | null;
  host: string | null;
  parkedDomain: boolean | null;
  aRecordsFound: boolean | null;
  nsRecordsFound: boolean | null;
  mxRecordsFound: boolean | null;
  txtRecordsFound: boolean | null;
  elapsedMs: number | null;
  quota: ApiVoidQuotaInfo;
  error: string | null;
  errorDetails: ApiVoidErrorDetails | null;
}

const HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/**
 * Normalize a raw domain/URL string into a clean APIVoid `host` value:
 * - strips protocol, credentials, paths, query strings, hashes, and ports
 * - strips unnecessary leading `www.`
 * - validates the resulting hostname
 */
export function normalizeApiVoidHost(rawInput: string): string | null {
  const trimmed = rawInput.trim().toLowerCase();
  if (!trimmed || /\s/.test(trimmed)) return null;

  const withProto = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
  let hostname = "";
  try {
    const parsed = new URL(withProto);
    hostname = parsed.hostname.trim().toLowerCase();
  } catch {
    hostname = trimmed
      .replace(/^[a-z][a-z0-9+.-]*:\/\//i, "")
      .split(/[/?#]/)[0]
      .replace(/:\d+$/, "")
      .trim()
      .toLowerCase();
  }

  hostname = hostname.replace(/\.+$/, "").replace(/^www\./, "");
  if (!hostname || hostname.length > 253 || !HOSTNAME_RE.test(hostname)) {
    return null;
  }
  return hostname;
}

function toFiniteNumber(val: unknown): number | null {
  if (typeof val === "number" && Number.isFinite(val)) return val;
  if (typeof val === "string" && val.trim() !== "") {
    const n = Number(val.trim());
    if (Number.isFinite(n)) return n;
  }
  return null;
}

export function parseServiceQuotaHeader(
  headerVal: string | null,
  retryAfter: string | null = null,
): ApiVoidQuotaInfo {
  const empty: ApiVoidQuotaInfo = {
    raw: headerVal,
    available: null,
    call_usage: null,
    reset: null,
    overage_allowed: null,
    overage_limit: null,
    retry_after: retryAfter,
  };
  if (!headerVal) return empty;

  const kv: Record<string, string> = {};
  for (const part of headerVal.split(/[;,]/)) {
    const eq = part.indexOf("=");
    if (eq > 0) {
      const k = part.slice(0, eq).trim().toLowerCase();
      const v = part.slice(eq + 1).trim();
      if (k) kv[k] = v;
    }
  }

  return {
    raw: headerVal,
    available: toFiniteNumber(kv["available"] ?? kv["remaining"] ?? kv["credits-remaining"]),
    call_usage: toFiniteNumber(kv["call-usage"] ?? kv["usage"] ?? kv["used"]),
    reset: kv["reset"] ?? kv["reset-at"] ?? null,
    overage_allowed: kv["overage-allowed"] !== undefined
      ? kv["overage-allowed"].toLowerCase() === "true"
      : null,
    overage_limit: toFiniteNumber(kv["overage-limit"]),
    retry_after: retryAfter,
  };
}

function extractApiErrorMessage(parsed: Record<string, unknown> | null, bodyText: string): string | null {
  if (parsed) {
    for (const key of ["error", "message", "detail", "error_message", "reason", "status_message"]) {
      const val = parsed[key];
      if (typeof val === "string" && val.trim()) {
        return val.trim().slice(0, 300);
      }
      if (val && typeof val === "object" && typeof (val as Record<string, unknown>).message === "string") {
        const nested = ((val as Record<string, unknown>).message as string).trim();
        if (nested) return nested.slice(0, 300);
      }
    }
  }
  const cleanText = bodyText.replace(/\s+/g, " ").trim();
  if (cleanText && !cleanText.startsWith("<")) {
    return cleanText.slice(0, 240);
  }
  return null;
}

export function diagnoseApiVoidError(params: {
  provider: string;
  endpoint: string;
  status: number | null;
  bodyText: string;
  parsedBody: Record<string, unknown> | null;
  quota: ApiVoidQuotaInfo;
}): ApiVoidErrorDetails {
  const { provider, endpoint, status, bodyText, parsedBody, quota } = params;
  const apiMsg = extractApiErrorMessage(parsedBody, bodyText);
  const lower = (apiMsg ?? "").toLowerCase();
  const timestamp = new Date().toISOString();

  let code: ApiVoidDiagnosisCode = "upstream_error";
  let message = `${provider} request failed${status ? ` (HTTP ${status})` : ""}.`;

  if (status === 400) {
    code = "bad_request";
    message = apiMsg
      ? `${provider} rejected request parameters (HTTP 400): ${apiMsg}`
      : `${provider} rejected request parameters (HTTP 400).`;
  } else if (status === 401) {
    code = "auth_invalid";
    message = apiMsg
      ? `${provider} authentication failed (HTTP 401): ${apiMsg}`
      : `${provider} authentication failed (HTTP 401): invalid or missing X-API-Key.`;
  } else if (status === 402 || /insufficient credits|not enough credits|no credits|out of credits|quota exceeded|credit balance/.test(lower)) {
    code = "insufficient_credits";
    message = apiMsg
      ? `${provider} insufficient credits (HTTP ${status ?? 402}): ${apiMsg}`
      : `${provider} insufficient credits or quota exhausted (HTTP ${status ?? 402}).`;
  } else if (status === 403) {
    if (/\b(?:ip|ip address|whitelist|allowlist|remote address|origin ip)\b/.test(lower)) {
      code = "ip_restricted";
      message = apiMsg
        ? `${provider} blocked by IP restriction (HTTP 403): ${apiMsg}`
        : `${provider} blocked request due to API key IP whitelist restriction (HTTP 403).`;
    } else if (/invalid.*key|api.?key.*invalid|unauthori|expired.*key|authentication/.test(lower)) {
      code = "auth_invalid";
      message = apiMsg
        ? `${provider} API key rejected (HTTP 403): ${apiMsg}`
        : `${provider} rejected API key (HTTP 403).`;
    } else if (/account or subscription not found|no active subscription|subscription not found|account not found/.test(lower)) {
      code = "permission_denied";
      message = apiMsg
        ? `${provider} account/subscription rejected (HTTP 403): ${apiMsg}`
        : `${provider} account or active v2 subscription not found (HTTP 403).`;
    } else {
      code = "permission_denied";
      message = apiMsg
        ? `${provider} permission denied (HTTP 403): ${apiMsg}`
        : `${provider} permission denied or API key lacks entitlement for this endpoint (HTTP 403).`;
    }
  } else if (status === 404) {
    code = "not_found";
    message = apiMsg
      ? `${provider} endpoint or record not found (HTTP 404): ${apiMsg}`
      : `${provider} endpoint or record not found (HTTP 404).`;
  } else if (status === 429) {
    code = "rate_limited";
    message = apiMsg
      ? `${provider} rate limit exceeded (HTTP 429): ${apiMsg}`
      : `${provider} rate limit exceeded (HTTP 429).`;
  } else if (status !== null && status >= 500) {
    code = "upstream_error";
    message = apiMsg
      ? `${provider} upstream error (HTTP ${status}): ${apiMsg}`
      : `${provider} upstream service error (HTTP ${status}).`;
  } else if (status === null) {
    code = "network_error";
    message = apiMsg ?? `${provider} network request failed.`;
  }

  return {
    code,
    endpoint,
    timestamp,
    http_status: status,
    api_message: apiMsg,
    message,
    quota,
  };
}

function parseRetryAfterMs(retryAfterHeader: string | null): number | null {
  if (!retryAfterHeader) return null;
  const trimmed = retryAfterHeader.trim();
  if (/^\d+$/.test(trimmed)) {
    return Math.min(Math.max(Number(trimmed) * 1000, 200), 5000);
  }
  const ts = Date.parse(trimmed);
  if (Number.isFinite(ts)) {
    return Math.min(Math.max(ts - Date.now(), 200), 5000);
  }
  return null;
}

export async function callApiVoidEndpoint<T>(params: {
  endpoint: string;
  provider: string;
  apiKey: string;
  payload: Record<string, unknown>;
  timeoutMs?: number;
  maxRetries?: number;
}): Promise<ApiVoidCallResult<T>> {
  const { endpoint, provider, apiKey, payload } = params;
  const timeoutMs = params.timeoutMs ?? 10000;
  const maxRetries = params.maxRetries ?? 1;

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      const resp = await fetch(endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": apiKey,
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(timeoutMs),
      });

      const quota = parseServiceQuotaHeader(
        resp.headers.get("x-service-quota"),
        resp.headers.get("retry-after"),
      );
      const bodyText = await resp.text();
      let parsedBody: Record<string, unknown> | null = null;
      if (bodyText) {
        try {
          parsedBody = JSON.parse(bodyText) as Record<string, unknown>;
        } catch {
          parsedBody = null;
        }
      }

      if (resp.ok) {
        if (!parsedBody) {
          const details: ApiVoidErrorDetails = {
            code: "invalid_response",
            endpoint,
            timestamp: new Date().toISOString(),
            http_status: resp.status,
            api_message: bodyText.slice(0, 200) || null,
            message: `${provider} returned HTTP ${resp.status} with non-JSON response.`,
            quota,
          };
          return {
            ok: false,
            status: resp.status,
            data: null,
            quota,
            error: details.message,
            errorDetails: details,
          };
        }

        // Handle HTTP 200 payloads that carry an explicit API-level error string
        if (typeof parsedBody.error === "string" && parsedBody.error.trim()) {
          const details = diagnoseApiVoidError({
            provider,
            endpoint,
            status: resp.status,
            bodyText,
            parsedBody,
            quota,
          });
          return {
            ok: false,
            status: resp.status,
            data: null,
            quota,
            error: details.message,
            errorDetails: details,
          };
        }

        return {
          ok: true,
          status: resp.status,
          data: parsedBody as unknown as T,
          quota,
          error: null,
          errorDetails: null,
        };
      }

      // Retry ONLY HTTP 429 (with Retry-After) or transient 5xx; NEVER retry 400/401/402/403/404.
      const retryable = resp.status === 429 || resp.status >= 500;
      if (!retryable || attempt === maxRetries) {
        const details = diagnoseApiVoidError({
          provider,
          endpoint,
          status: resp.status,
          bodyText,
          parsedBody,
          quota,
        });
        return {
          ok: false,
          status: resp.status,
          data: null,
          quota,
          error: details.message,
          errorDetails: details,
        };
      }

      const retryAfterMs = resp.status === 429 ? parseRetryAfterMs(quota.retry_after) : null;
      const backoffMs = retryAfterMs ?? Math.min(400 * Math.pow(2, attempt) + Math.floor(Math.random() * 150), 3000);
      await new Promise((r) => setTimeout(r, backoffMs));
    } catch (err) {
      if (attempt === maxRetries) {
        const msg = err instanceof Error && err.name === "TimeoutError"
          ? `${provider} request timed out after ${Math.round(timeoutMs / 1000)}s.`
          : `${provider} network error: ${err instanceof Error ? err.message : String(err)}`;
        const emptyQuota = parseServiceQuotaHeader(null, null);
        const details: ApiVoidErrorDetails = {
          code: "network_error",
          endpoint,
          timestamp: new Date().toISOString(),
          http_status: null,
          api_message: msg,
          message: msg,
          quota: emptyQuota,
        };
        return {
          ok: false,
          status: null,
          data: null,
          quota: emptyQuota,
          error: msg,
          errorDetails: details,
        };
      }
      const backoffMs = 400 * Math.pow(2, attempt);
      await new Promise((r) => setTimeout(r, backoffMs));
    }
  }

  const fallbackQuota = parseServiceQuotaHeader(null, null);
  const fallbackDetails: ApiVoidErrorDetails = {
    code: "upstream_error",
    endpoint,
    timestamp: new Date().toISOString(),
    http_status: null,
    api_message: null,
    message: `${provider} request failed.`,
    quota: fallbackQuota,
  };
  return {
    ok: false,
    status: null,
    data: null,
    quota: fallbackQuota,
    error: fallbackDetails.message,
    errorDetails: fallbackDetails,
  };
}

function findFirstNumber(obj: Record<string, unknown>, keys: string[]): number | null {
  for (const key of keys) {
    const val = toFiniteNumber(obj[key]);
    if (val !== null) return val;
  }
  return null;
}

function findFirstString(obj: Record<string, unknown>, keys: string[]): string | null {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === "string" && val.trim()) return val.trim();
  }
  return null;
}

/**
 * Calls APIVoid v2 Account Info API (`POST https://api.apivoid.com/v2/account-info`).
 * Consumes 0 credits.
 */
export async function fetchApiVoidAccountInfo(apiKey: string): Promise<ApiVoidAccountInfoParsed> {
  const resp = await callApiVoidEndpoint<Record<string, unknown>>({
    endpoint: "https://api.apivoid.com/v2/account-info",
    provider: "APIVoid Account Info",
    apiKey,
    payload: {},
    timeoutMs: 10000,
    maxRetries: 1,
  });

  if (!resp.ok || !resp.data) {
    return {
      ok: false,
      status: resp.status,
      authValid: false,
      planName: null,
      availableCredits: resp.quota.available,
      creditsUsed: resp.quota.call_usage,
      rawSummary: null,
      quota: resp.quota,
      error: resp.error ?? "APIVoid Account Info failed.",
      errorDetails: resp.errorDetails,
    };
  }

  const raw = resp.data;
  const nestedData = (raw.data && typeof raw.data === "object" ? raw.data : null) as Record<string, unknown> | null;
  const sub = (raw.subscription && typeof raw.subscription === "object"
    ? raw.subscription
    : nestedData?.subscription && typeof nestedData.subscription === "object"
    ? nestedData.subscription
    : null) as Record<string, unknown> | null;
  const creditsObj = (raw.credits && typeof raw.credits === "object"
    ? raw.credits
    : nestedData?.credits && typeof nestedData.credits === "object"
    ? nestedData.credits
    : null) as Record<string, unknown> | null;

  const merged: Record<string, unknown> = {
    ...(nestedData ?? {}),
    ...(sub ?? {}),
    ...(creditsObj ?? {}),
    ...raw,
  };

  const usageDaily = ((raw.usage_stats as Record<string, unknown> | undefined)?.daily as Record<string, unknown> | undefined) ?? null;

  const availableCredits =
    findFirstNumber(merged, [
      "remained",
      "credits_remaining",
      "available_credits",
      "remaining_credits",
      "credits_available",
      "available",
      "remaining",
    ]) ??
    (creditsObj ? findFirstNumber(creditsObj, ["remained", "remaining", "available", "left", "balance"]) : null) ??
    resp.quota.available;

  const creditsUsed =
    findFirstNumber(merged, ["credits_used", "used_credits", "call_usage", "used"]) ??
    (creditsObj ? findFirstNumber(creditsObj, ["used", "consumed"]) : null) ??
    (usageDaily ? toFiniteNumber(usageDaily.total) : null) ??
    resp.quota.call_usage;

  const planName =
    findFirstString(merged, ["plan", "plan_name", "subscription_name", "tier", "package"]) ??
    (sub ? findFirstString(sub, ["name", "plan", "status"]) : null);

  return {
    ok: true,
    status: resp.status,
    authValid: true,
    planName,
    availableCredits,
    creditsUsed,
    rawSummary: raw,
    quota: resp.quota,
    error: null,
    errorDetails: null,
  };
}

/**
 * Calls APIVoid v2 Parked Domain API (`POST https://api.apivoid.com/v2/parked-domain`).
 */
export async function fetchApiVoidParkedDomain(
  apiKey: string,
  rawDomain: string,
  options?: { timeoutMs?: number; maxRetries?: number },
): Promise<ApiVoidParkedParsed> {
  const endpoint = "https://api.apivoid.com/v2/parked-domain";
  const host = normalizeApiVoidHost(rawDomain);
  if (!host) {
    const emptyQuota = parseServiceQuotaHeader(null, null);
    const details: ApiVoidErrorDetails = {
      code: "invalid_host",
      endpoint,
      timestamp: new Date().toISOString(),
      http_status: null,
      api_message: null,
      message: "Invalid domain hostname for APIVoid Parked Domain lookup.",
      quota: emptyQuota,
    };
    return {
      ok: false,
      status: null,
      host: null,
      parkedDomain: null,
      aRecordsFound: null,
      nsRecordsFound: null,
      mxRecordsFound: null,
      txtRecordsFound: null,
      elapsedMs: null,
      quota: emptyQuota,
      error: details.message,
      errorDetails: details,
    };
  }

  const resp = await callApiVoidEndpoint<ApiVoidParkedResponse>({
    endpoint,
    provider: "APIVoid Parked Domain",
    apiKey,
    payload: { host },
    timeoutMs: options?.timeoutMs ?? 10000,
    maxRetries: options?.maxRetries ?? 1,
  });

  if (!resp.ok || !resp.data) {
    return {
      ok: false,
      status: resp.status,
      host,
      parkedDomain: null,
      aRecordsFound: null,
      nsRecordsFound: null,
      mxRecordsFound: null,
      txtRecordsFound: null,
      elapsedMs: null,
      quota: resp.quota,
      error: resp.error ?? "APIVoid Parked Domain request failed.",
      errorDetails: resp.errorDetails,
    };
  }

  const d = resp.data;
  // Never coerce a missing parked_domain boolean into false ("Parked: No")
  if (typeof d.parked_domain !== "boolean") {
    const details: ApiVoidErrorDetails = {
      code: "invalid_response",
      endpoint,
      timestamp: new Date().toISOString(),
      http_status: resp.status,
      api_message: null,
      message: "APIVoid Parked Domain returned an incomplete payload without a boolean parked_domain field.",
      quota: resp.quota,
    };
    return {
      ok: false,
      status: resp.status,
      host: typeof d.host === "string" ? d.host : host,
      parkedDomain: null,
      aRecordsFound: typeof d.a_records_found === "boolean" ? d.a_records_found : null,
      nsRecordsFound: typeof d.ns_records_found === "boolean" ? d.ns_records_found : null,
      mxRecordsFound: typeof d.mx_records_found === "boolean" ? d.mx_records_found : null,
      txtRecordsFound: typeof d.txt_records_found === "boolean" ? d.txt_records_found : null,
      elapsedMs: toFiniteNumber(d.elapsed_ms),
      quota: resp.quota,
      error: details.message,
      errorDetails: details,
    };
  }

  return {
    ok: true,
    status: resp.status,
    host: typeof d.host === "string" ? d.host : host,
    parkedDomain: d.parked_domain,
    aRecordsFound: typeof d.a_records_found === "boolean" ? d.a_records_found : null,
    nsRecordsFound: typeof d.ns_records_found === "boolean" ? d.ns_records_found : null,
    mxRecordsFound: typeof d.mx_records_found === "boolean" ? d.mx_records_found : null,
    txtRecordsFound: typeof d.txt_records_found === "boolean" ? d.txt_records_found : null,
    elapsedMs: toFiniteNumber(d.elapsed_ms),
    quota: resp.quota,
    error: null,
    errorDetails: null,
  };
}
