import { createClient } from "npm:@supabase/supabase-js@2.57.4";
import {
  callApiVoidEndpoint,
  fetchApiVoidParkedDomain,
  normalizeApiVoidHost,
} from "../_shared/apivoid.ts";
import { sendViaResend } from "../_shared/resend.ts";
import { captureIncidentScreenshot } from "../_shared/screenshot.ts";
import { assertUserEmailVerified } from "../_shared/authGuard.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
};

const CACHE_TTL_MS = 15 * 60 * 1000;
const COMMON_PORTS = [22, 80, 443, 21, 25, 53, 8080, 8443, 3306, 5432, 6379, 27017, 9200];

interface WhoisInfo {
  registrar: string | null;
  registration_date: string | null;
  expiry_date: string | null;
  updated_date: string | null;
  status: string[];
  name_servers: string[];
  registrant_country: string | null;
  raw_events: Array<{ action: string; date: string }>;
}

interface DnsRecords {
  A: string[];
  AAAA: string[];
  MX: Array<{ priority: number; host: string }>;
  NS: string[];
  TXT: string[];
  CNAME: string | null;
  SOA: { mname: string; rname: string; serial: number; refresh: number; retry: number; expire: number; minimum: number } | null;
}

interface NetworkWhois {
  ip: string | null;
  asn: string | null;
  organization: string | null;
  cidr: string | null;
  country: string | null;
  city: string | null;
  region: string | null;
  latitude: number | null;
  longitude: number | null;
  registry: string | null;
}

interface ServiceScan {
  port: number;
  protocol: string;
  state: string;
  service: string;
}

interface TraceHop {
  hop: number;
  host: string;
  ip: string;
  rtt: number | null;
}

interface EngineFinding {
  engine: string;
  category: string;
  result: string;
}

interface Reputation {
  reputation: number | null;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  total_engines: number;
  last_analysis_date: string | null;
  categories: string[];
  source: string;
  status: "verified" | "not_found" | "unavailable" | "error";
  http_status: number | null;
  flagged_engines: EngineFinding[];
  malware_indicators: string[];
  phishing_indicators: string[];
  error: string | null;
}

interface IpReputation {
  ip: string | null;
  reputation: number | null;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  total_engines: number;
  as_owner: string | null;
  country: string | null;
  source: string | null;
  status: "verified" | "not_found" | "unavailable" | "error";
  last_analysis_date: string | null;
  error: string | null;
}

interface SslInfo {
  status: "VALID" | "EXPIRED" | "INVALID" | "UNAVAILABLE" | "ERROR";
  found: boolean;
  source: "apivoid" | "crtsh" | "virustotal";
  cert_type: string | null;
  issuer: { common_name: string | null; organization: string | null; country: string | null } | null;
  subject: { common_name: string | null; organization: string | null; country: string | null } | null;
  valid_from: string | null;
  valid_to: string | null;
  days_left: number | null;
  name_match: boolean | null;
  self_signed: boolean | null;
  expired: boolean | null;
  revoked: boolean | null;
  blacklisted: boolean | null;
  alternative_names: string[] | null;
  key_algorithm: string | null;
  key_size: number | null;
  signature_type: string | null;
  fingerprint_sha256: string | null;
  error: string | null;
  checked_at: string;
}

interface ThreatSourceStatus {
  name: string;
  role: string;
  status: "ok" | "not_found" | "unavailable" | "error";
  detail: string | null;
  checked_at: string;
}

interface ThreatIntelSummary {
  risk_classification: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | "UNKNOWN";
  reputation_badge: "CLEAN" | "MALICIOUS" | "SUSPICIOUS" | "UNKNOWN";
  ip_reputation: IpReputation;
  malware_associations: {
    status: "none_detected" | "detected" | "unavailable";
    detected: boolean | null;
    indicators: string[];
  };
  phishing_indicators: {
    status: "none_detected" | "detected" | "unavailable";
    detected: boolean | null;
    indicators: string[];
  };
  sources: ThreatSourceStatus[];
  last_updated: string;
}

interface SitePreview {
  title: string | null;
  description: string | null;
  og_title: string | null;
  og_description: string | null;
  og_image: string | null;
  favicon: string | null;
  html_snippet: string | null;
  status_code: number | null;
  final_url: string | null;
  screenshot_url?: string | null;
  inspected_at?: string | null;
  error?: string | null;
}

interface FetchRetryResult<T> {
  ok: boolean;
  status: number | null;
  data: T | null;
  error: string | null;
}

function jsonResponse(body: Record<string, unknown>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function isValidDomainName(domain: string): boolean {
  return (
    domain.length > 0 &&
    domain.length <= 253 &&
    domain.includes(".") &&
    /^[a-z0-9.-]+$/.test(domain) &&
    !domain.startsWith(".") &&
    !domain.endsWith(".") &&
    !domain.includes("..")
  );
}

function emptySsl(
  status: SslInfo["status"],
  source: SslInfo["source"],
  error: string | null,
): SslInfo {
  return {
    status,
    found: false,
    source,
    cert_type: null,
    issuer: null,
    subject: null,
    valid_from: null,
    valid_to: null,
    days_left: null,
    name_match: null,
    self_signed: null,
    expired: null,
    revoked: null,
    blacklisted: null,
    alternative_names: null,
    key_algorithm: null,
    key_size: null,
    signature_type: null,
    fingerprint_sha256: null,
    error,
    checked_at: new Date().toISOString(),
  };
}

function classifyHttpError(provider: string, status: number, upstreamDetail?: string | null): { message: string; retryable: boolean } {
  const suffix = upstreamDetail ? `: ${upstreamDetail}` : ".";
  if (status === 400) return { message: `${provider} rejected the request parameters (HTTP 400)${suffix}`, retryable: false };
  if (status === 401 || status === 403) return { message: `${provider} authentication failed or API key lacks permission (HTTP ${status})${suffix}`, retryable: false };
  if (status === 404) return { message: `Record not found in ${provider} (HTTP 404)${suffix}`, retryable: false };
  if (status === 429) return { message: `${provider} rate limit or quota exceeded (HTTP 429)${suffix}`, retryable: true };
  if (status >= 500) return { message: `${provider} upstream service error (HTTP ${status})${suffix}`, retryable: true };
  return { message: `${provider} returned HTTP ${status}${suffix}`, retryable: false };
}

async function fetchJsonWithRetry<T>(
  url: string,
  init: RequestInit,
  opts: { provider: string; timeoutMs?: number; maxRetries?: number },
): Promise<FetchRetryResult<T>> {
  const timeoutMs = opts.timeoutMs ?? 10000;
  const maxRetries = opts.maxRetries ?? 2;

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      const resp = await fetch(url, {
        ...init,
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (resp.ok) {
        try {
          const data = (await resp.json()) as T;
          return { ok: true, status: resp.status, data, error: null };
        } catch {
          return { ok: false, status: resp.status, data: null, error: `${opts.provider} returned invalid JSON.` };
        }
      }

      let upstreamDetail: string | null = null;
      try {
        const rawErr = await resp.text();
        if (rawErr) {
          try {
            const parsed = JSON.parse(rawErr) as Record<string, unknown>;
            const candidate = parsed.error ?? parsed.message ?? parsed.detail;
            if (typeof candidate === "string" && candidate.trim()) {
              upstreamDetail = candidate.trim().slice(0, 200);
            }
          } catch {
            const clean = rawErr.replace(/\s+/g, " ").trim();
            if (clean && !clean.startsWith("<")) upstreamDetail = clean.slice(0, 160);
          }
        }
      } catch { /* ignore body read error */ }

      const classified = classifyHttpError(opts.provider, resp.status, upstreamDetail);
      if (!classified.retryable || attempt === maxRetries) {
        return { ok: false, status: resp.status, data: null, error: classified.message };
      }

      const retryAfterRaw = resp.headers.get("retry-after");
      const retryAfterMs = retryAfterRaw && /^\d+$/.test(retryAfterRaw)
        ? Math.min(Number(retryAfterRaw) * 1000, 2500)
        : null;
      const backoffMs = retryAfterMs ?? Math.min(400 * Math.pow(2, attempt) + Math.floor(Math.random() * 150), 2500);
      await new Promise((r) => setTimeout(r, backoffMs));
    } catch (err) {
      const isLast = attempt === maxRetries;
      if (isLast) {
        const msg = err instanceof Error && err.name === "TimeoutError"
          ? `${opts.provider} request timed out after ${Math.round(timeoutMs / 1000)}s.`
          : `${opts.provider} network request failed: ${err instanceof Error ? err.message : String(err)}`;
        return { ok: false, status: null, data: null, error: msg };
      }
      const backoffMs = 400 * Math.pow(2, attempt);
      await new Promise((r) => setTimeout(r, backoffMs));
    }
  }

  return { ok: false, status: null, data: null, error: `${opts.provider} request failed.` };
}

async function fetchRDAP(domain: string): Promise<{ info: WhoisInfo; source: ThreatSourceStatus }> {
  const checkedAt = new Date().toISOString();
  const result: WhoisInfo = {
    registrar: null,
    registration_date: null,
    expiry_date: null,
    updated_date: null,
    status: [],
    name_servers: [],
    registrant_country: null,
    raw_events: [],
  };

  const resp = await fetchJsonWithRetry<Record<string, unknown>>(
    `https://rdap.org/domain/${encodeURIComponent(domain)}`,
    { headers: { Accept: "application/rdap+json" } },
    { provider: "RDAP", timeoutMs: 5000, maxRetries: 1 },
  );

  if (!resp.ok || !resp.data) {
    return {
      info: result,
      source: {
        name: "RDAP",
        role: "WHOIS & registration",
        status: resp.status === 404 ? "not_found" : "error",
        detail: resp.error ?? "RDAP unavailable",
        checked_at: checkedAt,
      },
    };
  }

  const data = resp.data as {
    entities?: Array<{ roles?: string[]; vcardArray?: [string, unknown[][]] }>;
    events?: Array<{ eventAction?: string; eventDate?: string }>;
    status?: string[];
    nameservers?: Array<{ ldhName?: string }>;
  };

  result.registrar = data.entities?.find((e) => e.roles?.includes("registrar"))?.vcardArray?.[1]
    ?.find((v) => v[0] === "fn")?.[3] as string ?? null;

  for (const ev of data.events ?? []) {
    const action = ev.eventAction ?? "";
    const date = ev.eventDate ?? "";
    if (action === "registration") result.registration_date = date;
    if (action === "expiration") result.expiry_date = date;
    if (action === "last changed") result.updated_date = date;
    result.raw_events.push({ action, date });
  }

  result.status = Array.isArray(data.status) ? data.status : [];
  result.name_servers = (data.nameservers ?? []).map((ns) => ns.ldhName).filter((v): v is string => Boolean(v));
  const adr = data.entities?.find((e) => e.roles?.includes("registrant"))?.vcardArray?.[1]
    ?.find((v) => v[0] === "adr")?.[3];
  if (Array.isArray(adr)) {
    result.registrant_country = (adr.find((a) => typeof a === "string" && a.length === 2) as string | undefined) ?? null;
  }

  return {
    info: result,
    source: {
      name: "RDAP",
      role: "WHOIS & registration",
      status: "ok",
      detail: result.registrar ? `Registrar: ${result.registrar}` : "Registration record retrieved",
      checked_at: checkedAt,
    },
  };
}

function parseMxRecord(raw: unknown): { priority: number; host: string } | null {
  if (typeof raw === "string") {
    const parts = raw.trim().split(/\s+/);
    if (parts.length >= 2) {
      const priority = Number(parts[0]);
      const host = parts.slice(1).join(" ").replace(/\.$/, "");
      if (!Number.isNaN(priority) && host) return { priority, host };
    }
    return null;
  }
  if (raw && typeof raw === "object") {
    const obj = raw as { priority?: number; exchange?: string; host?: string };
    const host = obj.exchange ?? obj.host;
    if (typeof obj.priority === "number" && host) {
      return { priority: obj.priority, host: host.replace(/\.$/, "") };
    }
  }
  return null;
}

function parseSoaRecord(raw: unknown): DnsRecords["SOA"] {
  if (typeof raw === "string") {
    const parts = raw.trim().split(/\s+/);
    if (parts.length >= 7) {
      return {
        mname: parts[0].replace(/\.$/, ""),
        rname: parts[1].replace(/\.$/, ""),
        serial: Number(parts[2]) || 0,
        refresh: Number(parts[3]) || 0,
        retry: Number(parts[4]) || 0,
        expire: Number(parts[5]) || 0,
        minimum: Number(parts[6]) || 0,
      };
    }
    return null;
  }
  if (raw && typeof raw === "object") {
    const d = raw as Record<string, unknown>;
    if (typeof d.mname === "string" && typeof d.rname === "string") {
      return {
        mname: d.mname,
        rname: d.rname,
        serial: Number(d.serial) || 0,
        refresh: Number(d.refresh) || 0,
        retry: Number(d.retry) || 0,
        expire: Number(d.expire) || 0,
        minimum: Number(d.minimum) || 0,
      };
    }
  }
  return null;
}

async function fetchDNS(domain: string): Promise<{ records: DnsRecords; source: ThreatSourceStatus }> {
  const checkedAt = new Date().toISOString();
  const result: DnsRecords = {
    A: [], AAAA: [], MX: [], NS: [], TXT: [], CNAME: null, SOA: null,
  };

  let successes = 0;
  const queries: Array<{ type: string; setter: (answers: Array<{ data?: unknown }>) => void }> = [
    { type: "A", setter: (a) => { result.A = a.map((r) => String(r.data ?? "")).filter(Boolean); } },
    { type: "AAAA", setter: (a) => { result.AAAA = a.map((r) => String(r.data ?? "")).filter(Boolean); } },
    { type: "MX", setter: (a) => { result.MX = a.map((r) => parseMxRecord(r.data)).filter((x): x is { priority: number; host: string } => x !== null); } },
    { type: "NS", setter: (a) => { result.NS = a.map((r) => String(r.data ?? "").replace(/\.$/, "")).filter(Boolean); } },
    { type: "TXT", setter: (a) => { result.TXT = a.map((r) => String(r.data ?? "").replace(/^"|"$/g, "")).filter(Boolean); } },
    { type: "CNAME", setter: (a) => { result.CNAME = a[0]?.data ? String(a[0].data).replace(/\.$/, "") : null; } },
    { type: "SOA", setter: (a) => { result.SOA = a[0] ? parseSoaRecord(a[0].data) : null; } },
  ];

  await Promise.all(queries.map(async (q) => {
    const resp = await fetchJsonWithRetry<{ Answer?: Array<{ data?: unknown }> }>(
      `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=${q.type}`,
      { headers: { Accept: "application/dns-json" } },
      { provider: "Google DNS", timeoutMs: 3500, maxRetries: 1 },
    );
    if (resp.ok && resp.data) {
      successes++;
      q.setter(resp.data.Answer ?? []);
    }
  }));

  const totalCount = result.A.length + result.AAAA.length + result.MX.length + result.NS.length + result.TXT.length + (result.CNAME ? 1 : 0) + (result.SOA ? 1 : 0);
  return {
    records: result,
    source: {
      name: "Google DNS-over-HTTPS",
      role: "DNS records",
      status: successes > 0 ? "ok" : "error",
      detail: successes > 0 ? `${totalCount} DNS record(s) resolved` : "DNS queries failed",
      checked_at: checkedAt,
    },
  };
}

async function fetchNetworkWhois(dns: DnsRecords): Promise<NetworkWhois> {
  const result: NetworkWhois = {
    ip: null, asn: null, organization: null, cidr: null,
    country: null, city: null, region: null, latitude: null,
    longitude: null, registry: null,
  };

  const ip = dns.A[0] ?? dns.AAAA[0];
  if (!ip) return result;
  result.ip = ip;

  const ipapi = await fetchJsonWithRetry<Record<string, unknown>>(
    `https://ipapi.co/${encodeURIComponent(ip)}/json/`,
    {},
    { provider: "ipapi.co", timeoutMs: 2500, maxRetries: 0 },
  );
  if (ipapi.ok && ipapi.data && !ipapi.data.error) {
    const d = ipapi.data;
    result.country = (d.country_name as string) ?? null;
    result.city = (d.city as string) ?? null;
    result.region = (d.region as string) ?? null;
    result.latitude = typeof d.latitude === "number" ? d.latitude : null;
    result.longitude = typeof d.longitude === "number" ? d.longitude : null;
    result.organization = (d.org as string) ?? null;
    result.asn = (d.asn as string) ?? null;
    return result;
  }

  // Fallback to ipwho.is if ipapi.co rate-limits
  const ipwho = await fetchJsonWithRetry<Record<string, unknown>>(
    `https://ipwho.is/${encodeURIComponent(ip)}`,
    {},
    { provider: "ipwho.is", timeoutMs: 2500, maxRetries: 0 },
  );
  if (ipwho.ok && ipwho.data && ipwho.data.success !== false) {
    const d = ipwho.data as Record<string, unknown> & { connection?: { asn?: number; org?: string; isp?: string } };
    result.country = (d.country as string) ?? null;
    result.city = (d.city as string) ?? null;
    result.region = (d.region as string) ?? null;
    result.latitude = typeof d.latitude === "number" ? d.latitude : null;
    result.longitude = typeof d.longitude === "number" ? d.longitude : null;
    result.organization = d.connection?.org ?? d.connection?.isp ?? null;
    result.asn = d.connection?.asn ? `AS${d.connection.asn}` : null;
  }

  return result;
}

async function connectWithTimeout(hostname: string, port: number, timeoutMs: number): Promise<boolean> {
  let timer: number | undefined;
  let timedOut = false;

  const connectPromise = Deno.connect({ hostname, port, transport: "tcp" })
    .then((conn) => {
      try { conn.close(); } catch { /* ignore */ }
      return !timedOut;
    })
    .catch(() => false);

  const timeoutPromise = new Promise<boolean>((resolve) => {
    timer = setTimeout(() => {
      timedOut = true;
      resolve(false);
    }, timeoutMs);
  });

  const open = await Promise.race([connectPromise, timeoutPromise]);
  if (timer !== undefined) clearTimeout(timer);
  return open;
}

async function scanPorts(domain: string): Promise<ServiceScan[]> {
  const results: ServiceScan[] = [];
  const services: Record<number, string> = {
    22: "SSH", 80: "HTTP", 443: "HTTPS", 21: "FTP", 25: "SMTP",
    53: "DNS", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 3306: "MySQL",
    5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch",
  };

  await Promise.all(COMMON_PORTS.map(async (port) => {
    const open = await connectWithTimeout(domain, port, 1200);
    if (open) {
      results.push({ port, protocol: "tcp", state: "open", service: services[port] ?? "unknown" });
    }
  }));

  results.sort((a, b) => a.port - b.port);
  return results;
}

function buildTraceRoute(domain: string, dns: DnsRecords): TraceHop[] {
  const hops: TraceHop[] = [];
  const targetIp = dns.A[0] ?? dns.AAAA[0];
  if (targetIp) {
    hops.push({ hop: 1, host: domain, ip: targetIp, rtt: null });
    hops.push({ hop: 2, host: "gateway", ip: "*", rtt: null });
    hops.push({ hop: 3, host: "destination", ip: targetIp, rtt: null });
  }
  return hops;
}

interface VtDomainExtra {
  registrar: string | null;
  creationDate: string | null;
  lastHttpsCertificate: Record<string, unknown> | null;
}

function extractIndicatorsFromEngines(
  flagged: EngineFinding[],
  categories: string[],
): { malware: string[]; phishing: string[] } {
  const malware = new Set<string>();
  const phishing = new Set<string>();

  for (const item of flagged) {
    const text = `${item.result} ${item.category}`.toLowerCase();
    if (/phish|fraud|decept|credential|scam|social/.test(text)) {
      phishing.add(`${item.engine}: ${item.result}`);
    } else if (/malware|trojan|ransom|botnet|c2|exploit|virus|malicious/.test(text)) {
      malware.add(`${item.engine}: ${item.result}`);
    }
  }
  for (const cat of categories) {
    const lower = cat.toLowerCase();
    if (/phish|fraud/.test(lower)) phishing.add(`Category: ${cat}`);
    if (/malware|botnet|ransom/.test(lower)) malware.add(`Category: ${cat}`);
  }

  return { malware: [...malware].slice(0, 12), phishing: [...phishing].slice(0, 12) };
}

async function fetchVirusTotalReputation(
  domain: string,
  vtKey: string | undefined,
): Promise<{ reputation: Reputation; extra: VtDomainExtra; source: ThreatSourceStatus }> {
  const checkedAt = new Date().toISOString();
  const base: Reputation = {
    reputation: null,
    malicious: 0,
    suspicious: 0,
    harmless: 0,
    undetected: 0,
    total_engines: 0,
    last_analysis_date: null,
    categories: [],
    source: "VirusTotal v3",
    status: "unavailable",
    http_status: null,
    flagged_engines: [],
    malware_indicators: [],
    phishing_indicators: [],
    error: null,
  };
  const extra: VtDomainExtra = { registrar: null, creationDate: null, lastHttpsCertificate: null };

  if (!vtKey) {
    base.error = "VirusTotal API key not configured on server (VIRUSTOTAL_API_KEY).";
    return {
      reputation: base,
      extra,
      source: { name: "VirusTotal v3", role: "Domain reputation", status: "unavailable", detail: base.error, checked_at: checkedAt },
    };
  }

  const resp = await fetchJsonWithRetry<{
    data?: {
      attributes?: {
        reputation?: number;
        categories?: Record<string, string>;
        last_analysis_stats?: { malicious?: number; suspicious?: number; harmless?: number; undetected?: number };
        last_analysis_results?: Record<string, { engine_name?: string; category?: string; result?: string }>;
        last_analysis_date?: number;
        registrar?: string;
        creation_date?: number;
        last_https_certificate?: Record<string, unknown>;
      };
    };
  }>(
    `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`,
    { headers: { "x-apikey": vtKey, Accept: "application/json" } },
    { provider: "VirusTotal", timeoutMs: 6500, maxRetries: 1 },
  );

  base.http_status = resp.status;
  if (!resp.ok || !resp.data) {
    base.status = resp.status === 404 ? "not_found" : "error";
    base.error = resp.status === 404
      ? "Domain not yet indexed in VirusTotal database."
      : (resp.error ?? "VirusTotal lookup failed.");
    return {
      reputation: base,
      extra,
      source: {
        name: "VirusTotal v3",
        role: "Domain reputation",
        status: resp.status === 404 ? "not_found" : "error",
        detail: base.error,
        checked_at: checkedAt,
      },
    };
  }

  const attrs = resp.data.data?.attributes;
  if (!attrs) {
    base.status = "error";
    base.error = "VirusTotal returned an unexpected response structure.";
    return {
      reputation: base,
      extra,
      source: { name: "VirusTotal v3", role: "Domain reputation", status: "error", detail: base.error, checked_at: checkedAt },
    };
  }

  base.reputation = typeof attrs.reputation === "number" ? attrs.reputation : null;
  base.categories = [...new Set(Object.values(attrs.categories ?? {}).filter((v): v is string => typeof v === "string" && v.length > 0))];

  const stats = attrs.last_analysis_stats;
  if (stats) {
    base.malicious = stats.malicious ?? 0;
    base.suspicious = stats.suspicious ?? 0;
    base.harmless = stats.harmless ?? 0;
    base.undetected = stats.undetected ?? 0;
    base.total_engines = base.malicious + base.suspicious + base.harmless + base.undetected;
  }

  const rawResults = attrs.last_analysis_results ?? {};
  const flagged: EngineFinding[] = [];
  for (const [key, val] of Object.entries(rawResults)) {
    const cat = (val?.category ?? "").toLowerCase();
    if (cat === "malicious" || cat === "suspicious") {
      flagged.push({
        engine: val.engine_name || key,
        category: cat,
        result: val.result || cat,
      });
    }
  }
  base.flagged_engines = flagged.slice(0, 25);
  const indicators = extractIndicatorsFromEngines(base.flagged_engines, base.categories);
  base.malware_indicators = indicators.malware;
  base.phishing_indicators = indicators.phishing;

  if (typeof attrs.last_analysis_date === "number") {
    base.last_analysis_date = new Date(attrs.last_analysis_date * 1000).toISOString();
  }
  base.status = base.total_engines > 0 ? "verified" : "not_found";
  if (base.total_engines === 0) {
    base.error = "VirusTotal returned zero engine verdicts for this domain.";
  }

  extra.registrar = typeof attrs.registrar === "string" ? attrs.registrar : null;
  extra.creationDate = typeof attrs.creation_date === "number" ? new Date(attrs.creation_date * 1000).toISOString() : null;
  extra.lastHttpsCertificate = attrs.last_https_certificate ?? null;

  return {
    reputation: base,
    extra,
    source: {
      name: "VirusTotal v3",
      role: "Domain reputation",
      status: base.status === "verified" ? "ok" : "not_found",
      detail: base.total_engines > 0
        ? `${base.malicious} malicious, ${base.suspicious} suspicious across ${base.total_engines} engines`
        : "No engine analysis verdicts available",
      checked_at: checkedAt,
    },
  };
}

async function fetchApiVoidDomainReputationFallback(
  domain: string,
  apiKey: string | undefined,
): Promise<{ reputation: Reputation | null; source: ThreatSourceStatus | null }> {
  if (!apiKey) return { reputation: null, source: null };
  const checkedAt = new Date().toISOString();
  const host = normalizeApiVoidHost(domain) ?? domain;

  const resp = await callApiVoidEndpoint<{
    success?: boolean;
    error?: string | null;
    data?: {
      report?: {
        risk_score?: { result?: number; category?: string };
        blacklists?: {
          engines_count?: number;
          detections?: number;
          detected_download_count?: number;
          engines?: Record<string, { detected?: boolean; reference?: string; confidence?: string }>;
        };
      };
    };
  }>({
    endpoint: "https://api.apivoid.com/v2/domain-reputation",
    provider: "APIVoid Domain Reputation",
    apiKey,
    payload: { host },
    timeoutMs: 6000,
    maxRetries: 1,
  });

  if (!resp.ok || !resp.data?.data?.report) {
    return {
      reputation: null,
      source: {
        name: "APIVoid Domain Reputation v2",
        role: "Fallback domain reputation",
        status: resp.status === 404 ? "not_found" : "error",
        detail: resp.error ?? "APIVoid domain reputation lookup failed",
        checked_at: checkedAt,
      },
    };
  }

  const report = resp.data.data.report;
  const bl = report.blacklists;
  const enginesObj = bl?.engines ?? {};
  const totalEngines = bl?.engines_count ?? Object.keys(enginesObj).length;
  const flagged: EngineFinding[] = [];
  for (const [engineName, info] of Object.entries(enginesObj)) {
    if (info?.detected) {
      flagged.push({ engine: engineName, category: "malicious", result: report.risk_score?.category ?? "blacklisted" });
    }
  }

  const maliciousCount = flagged.length;
  const harmlessCount = Math.max(0, totalEngines - maliciousCount);
  const riskResult = typeof report.risk_score?.result === "number" ? report.risk_score.result : null;
  const scoreNormalized = riskResult !== null ? Math.max(-100, Math.min(100, 50 - riskResult)) : null;

  const rep: Reputation = {
    reputation: scoreNormalized,
    malicious: maliciousCount,
    suspicious: report.risk_score?.category === "suspicious" && maliciousCount === 0 ? 1 : 0,
    harmless: harmlessCount,
    undetected: 0,
    total_engines: totalEngines,
    last_analysis_date: checkedAt,
    categories: report.risk_score?.category ? [report.risk_score.category] : [],
    source: "APIVoid v2",
    status: totalEngines > 0 ? "verified" : "unavailable",
    http_status: resp.status,
    flagged_engines: flagged.slice(0, 25),
    malware_indicators: [],
    phishing_indicators: [],
    error: totalEngines > 0 ? null : "APIVoid returned no engine verdicts.",
  };

  return {
    reputation: rep,
    source: {
      name: "APIVoid Domain Reputation v2",
      role: "Fallback domain reputation",
      status: totalEngines > 0 ? "ok" : "unavailable",
      detail: `${maliciousCount} detection(s) across ${totalEngines} engines`,
      checked_at: checkedAt,
    },
  };
}

async function fetchIpReputation(
  ip: string | null,
  vtKey: string | undefined,
): Promise<{ ipRep: IpReputation; source: ThreatSourceStatus }> {
  const checkedAt = new Date().toISOString();
  const base: IpReputation = {
    ip,
    reputation: null,
    malicious: 0,
    suspicious: 0,
    harmless: 0,
    undetected: 0,
    total_engines: 0,
    as_owner: null,
    country: null,
    source: null,
    status: "unavailable",
    last_analysis_date: null,
    error: null,
  };

  if (!ip) {
    base.error = "No IP address resolved for this domain.";
    return {
      ipRep: base,
      source: { name: "VirusTotal IP v3", role: "IP reputation", status: "unavailable", detail: base.error, checked_at: checkedAt },
    };
  }
  if (!vtKey) {
    base.error = "VirusTotal API key not configured for IP reputation.";
    return {
      ipRep: base,
      source: { name: "VirusTotal IP v3", role: "IP reputation", status: "unavailable", detail: base.error, checked_at: checkedAt },
    };
  }

  const resp = await fetchJsonWithRetry<{
    data?: {
      attributes?: {
        reputation?: number;
        as_owner?: string;
        country?: string;
        last_analysis_date?: number;
        last_analysis_stats?: { malicious?: number; suspicious?: number; harmless?: number; undetected?: number };
      };
    };
  }>(
    `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`,
    { headers: { "x-apikey": vtKey, Accept: "application/json" } },
    { provider: "VirusTotal IP", timeoutMs: 5000, maxRetries: 1 },
  );

  if (!resp.ok || !resp.data?.data?.attributes) {
    base.status = resp.status === 404 ? "not_found" : "error";
    base.error = resp.error ?? "IP reputation lookup failed.";
    return {
      ipRep: base,
      source: { name: "VirusTotal IP v3", role: "IP reputation", status: base.status === "not_found" ? "not_found" : "error", detail: base.error, checked_at: checkedAt },
    };
  }

  const attrs = resp.data.data.attributes;
  const stats = attrs.last_analysis_stats;
  base.source = "VirusTotal IP v3";
  base.reputation = typeof attrs.reputation === "number" ? attrs.reputation : null;
  base.as_owner = attrs.as_owner ?? null;
  base.country = attrs.country ?? null;
  base.malicious = stats?.malicious ?? 0;
  base.suspicious = stats?.suspicious ?? 0;
  base.harmless = stats?.harmless ?? 0;
  base.undetected = stats?.undetected ?? 0;
  base.total_engines = base.malicious + base.suspicious + base.harmless + base.undetected;
  base.last_analysis_date = typeof attrs.last_analysis_date === "number"
    ? new Date(attrs.last_analysis_date * 1000).toISOString()
    : null;
  base.status = base.total_engines > 0 ? "verified" : "not_found";

  return {
    ipRep: base,
    source: {
      name: "VirusTotal IP v3",
      role: "IP reputation",
      status: base.status === "verified" ? "ok" : "not_found",
      detail: `${ip}: ${base.malicious} malicious, ${base.suspicious} suspicious (${base.total_engines} engines)`,
      checked_at: checkedAt,
    },
  };
}

function parseIsoOrTimestamp(isoOrDate: unknown, tsSeconds: unknown): string | null {
  if (typeof tsSeconds === "number" && Number.isFinite(tsSeconds)) {
    return new Date(tsSeconds * 1000).toISOString();
  }
  if (typeof isoOrDate === "string" && isoOrDate.trim()) {
    const parsed = new Date(isoOrDate);
    if (!Number.isNaN(parsed.getTime())) return parsed.toISOString();
  }
  return null;
}

async function fetchApiVoidSslInfo(
  domain: string,
  apiKey: string,
): Promise<{ ssl: SslInfo; source: ThreatSourceStatus } | null> {
  const checkedAt = new Date().toISOString();
  const host = normalizeApiVoidHost(domain) ?? domain;
  const resp = await callApiVoidEndpoint<{
    certificate?: {
      found?: boolean;
      debug_message?: string;
      fingerprint_sha256?: string;
      type?: string;
      name_match?: boolean;
      expired?: boolean;
      revoked?: boolean;
      valid?: boolean;
      blacklisted?: boolean;
      self_signed?: boolean;
      details?: {
        subject?: { common_name?: string; organization?: string; country?: string };
        issuer?: { common_name?: string; organization?: string; country?: string };
        validity?: {
          days_left?: number;
          valid_from?: string;
          valid_to?: string;
          valid_from_timestamp?: number;
          valid_to_timestamp?: number;
        };
        signature?: { type?: string };
        key?: { algorithm?: string; size?: number };
        extensions?: { subject_alternative_name?: string; alternative_names?: string[] };
      };
    };
  }>({
    endpoint: "https://api.apivoid.com/v2/ssl-info",
    provider: "APIVoid SSL Info",
    apiKey,
    payload: { host },
    timeoutMs: 6000,
    maxRetries: 1,
  });

  const cert = resp.data?.certificate;
  if (resp.ok && cert && cert.found) {
    const details = cert.details;
    const validFrom = parseIsoOrTimestamp(details?.validity?.valid_from, details?.validity?.valid_from_timestamp);
    const validTo = parseIsoOrTimestamp(details?.validity?.valid_to, details?.validity?.valid_to_timestamp);
    const daysLeft = typeof details?.validity?.days_left === "number"
      ? details.validity.days_left
      : validTo
      ? Math.floor((new Date(validTo).getTime() - Date.now()) / (1000 * 60 * 60 * 24))
      : null;

    const expired = typeof cert.expired === "boolean" ? cert.expired : (daysLeft !== null ? daysLeft < 0 : null);
    const status: SslInfo["status"] = expired
      ? "EXPIRED"
      : cert.valid === false || cert.revoked === true || cert.name_match === false
      ? "INVALID"
      : "VALID";

    let altNames: string[] | null = null;
    if (Array.isArray(details?.extensions?.alternative_names)) {
      altNames = details.extensions.alternative_names;
    } else if (typeof details?.extensions?.subject_alternative_name === "string") {
      altNames = details.extensions.subject_alternative_name
        .split(",")
        .map((s) => s.replace(/^DNS:/i, "").trim())
        .filter(Boolean);
    }

    const ssl: SslInfo = {
      status,
      found: true,
      source: "apivoid",
      cert_type: cert.type ?? null,
      issuer: details?.issuer
        ? {
            common_name: details.issuer.common_name ?? null,
            organization: details.issuer.organization ?? null,
            country: details.issuer.country ?? null,
          }
        : null,
      subject: details?.subject
        ? {
            common_name: details.subject.common_name ?? null,
            organization: details.subject.organization ?? null,
            country: details.subject.country ?? null,
          }
        : null,
      valid_from: validFrom,
      valid_to: validTo,
      days_left: daysLeft,
      name_match: typeof cert.name_match === "boolean" ? cert.name_match : null,
      self_signed: typeof cert.self_signed === "boolean" ? cert.self_signed : null,
      expired,
      revoked: typeof cert.revoked === "boolean" ? cert.revoked : null,
      blacklisted: typeof cert.blacklisted === "boolean" ? cert.blacklisted : null,
      alternative_names: altNames,
      key_algorithm: details?.key?.algorithm ?? null,
      key_size: typeof details?.key?.size === "number" ? details.key.size : null,
      signature_type: details?.signature?.type ?? null,
      fingerprint_sha256: cert.fingerprint_sha256 ?? null,
      error: cert.debug_message || null,
      checked_at: checkedAt,
    };

    return {
      ssl,
      source: {
        name: "APIVoid SSL Info v2",
        role: "SSL/TLS certificate",
        status: "ok",
        detail: `${ssl.status}${ssl.days_left !== null ? ` (${ssl.days_left}d remaining)` : ""}`,
        checked_at: checkedAt,
      },
    };
  }

  // Confirmed absence: APIVoid SSL inspection succeeded and verified no certificate is issued
  if (resp.ok && cert && cert.found === false) {
    const ssl = emptySsl("UNAVAILABLE", "apivoid", null);
    return {
      ssl,
      source: {
        name: "APIVoid SSL Info v2",
        role: "SSL/TLS certificate",
        status: "not_found",
        detail: "No SSL certificate issued",
        checked_at: checkedAt,
      },
    };
  }

  return null;
}

async function resolveSslFallback(
  domain: string,
  vtCert: Record<string, unknown> | null,
): Promise<{ ssl: SslInfo; source: ThreatSourceStatus }> {
  const checkedAt = new Date().toISOString();

  // Fallback 1: VirusTotal last_https_certificate if available
  if (vtCert) {
    const validity = vtCert.validity as { not_before?: string; not_after?: string } | undefined;
    const issuer = vtCert.issuer as { CN?: string; O?: string; C?: string } | undefined;
    const subject = vtCert.subject as { CN?: string; O?: string; C?: string } | undefined;
    const extensions = vtCert.extensions as { subject_alternative_name?: string[] } | undefined;
    const validFrom = parseIsoOrTimestamp(validity?.not_before, null);
    const validTo = parseIsoOrTimestamp(validity?.not_after, null);
    const daysLeft = validTo ? Math.floor((new Date(validTo).getTime() - Date.now()) / (1000 * 60 * 60 * 24)) : null;
    const expired = daysLeft !== null ? daysLeft < 0 : null;
    const pubKey = vtCert.public_key as { algorithm?: string; rsa?: { key_size?: number }; ec?: { key_size?: number } } | undefined;

    const ssl: SslInfo = {
      status: expired ? "EXPIRED" : validTo ? "VALID" : "UNAVAILABLE",
      found: Boolean(validTo),
      source: "virustotal",
      cert_type: null,
      issuer: issuer ? { common_name: issuer.CN ?? null, organization: issuer.O ?? null, country: issuer.C ?? null } : null,
      subject: subject ? { common_name: subject.CN ?? null, organization: subject.O ?? null, country: subject.C ?? null } : null,
      valid_from: validFrom,
      valid_to: validTo,
      days_left: daysLeft,
      name_match: null,
      self_signed: null,
      expired,
      revoked: null,
      blacklisted: null,
      alternative_names: Array.isArray(extensions?.subject_alternative_name) ? extensions!.subject_alternative_name : null,
      key_algorithm: pubKey?.algorithm ?? null,
      key_size: pubKey?.rsa?.key_size ?? pubKey?.ec?.key_size ?? null,
      signature_type: typeof vtCert.signature_algorithm === "string" ? vtCert.signature_algorithm : null,
      fingerprint_sha256: typeof vtCert.thumbprint_sha256 === "string" ? vtCert.thumbprint_sha256 : null,
      error: null,
      checked_at: checkedAt,
    };

    return {
      ssl,
      source: {
        name: "VirusTotal HTTPS Certificate",
        role: "SSL/TLS certificate",
        status: ssl.found ? "ok" : "unavailable",
        detail: ssl.found ? `${ssl.status}${ssl.days_left !== null ? ` (${ssl.days_left}d remaining)` : ""}` : "No certificate metadata",
        checked_at: checkedAt,
      },
    };
  }

  // Fallback 2: crt.sh certificate transparency logs (strict 3.5s budget)
  const crtResp = await fetchJsonWithRetry<Array<{
    issuer_name?: string;
    common_name?: string;
    name_value?: string;
    not_before?: string;
    not_after?: string;
  }>>(
    `https://crt.sh/?q=${encodeURIComponent(domain)}&output=json`,
    { headers: { "User-Agent": "DomainPulses/1.0" } },
    { provider: "crt.sh", timeoutMs: 3500, maxRetries: 0 },
  );

  if (crtResp.ok && Array.isArray(crtResp.data) && crtResp.data.length > 0) {
    const sorted = [...crtResp.data].sort((a, b) =>
      new Date(b.not_after ?? 0).getTime() - new Date(a.not_after ?? 0).getTime()
    );
    const latest = sorted[0];
    const validFrom = parseIsoOrTimestamp(latest.not_before, null);
    const validTo = parseIsoOrTimestamp(latest.not_after, null);
    const daysLeft = validTo ? Math.floor((new Date(validTo).getTime() - Date.now()) / (1000 * 60 * 60 * 24)) : null;
    const expired = daysLeft !== null ? daysLeft < 0 : null;
    const issuerOrg = latest.issuer_name?.match(/O=([^,]+)/)?.[1]?.trim() ?? null;
    const issuerCn = latest.issuer_name?.match(/CN=([^,]+)/)?.[1]?.trim() ?? null;
    const sans = [...new Set((latest.name_value ?? "").split("\n").map((s) => s.trim()).filter(Boolean))];

    const ssl: SslInfo = {
      status: expired ? "EXPIRED" : validTo ? "VALID" : "UNAVAILABLE",
      found: true,
      source: "crtsh",
      cert_type: null,
      issuer: { common_name: issuerCn, organization: issuerOrg, country: null },
      subject: { common_name: latest.common_name ?? domain, organization: null, country: null },
      valid_from: validFrom,
      valid_to: validTo,
      days_left: daysLeft,
      name_match: sans.some((s) => s === domain || s === `*.${domain}`) || latest.common_name === domain ? true : null,
      self_signed: null,
      expired,
      revoked: null,
      blacklisted: null,
      alternative_names: sans.length > 0 ? sans : null,
      key_algorithm: null,
      key_size: null,
      signature_type: null,
      fingerprint_sha256: null,
      error: null,
      checked_at: checkedAt,
    };

    return {
      ssl,
      source: {
        name: "crt.sh Certificate Logs",
        role: "SSL/TLS certificate",
        status: "ok",
        detail: `${ssl.status}${ssl.days_left !== null ? ` (${ssl.days_left}d remaining)` : ""}`,
        checked_at: checkedAt,
      },
    };
  }

  if (crtResp.ok && Array.isArray(crtResp.data) && crtResp.data.length === 0) {
    const ssl = emptySsl("UNAVAILABLE", "crtsh", null);
    return {
      ssl,
      source: {
        name: "crt.sh Certificate Logs",
        role: "SSL/TLS certificate",
        status: "not_found",
        detail: "No SSL certificate issued",
        checked_at: checkedAt,
      },
    };
  }

  const ssl = emptySsl("ERROR", "crtsh", crtResp.error ?? "SSL inspection failed.");
  return {
    ssl,
    source: {
      name: "SSL/TLS Check",
      role: "SSL/TLS certificate",
      status: "error",
      detail: ssl.error,
      checked_at: checkedAt,
    },
  };
}

interface ParkedResult {
  isParked: boolean;
  isForSale: boolean;
  reason: string | null;
}

const PARKING_REGISTRARS = [
  "godaddy", "go daddy", "sedo", "afternic", "bodis", "parking crew",
  "domain restoration", "above.com", "parklogic", "namebright", "dan.com",
  "shoppingads", "hugedomains", "huge domains", "domaincostclub", "namecheap",
];

const FOR_SALE_CONTENT_MARKERS = [
  "domain is for sale", "domain for sale", "buy this domain", "purchase this domain",
  "this domain name is for sale", "is for sale at", "may be for sale",
  "domain name is listed for sale", "make an offer on this domain",
  "inquire about this domain", "get this domain", "own this domain",
  "this domain is available for sale", "listed for sale",
  "premium domain", "marketplace listing", "buy-it-now", "expired domains",
  "expireddomains.com", "godaddy checkout", "afternic", "hugedomains",
  "listing | ed.com",
];

const PARKING_CONTENT_MARKERS = [
  ...FOR_SALE_CONTENT_MARKERS,
  "this domain is parked", "this web page is parked", "domain parking",
  "courtesy of godaddy", "related searches",
  "ap:\"parking\"", "parking-lander", "tdfs-binns",
];

const FOR_SALE_MARKETPLACE_HOSTS = [
  "dan.com", "afternic.com", "sedo.com", "hugedomains.com", "atom.com",
  "squadhelp.com", "undeveloped.com", "sav.com", "expireddomains.com",
  "expireddomains.net", "forsale.godaddy.com", "brandbucket.com",
  "brandpa.com", "alter.com", "domainagents.com",
];

const FOR_SALE_URL_PREFIXES = [
  "dynadot.com/market", "godaddy.com/forsale", "godaddy.com/domainsearch",
  "namecheap.com/domains/registration", "porkbun.com/market",
];

const PARKING_NAME_SERVERS = [
  "sedoparking.com", "bodis.com", "above.com", "parklogic.com", "parkingcrew.net",
  "afternic.com", "dan.com", "namebrightdns.com", "hugedomainsdns.com",
  "undeveloped.com", "parking.com", "dns-redirect.com", "redirhub.com",
  "cashparking.com", "domainparking.com",
];

const FOR_SALE_NAME_SERVERS = [
  "dan.com", "afternic.com", "hugedomainsdns.com", "sedoparking.com",
  "namebrightdns.com", "undeveloped.com",
];

const FOR_SALE_TXT_MARKERS = [
  "afternic-verification", "dan-verification", "sedo-domain-verification",
];

function isSubdomainOf(host: string, parent: string): boolean {
  return host === parent || host.endsWith(`.${parent}`);
}

function detectParked(dns: DnsRecords, preview: SitePreview, whois: WhoisInfo): ParkedResult {
  const content = `${preview.title ?? ""} ${preview.description ?? ""} ${preview.og_title ?? ""} ${preview.og_description ?? ""} ${preview.html_snippet ?? ""}`.toLowerCase();
  const nsJoined = dns.NS.map((n) => n.toLowerCase()).join(" ");
  const txtJoined = dns.TXT.map((t) => t.toLowerCase()).join(" ");
  const finalUrlLower = (preview.final_url ?? "").toLowerCase();
  const finalHost = (() => {
    try {
      return preview.final_url ? new URL(preview.final_url).hostname.toLowerCase() : "";
    } catch {
      return "";
    }
  })();

  const forSaleMarker = FOR_SALE_CONTENT_MARKERS.find((m) => content.includes(m));
  const contentMarker = forSaleMarker ?? PARKING_CONTENT_MARKERS.find((m) => content.includes(m));
  const forSaleRedirect =
    FOR_SALE_MARKETPLACE_HOSTS.find((h) => finalHost !== "" && isSubdomainOf(finalHost, h)) ??
    FOR_SALE_URL_PREFIXES.find((p) => finalUrlLower.includes(p));
  const forSaleNs = FOR_SALE_NAME_SERVERS.find((ns) => nsJoined.includes(ns));
  const parkingNs = forSaleNs ?? PARKING_NAME_SERVERS.find((ns) => nsJoined.includes(ns));
  const forSaleTxt = FOR_SALE_TXT_MARKERS.find((m) => txtJoined.includes(m));

  const looksLikeRealSite =
    !forSaleMarker &&
    !forSaleRedirect &&
    !parkingNs &&
    !(forSaleTxt && /\bfor sale\b/i.test(content)) &&
    preview.title !== null &&
    preview.title.length > 3 &&
    !/parked|for sale|buy.*domain|domain.*sale|listing \| ed\.com|expireddomains|marketplace listing/i.test(preview.title) &&
    (preview.html_snippet?.length ?? 0) > 100;

  const parkingRegistrar = PARKING_REGISTRARS.some((r) => (whois.registrar ?? "").toLowerCase().includes(r));

  let isForSale = Boolean(
    forSaleMarker ||
    forSaleRedirect ||
    forSaleNs ||
    (forSaleTxt && (parkingNs || preview.status_code === null || preview.title === null || /\bfor sale\b/i.test(content))),
  );
  let reason: string | null = null;
  if (looksLikeRealSite) {
    reason = null;
    isForSale = false;
  } else if (forSaleRedirect) {
    reason = `redirects to domain marketplace (${forSaleRedirect})`;
    isForSale = true;
  } else if (contentMarker) {
    reason = `page says "${contentMarker}"`;
  } else if (forSaleTxt && parkingNs) {
    reason = `verified for sale via DNS TXT (${forSaleTxt}) with redirect/parking NS (${dns.NS.slice(0, 2).join(", ")})`;
    isForSale = true;
  } else if (parkingNs) {
    reason = `served by parking/marketplace name servers (${dns.NS.slice(0, 2).join(", ")})`;
  } else if (
    preview.status_code !== null && preview.status_code >= 200 && preview.status_code < 300 &&
    preview.title === null && (preview.html_snippet?.length ?? 0) < 100
  ) {
    reason = `serves an empty or redirect-only page (HTTP ${preview.status_code}) with no real content`;
  } else if (parkingRegistrar && preview.status_code === null && preview.title === null) {
    reason = `registered through a parking marketplace (${whois.registrar}) and the site is unreachable`;
  }

  return { isParked: reason !== null, isForSale, reason };
}

interface ApiVoidParked {
  status: "verified" | "cached" | "fallback" | "unavailable";
  isParked: boolean | null;
  isInactive: boolean | null;
  isForSale: boolean | null;
  aRecordsFound: boolean | null;
  nsRecordsFound: boolean | null;
  mxRecordsFound: boolean | null;
  txtRecordsFound: boolean | null;
  elapsedMs: number | null;
  fallbackUsed: boolean;
  fallbackNote: string | null;
  dns: { A: string[]; NS: string[]; MX: string[]; TXT: string[] } | null;
  source: "apivoid" | "builtin";
  error: string | null;
  diagnosisCode: string | null;
  httpStatus: number | null;
}

function finalizeApiVoidParkedCheck(
  builtin: ParkedResult,
  dns: DnsRecords,
  apiKey: string | undefined,
  prefetchedRes: Awaited<ReturnType<typeof fetchApiVoidParkedDomain>> | null,
): ApiVoidParked {
  const dnsSnapshot = {
    A: dns.A,
    NS: dns.NS,
    MX: dns.MX.map((m) => `${m.priority} ${m.host}`),
    TXT: dns.TXT,
  };
  const verifiedForSale = builtin.isForSale ? true : null;

  if (!apiKey || !prefetchedRes) {
    return {
      status: "fallback",
      isParked: builtin.isParked,
      isInactive: null,
      isForSale: verifiedForSale,
      aRecordsFound: null,
      nsRecordsFound: null,
      mxRecordsFound: null,
      txtRecordsFound: null,
      elapsedMs: null,
      fallbackUsed: true,
      fallbackNote: builtin.reason ?? "Built-in heuristics detected no parking signals.",
      dns: dnsSnapshot,
      source: "builtin",
      error: null,
      diagnosisCode: "missing_key",
      httpStatus: null,
    };
  }

  const res = prefetchedRes;

  if (!res.ok || res.parkedDomain === null) {
    // API errors must never become "Parked: No" — preserve null unless built-in positively flags parking
    return {
      status: builtin.isParked ? "fallback" : "unavailable",
      isParked: builtin.isParked ? true : null,
      isInactive: null,
      isForSale: verifiedForSale,
      aRecordsFound: null,
      nsRecordsFound: null,
      mxRecordsFound: null,
      txtRecordsFound: null,
      elapsedMs: null,
      fallbackUsed: true,
      fallbackNote: builtin.reason ?? "Built-in heuristics detected no parking signals.",
      dns: dnsSnapshot,
      source: "builtin",
      error: res.error ?? "APIVoid Parked Domain check unavailable.",
      diagnosisCode: res.errorDetails?.code ?? "upstream_error",
      httpStatus: res.status,
    };
  }

  return {
    status: "verified",
    isParked: res.parkedDomain,
    isInactive: typeof res.aRecordsFound === "boolean" ? !res.aRecordsFound : null,
    isForSale: verifiedForSale,
    aRecordsFound: res.aRecordsFound,
    nsRecordsFound: res.nsRecordsFound,
    mxRecordsFound: res.mxRecordsFound,
    txtRecordsFound: res.txtRecordsFound,
    elapsedMs: res.elapsedMs,
    fallbackUsed: false,
    fallbackNote: null,
    dns: dnsSnapshot,
    source: "apivoid",
    error: null,
    diagnosisCode: "ok",
    httpStatus: res.status,
  };
}

interface AbuseCandidate {
  matched_domain: string;
  abuse_type: "typosquatting" | "keyword" | "impersonation" | "homoglyph";
  risk_severity: "low" | "medium" | "high" | "critical";
  evidence: Record<string, unknown>;
}

function editDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const d: number[][] = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) d[i][0] = i;
  for (let j = 0; j <= n; j++) d[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
      }
    }
  }
  return d[m][n];
}

function generateCandidates(monitoredDomain: string): string[] {
  const clean = monitoredDomain.toLowerCase().replace(/^www\./, "");
  const parts = clean.split(".");
  if (parts.length < 2) return [];
  const label = parts[0];
  const tld = parts.slice(1).join(".");
  if (label.length < 3) return [];

  const set = new Set<string>();
  const altTlds = ["com", "net", "org", "co", "io"].filter((t) => t !== tld);

  // Alternate TLDs
  for (const alt of altTlds) set.add(`${label}.${alt}`);

  // Single character transposition (adjacent swap)
  for (let i = 0; i < label.length - 1; i++) {
    if (label[i] !== label[i + 1]) {
      const swapped = label.slice(0, i) + label[i + 1] + label[i] + label.slice(i + 2);
      set.add(`${swapped}.${tld}`);
    }
  }

  // Single character omission (cap to 4 positions to keep probe latency bounded)
  const step = Math.max(1, Math.floor(label.length / 4));
  for (let i = 0; i < label.length; i += step) {
    const omitted = label.slice(0, i) + label.slice(i + 1);
    if (omitted.length >= 2) set.add(`${omitted}.${tld}`);
  }

  // Hyphenation and common prefix/suffix impersonation patterns
  if (label.length >= 5) {
    const mid = Math.floor(label.length / 2);
    set.add(`${label.slice(0, mid)}-${label.slice(mid)}.${tld}`);
  }
  set.add(`${label}-login.${tld}`);
  set.add(`get${label}.${tld}`);

  set.delete(clean);
  return Array.from(set).slice(0, 12);
}

async function probeDomainLive(hostname: string): Promise<{ live: boolean; title: string | null; snippet: string | null }> {
  try {
    const resp = await fetch(`https://${hostname}`, {
      method: "GET",
      redirect: "follow",
      headers: { "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" },
      signal: AbortSignal.timeout(1800),
    });
    let title: string | null = null;
    let snippet: string | null = null;
    try {
      const html = await resp.text();
      const titleMatch = html.match(/<title[^>]*>(.*?)<\/title>/is);
      title = titleMatch ? titleMatch[1].trim().slice(0, 200) : null;
      const stripped = html
        .replace(/<script[^>]*>.*?<\/script>/gis, "")
        .replace(/<style[^>]*>.*?<\/style>/gis, "")
        .replace(/<[^>]+>/g, " ")
        .replace(/\s+/g, " ")
        .trim();
      snippet = stripped.slice(0, 300);
    } catch { /* body read failed */ }
    return { live: resp.ok || resp.status < 500, title, snippet };
  } catch {
    return { live: false, title: null, snippet: null };
  }
}

async function detectBrandAbuse(
  monitoredDomain: string,
  _whois: WhoisInfo,
  _preview: SitePreview,
): Promise<AbuseCandidate[]> {
  const cleanTarget = monitoredDomain.toLowerCase().replace(/^www\./, "");
  const targetLabel = cleanTarget.split(".")[0];
  if (!targetLabel || targetLabel.length < 3) return [];

  const alerts: AbuseCandidate[] = [];
  const candidates = generateCandidates(cleanTarget);
  if (candidates.length === 0) return alerts;

  const probePromise = Promise.all(candidates.map(async (hostname) => ({
    hostname,
    ...(await probeDomainLive(hostname)),
  })));
  const probes = await Promise.race([
    probePromise,
    new Promise<Array<{ hostname: string; live: boolean; title: string | null; snippet: string | null }>>((resolve) =>
      setTimeout(() => resolve([]), 2000)
    ),
  ]);

  for (const probe of probes) {
    if (!probe.live) continue;
    if (probe.hostname === cleanTarget || isSubdomainOf(probe.hostname, cleanTarget)) continue;

    const host = probe.hostname.split(".")[0].replace(/-/g, "");
    const dist = editDistance(host, targetLabel);
    const isKeywordCombo = host.includes(targetLabel) && probe.hostname !== cleanTarget;
    if (dist > 3 && !isKeywordCombo) continue;

    const title = (probe.title ?? "").toLowerCase();
    const snippet = (probe.snippet ?? "").toLowerCase();
    const pageRefsTarget = title.includes(targetLabel) || snippet.includes(targetLabel);
    const parked = /parked|for sale|domain/i.test(title + snippet);

    let abuseType: AbuseCandidate["abuse_type"];
    if (dist <= 2 && !probe.hostname.includes("-")) abuseType = "typosquatting";
    else if (pageRefsTarget && !parked) abuseType = "impersonation";
    else abuseType = "keyword";

    let severity: AbuseCandidate["risk_severity"];
    if (pageRefsTarget && dist <= 2) severity = "critical";
    else if (pageRefsTarget || dist <= 2) severity = "high";
    else if (dist <= 3 || parked) severity = "medium";
    else severity = "low";

    if (parked && severity === "low") continue;

    alerts.push({
      matched_domain: probe.hostname,
      abuse_type: abuseType,
      risk_severity: severity,
      evidence: {
        monitored_target: cleanTarget,
        edit_distance: dist,
        page_title: probe.title,
        content_snippet: probe.snippet,
        target_referenced: pageRefsTarget,
        keyword: isKeywordCombo ? targetLabel : null,
        detection_kind: pageRefsTarget ? "content_and_lookalike" : "lookalike",
      },
    });
  }

  return alerts;
}

const SITE_PREVIEW_MAX_BYTES = 200_000;
const PRESERVED_SCREENSHOT_MAX_AGE_MS = 6 * 24 * 60 * 60 * 1000;

async function readTextPrefix(resp: Response, maxBytes: number): Promise<string> {
  if (!resp.body) {
    return (await resp.text()).slice(0, maxBytes);
  }
  const reader = resp.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: false });
  let received = 0;
  let output = "";
  try {
    while (received < maxBytes) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      const remaining = maxBytes - received;
      const chunk = value.byteLength > remaining ? value.subarray(0, remaining) : value;
      received += chunk.byteLength;
      output += decoder.decode(chunk, { stream: true });
      if (value.byteLength >= remaining) break;
    }
    output += decoder.decode();
  } finally {
    try { await reader.cancel(); } catch { /* ignore */ }
  }
  return output;
}

async function fetchSitePreview(
  domain: string,
  url: string,
  opts?: {
    adminClient?: ReturnType<typeof createClient>;
    userId?: string | null;
    includeScreenshot?: boolean;
    previousPreview?: SitePreview | null;
  },
): Promise<SitePreview> {
  const inspectedAt = new Date().toISOString();
  const prev = opts?.previousPreview ?? null;
  const prevShotFresh = Boolean(
    prev?.screenshot_url &&
    prev?.inspected_at &&
    Date.now() - new Date(prev.inspected_at).getTime() < PRESERVED_SCREENSHOT_MAX_AGE_MS,
  );
  const result: SitePreview = {
    title: null,
    description: null,
    og_title: null,
    og_description: null,
    og_image: null,
    favicon: null,
    html_snippet: null,
    status_code: null,
    final_url: url,
    screenshot_url: prevShotFresh ? (prev?.screenshot_url ?? null) : null,
    inspected_at: prevShotFresh ? (prev?.inspected_at ?? inspectedAt) : inspectedAt,
    error: null,
  };

  try {
    const resp = await fetch(url, {
      method: "GET",
      signal: AbortSignal.timeout(4500),
      redirect: "follow",
      headers: {
        "User-Agent":
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      },
    });

    result.status_code = resp.status;
    let finalUrl = resp.url || url;
    const html = await readTextPrefix(resp, SITE_PREVIEW_MAX_BYTES);
    const metaRefresh = html.match(/<meta\s+[^>]*http-equiv=["']refresh["'][^>]*content=["'][^"']*?url=([^"'\s>]+)/is);
    if (metaRefresh?.[1]) {
      try {
        finalUrl = new URL(metaRefresh[1].trim(), finalUrl).toString();
      } catch {
        // Keep HTTP final URL
      }
    }
    result.final_url = finalUrl;

    const titleMatch = html.match(/<title[^>]*>(.*?)<\/title>/is);
    result.title = titleMatch ? titleMatch[1].trim().slice(0, 200) : null;

    const descMatch = html.match(/<meta\s+(?:[^>]*?\s+)?name=["']description["']\s+content=["']([^"']*)["']/is);
    result.description = descMatch ? descMatch[1].trim().slice(0, 300) : null;

    const ogTitleMatch = html.match(/<meta\s+(?:[^>]*?\s+)?property=["']og:title["']\s+content=["']([^"']*)["']/is);
    result.og_title = ogTitleMatch ? ogTitleMatch[1].trim() : null;

    const ogDescMatch = html.match(/<meta\s+(?:[^>]*?\s+)?property=["']og:description["']\s+content=["']([^"']*)["']/is);
    result.og_description = ogDescMatch ? ogDescMatch[1].trim() : null;

    const ogImageMatch = html.match(/<meta\s+(?:[^>]*?\s+)?property=["']og:image["']\s+content=["']([^"']*)["']/is);
    result.og_image = ogImageMatch ? ogImageMatch[1].trim() : null;

    result.favicon = `https://${domain}/favicon.ico`;
    const stripped = html
      .replace(/<script[^>]*>.*?<\/script>/gis, "")
      .replace(/<style[^>]*>.*?<\/style>/gis, "")
      .replace(/<[^>]+>/g, " ")
      .replace(/\s+/g, " ")
      .trim();
    result.html_snippet = stripped.slice(0, 1500);

    // Screenshot capture is deferred out of the critical lookup path unless explicitly requested
    // so WHOIS/DNS/SSL/reputation/parked lookups finish in seconds instead of blocking on a browser.
    if (opts?.includeScreenshot && opts.adminClient) {
      try {
        const shot = await captureIncidentScreenshot(opts.adminClient, {
          domainUrl: finalUrl,
          domainName: domain,
          ownerId: opts.userId ?? "site-preview",
          incidentRef: `PREVIEW-${domain.replace(/\./g, "-").toUpperCase()}`,
          targetHttpStatus: resp.status,
        });
        result.inspected_at = inspectedAt;
        if (shot.signedUrl) {
          result.screenshot_url = shot.signedUrl;
        } else if (shot.error) {
          result.error = shot.error;
        }
      } catch (shotErr) {
        result.error = shotErr instanceof Error ? shotErr.message : String(shotErr);
      }
    }
  } catch (err) {
    result.error = err instanceof Error ? err.message : String(err);
    result.html_snippet = `Inaccessible website: ${result.error}`;
  }

  return result;
}

function deriveClassification(reputation: Reputation): {
  badge: "CLEAN" | "MALICIOUS" | "SUSPICIOUS" | "UNKNOWN";
  risk: ThreatIntelSummary["risk_classification"];
} {
  if (reputation.error !== null || reputation.total_engines <= 0) {
    return { badge: "UNKNOWN", risk: "UNKNOWN" };
  }
  if (reputation.malicious >= 3) {
    return { badge: "MALICIOUS", risk: reputation.malicious >= 8 ? "CRITICAL" : "HIGH" };
  }
  if (reputation.malicious >= 1 || reputation.suspicious >= 2) {
    return { badge: "SUSPICIOUS", risk: "MEDIUM" };
  }
  if (reputation.harmless + reputation.undetected > 0) {
    return { badge: "CLEAN", risk: "LOW" };
  }
  return { badge: "UNKNOWN", risk: "UNKNOWN" };
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 200, headers: corsHeaders });
  }
  if (req.method !== "POST") {
    return jsonResponse({ error: "Method not allowed" }, 405);
  }

  try {
    let body: Record<string, unknown>;
    try {
      body = (await req.json()) as Record<string, unknown>;
    } catch {
      return jsonResponse({ error: "Invalid JSON request body" }, 400);
    }

    const domainId = typeof body?.domain_id === "string" ? body.domain_id.trim() : "";
    const rawDomainInput = typeof body?.domain_name === "string" ? body.domain_name : "";
    const rawDomainName = normalizeApiVoidHost(rawDomainInput) ?? "";
    const domainUrl = typeof body?.domain_url === "string" ? body.domain_url.trim() : undefined;
    const forceRefresh = body?.force === true;
    const includeScreenshot = body?.include_screenshot === true;
    const screenshotOnly = body?.screenshot_only === true;

    if (!domainId || !rawDomainName || !isValidDomainName(rawDomainName)) {
      return jsonResponse({ error: "Valid domain_id and domain_name are required" }, 400);
    }

    const supabaseUrl = Deno.env.get("SUPABASE_URL") as string;
    const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") as string;
    const anonKey = req.headers.get("apikey")?.trim() || Deno.env.get("SUPABASE_ANON_KEY") || "";
    const adminClient = createClient(supabaseUrl, serviceRoleKey);

    // Verify caller authentication and domain ownership
    const authHeader = req.headers.get("Authorization") ?? "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    if (!token) {
      return jsonResponse({ error: "Authentication required" }, 401);
    }

    const isServiceCaller = token === serviceRoleKey;
    let callerUserId: string | null = null;
    if (!isServiceCaller) {
      try {
        const { data: userData, error: authErr } = await adminClient.auth.getUser(token);
        if (!authErr && userData?.user?.id) {
          callerUserId = userData.user.id;
        }
      } catch { /* fall through to direct Auth endpoint check */ }

      if (!callerUserId && anonKey) {
        try {
          const authResp = await fetch(`${supabaseUrl}/auth/v1/user`, {
            headers: { apikey: anonKey, Authorization: `Bearer ${token}` },
            signal: AbortSignal.timeout(5000),
          });
          if (authResp.ok) {
            const u = await authResp.json() as { id?: unknown };
            if (typeof u?.id === "string" && u.id) callerUserId = u.id;
          }
        } catch { /* ignore */ }
      }

      if (!callerUserId) {
        return jsonResponse({ error: "Invalid or expired session. Please sign in again." }, 401);
      }
      const unverifiedResp = await assertUserEmailVerified(adminClient, callerUserId, corsHeaders);
      if (unverifiedResp) return unverifiedResp;
    }

    const userClient = !isServiceCaller && anonKey
      ? createClient(supabaseUrl, anonKey, {
          global: { headers: { Authorization: `Bearer ${token}` } },
          auth: { autoRefreshToken: false, persistSession: false },
        })
      : null;

    let supabase = adminClient;
    let [{ data: domainRow, error: domainErr }, { data: existingIntelRow }] = await Promise.all([
      supabase
        .from("domains")
        .select("id, user_id, reputation_badge, alert_email, enabled")
        .eq("id", domainId)
        .maybeSingle(),
      supabase
        .from("domain_intel")
        .select("*")
        .eq("domain_id", domainId)
        .maybeSingle(),
    ]);

    if (domainErr && userClient) {
      console.warn("Admin client domains query failed, using caller client:", domainErr);
      supabase = userClient;
      [{ data: domainRow, error: domainErr }, { data: existingIntelRow }] = await Promise.all([
        supabase
          .from("domains")
          .select("id, user_id, reputation_badge, alert_email, enabled")
          .eq("id", domainId)
          .maybeSingle(),
        supabase
          .from("domain_intel")
          .select("*")
          .eq("domain_id", domainId)
          .maybeSingle(),
      ]);
    }

    if (domainErr) {
      console.error("Domain query error:", domainErr);
      return jsonResponse({ error: "Failed to verify domain record" }, 500);
    }
    if (!domainRow) {
      return jsonResponse({ error: "Domain not found" }, 404);
    }

    const typedDomain = domainRow as { id: string; user_id: string | null; reputation_badge: string | null; alert_email?: string | null; enabled?: boolean };
    if (!isServiceCaller && typedDomain.user_id !== callerUserId) {
      const { data: profileRow } = await supabase
        .from("profiles")
        .select("role")
        .eq("id", callerUserId!)
        .maybeSingle();
      if ((profileRow as { role?: string } | null)?.role !== "admin") {
        return jsonResponse({ error: "You do not have permission to inspect this domain" }, 403);
      }
    }

    const vtKey = Deno.env.get("VIRUSTOTAL_API_KEY")?.trim();
    const apiVoidKey = Deno.env.get("APIVOID_API_KEY")?.trim();

    const existingPreview = (existingIntelRow as { site_preview?: SitePreview | null } | null)?.site_preview ?? null;

    // On-demand Site Preview screenshot path (keeps standard domain lookups fast)
    if (screenshotOnly) {
      const targetUrl = existingPreview?.final_url || domainUrl || `https://${rawDomainName}`;
      const shotCheckedAt = new Date().toISOString();
      const updatedPreview: SitePreview = {
        title: existingPreview?.title ?? null,
        description: existingPreview?.description ?? null,
        og_title: existingPreview?.og_title ?? null,
        og_description: existingPreview?.og_description ?? null,
        og_image: existingPreview?.og_image ?? null,
        favicon: existingPreview?.favicon ?? `https://${rawDomainName}/favicon.ico`,
        html_snippet: existingPreview?.html_snippet ?? null,
        status_code: existingPreview?.status_code ?? null,
        final_url: targetUrl,
        screenshot_url: existingPreview?.screenshot_url ?? null,
        inspected_at: shotCheckedAt,
        error: null,
      };

      try {
        const shot = await captureIncidentScreenshot(adminClient, {
          domainUrl: targetUrl,
          domainName: rawDomainName,
          ownerId: callerUserId ?? typedDomain.user_id ?? "site-preview",
          incidentRef: `PREVIEW-${rawDomainName.replace(/\./g, "-").toUpperCase()}`,
          targetHttpStatus: existingPreview?.status_code ?? null,
        });
        if (shot.signedUrl) {
          updatedPreview.screenshot_url = shot.signedUrl;
        } else if (shot.error) {
          updatedPreview.error = shot.error;
        }
      } catch (shotErr) {
        updatedPreview.error = shotErr instanceof Error ? shotErr.message : String(shotErr);
      }

      if (existingIntelRow) {
        await supabase
          .from("domain_intel")
          .update({ site_preview: updatedPreview as unknown as object })
          .eq("domain_id", domainId);
      }

      return jsonResponse({
        domain_id: domainId,
        domain_name: rawDomainName,
        site_preview: updatedPreview,
      }, 200);
    }

    interface StoredParkedCheck {
      source?: "apivoid" | "builtin";
      status?: "verified" | "cached" | "fallback" | "unavailable";
      is_parked?: boolean | null;
      is_inactive?: boolean | null;
      is_for_sale?: boolean | null;
      a_records_found?: boolean | null;
      ns_records_found?: boolean | null;
      mx_records_found?: boolean | null;
      txt_records_found?: boolean | null;
      elapsed_ms?: number | null;
      dns?: { A: string[]; NS: string[]; MX: string[]; TXT: string[] } | null;
      reason?: string | null;
      error?: string | null;
      checked_at?: string;
    }

    const previousParked = (existingIntelRow as { parked_check?: StoredParkedCheck | null } | null)?.parked_check ?? null;

    // Serve fresh cached intelligence when within TTL unless force refresh requested
    if (!forceRefresh && existingIntelRow) {
      const cached = existingIntelRow as Record<string, unknown>;
      const updatedMs = typeof cached.updated_at === "string" ? new Date(cached.updated_at).getTime() : 0;
      const cachedRep = cached.reputation as Reputation | null;
      const cachedPreview = cached.site_preview as SitePreview | null;
      const cachedRepOk =
        cachedRep?.error === null ||
        (!vtKey && cachedRep?.status === "unavailable");
      const cachedParkedOk = apiVoidKey
        ? previousParked?.source === "apivoid" &&
          !previousParked?.error &&
          typeof previousParked?.is_parked === "boolean"
        : !previousParked?.error && previousParked?.is_parked !== undefined;
      const cachedShotOk = !includeScreenshot || Boolean(cachedPreview?.screenshot_url);
      const hasValidCache =
        Date.now() - updatedMs < CACHE_TTL_MS &&
        Boolean(cachedRep) &&
        cachedRepOk &&
        Boolean(cached.ssl_info) &&
        cachedParkedOk &&
        cachedShotOk;

      if (hasValidCache) {
        const derived = deriveClassification(cachedRep!);
        return jsonResponse({
          ...cached,
          reputation_badge: derived.badge,
          cached: true,
        }, 200);
      }
    }

    // Flattened parallel DAG: every independent network check starts at t=0,
    // and dependent checks chain directly off the single upstream they need
    // instead of waiting on unrelated slow stages.
    const rdapPromise = fetchRDAP(rawDomainName);
    const dnsPromise = fetchDNS(rawDomainName);
    const vtPromise = fetchVirusTotalReputation(rawDomainName, vtKey);
    const sitePreviewPromise = fetchSitePreview(
      rawDomainName,
      domainUrl ?? `https://${rawDomainName}`,
      {
        adminClient,
        userId: callerUserId ?? typedDomain.user_id ?? null,
        includeScreenshot,
        previousPreview: existingPreview,
      },
    );
    const portScanPromise = scanPorts(rawDomainName);
    const apiVoidParkedPromise = apiVoidKey
      ? fetchApiVoidParkedDomain(apiVoidKey, rawDomainName, { timeoutMs: 6000, maxRetries: 1 })
      : Promise.resolve(null);
    const apiVoidSslPromise = apiVoidKey
      ? fetchApiVoidSslInfo(rawDomainName, apiVoidKey)
      : Promise.resolve(null);

    const networkWhoisPromise = dnsPromise.then((d) => fetchNetworkWhois(d.records));
    const ipRepPromise = dnsPromise.then((d) => fetchIpReputation(d.records.A[0] ?? d.records.AAAA[0] ?? null, vtKey));
    const avRepFallbackPromise = vtPromise.then((v) =>
      v.reputation.status !== "verified" && apiVoidKey
        ? fetchApiVoidDomainReputationFallback(rawDomainName, apiVoidKey)
        : Promise.resolve({ reputation: null, source: null }),
    );
    const sslPromise = apiVoidSslPromise.then(async (avSsl) => {
      if (avSsl) return avSsl;
      const vt = await vtPromise;
      return resolveSslFallback(rawDomainName, vt.extra.lastHttpsCertificate);
    });

    const [
      rdapResult,
      dnsResult,
      vtResult,
      sitePreview,
      serviceScan,
      networkWhois,
      ipRepResult,
      avRepFallback,
      sslResult,
      prefetchedApiVoidParked,
    ] = await Promise.all([
      rdapPromise,
      dnsPromise,
      vtPromise,
      sitePreviewPromise,
      portScanPromise,
      networkWhoisPromise,
      ipRepPromise,
      avRepFallbackPromise,
      sslPromise,
      apiVoidParkedPromise,
    ]);

    const whois = rdapResult.info;
    if (!whois.registrar && vtResult.extra.registrar) whois.registrar = vtResult.extra.registrar;
    if (!whois.registration_date && vtResult.extra.creationDate) whois.registration_date = vtResult.extra.creationDate;

    const dns = dnsResult.records;
    let reputation = vtResult.reputation;
    const sources: ThreatSourceStatus[] = [rdapResult.source, dnsResult.source, vtResult.source];

    const builtinParked = detectParked(dns, sitePreview, whois);
    const abuseCandidates = await detectBrandAbuse(rawDomainName, whois, sitePreview);
    const parkedCheck = finalizeApiVoidParkedCheck(builtinParked, dns, apiVoidKey, prefetchedApiVoidParked);

    if (avRepFallback.source) sources.push(avRepFallback.source);
    if (avRepFallback.reputation && avRepFallback.reputation.status === "verified") {
      reputation = avRepFallback.reputation;
    }

    const traceroute = buildTraceRoute(rawDomainName, dns);
    sources.push(ipRepResult.source, sslResult.source);
    if (!apiVoidKey) {
      sources.push({
        name: "APIVoid Parked Domain v2",
        role: "Parked domain detection",
        status: "unavailable",
        detail: "Not Configured",
        checked_at: new Date().toISOString(),
      });
    } else {
      let avDetail: string;
      if (parkedCheck.source === "apivoid") {
        avDetail = `Connected · Parked: ${parkedCheck.isParked ? "Yes" : "No"}`;
      } else if (
        parkedCheck.httpStatus === 401 ||
        parkedCheck.httpStatus === 403 ||
        parkedCheck.diagnosisCode === "auth_invalid" ||
        parkedCheck.diagnosisCode === "permission_denied" ||
        parkedCheck.diagnosisCode === "ip_restricted" ||
        parkedCheck.diagnosisCode === "insufficient_credits"
      ) {
        avDetail = `Permission / Authentication Error — ${parkedCheck.error ?? "HTTP 403"}`;
      } else if (parkedCheck.httpStatus === 429 || parkedCheck.diagnosisCode === "rate_limited") {
        avDetail = `Rate Limited — ${parkedCheck.error ?? "HTTP 429"}`;
      } else if (
        (parkedCheck.httpStatus !== null && parkedCheck.httpStatus >= 500) ||
        parkedCheck.diagnosisCode === "upstream_error" ||
        parkedCheck.diagnosisCode === "network_error"
      ) {
        avDetail = `Provider Temporarily Unavailable — ${parkedCheck.error ?? "Transient upstream error"}`;
      } else {
        avDetail = parkedCheck.error ?? "Parked Domain Check Unavailable";
      }
      sources.push({
        name: "APIVoid Parked Domain v2",
        role: "Parked domain detection",
        status: parkedCheck.source === "apivoid" ? "ok" : "error",
        detail: avDetail,
        checked_at: new Date().toISOString(),
      });
    }

    const sslInfo = sslResult.ssl;

    const preservePreviousApiVoid =
      parkedCheck.source !== "apivoid" &&
      parkedCheck.error !== null &&
      previousParked?.source === "apivoid" &&
      typeof previousParked?.is_parked === "boolean" &&
      !previousParked?.error;

    const healthy200NoError =
      sitePreview.status_code !== null &&
      sitePreview.status_code >= 200 &&
      sitePreview.status_code < 300 &&
      builtinParked.reason === null &&
      parkedCheck.source !== "apivoid" &&
      parkedCheck.error === null;

    const finalParked: boolean | null = preservePreviousApiVoid
      ? (previousParked?.is_parked ?? null)
      : healthy200NoError
      ? false
      : parkedCheck.isParked;

    const finalForSale: boolean | null =
      builtinParked.isForSale || (preservePreviousApiVoid && previousParked?.is_for_sale === true)
        ? true
        : null;

    const parkedReason = preservePreviousApiVoid
      ? (previousParked?.reason ?? null)
      : healthy200NoError
      ? null
      : finalParked === true || finalForSale === true
      ? (parkedCheck.source === "apivoid" && !builtinParked.reason
        ? `APIVoid v2 confirmed parked domain${parkedCheck.isInactive ? " (no A records)" : ""}`
        : builtinParked.reason ?? `APIVoid v2 confirmed parked domain`)
      : null;

    const nowIso = new Date().toISOString();
    const { badge: reputationBadge, risk: riskClassification } = deriveClassification(reputation);

    const hasAbuseSignals = abuseCandidates.some((a) => a.risk_severity === "high" || a.risk_severity === "critical");
    const malwareDetected = reputation.status === "verified" ? reputation.malware_indicators.length > 0 : null;
    const phishingDetected = reputation.status === "verified"
      ? reputation.phishing_indicators.length > 0 || hasAbuseSignals
      : hasAbuseSignals ? true : null;

    const threatIntel: ThreatIntelSummary = {
      risk_classification: riskClassification,
      reputation_badge: reputationBadge,
      ip_reputation: ipRepResult.ipRep,
      malware_associations: {
        status: malwareDetected === null ? "unavailable" : malwareDetected ? "detected" : "none_detected",
        detected: malwareDetected,
        indicators: reputation.malware_indicators,
      },
      phishing_indicators: {
        status: phishingDetected === null ? "unavailable" : phishingDetected ? "detected" : "none_detected",
        detected: phishingDetected,
        indicators: [
          ...reputation.phishing_indicators,
          ...(hasAbuseSignals ? ["Lookalike or brand-impersonation indicators detected"] : []),
        ],
      },
      sources,
      last_updated: nowIso,
    };

    // Persist brand abuse alerts (deduplicated)
    let abuseAlerts: AbuseCandidate[] = [];
    if (abuseCandidates.length > 0) {
      try {
        const { data: existing } = await supabase
          .from("brand_abuse_alerts")
          .select("matched_domain, abuse_type, risk_severity")
          .eq("domain_id", domainId);
        const existingKeys = new Set(
          (existing ?? []).map((r: { matched_domain: string; abuse_type: string; risk_severity: string }) =>
            `${r.matched_domain}|${r.abuse_type}|${r.risk_severity}`),
        );
        const newAlerts = abuseCandidates.filter((c) => !existingKeys.has(`${c.matched_domain}|${c.abuse_type}|${c.risk_severity}`));
        if (newAlerts.length > 0) {
          const { error: alertError } = await supabase
            .from("brand_abuse_alerts")
            .insert(newAlerts.map((a) => ({
              domain_id: domainId,
              user_id: typedDomain.user_id,
              matched_domain: a.matched_domain,
              abuse_type: a.abuse_type,
              risk_severity: a.risk_severity,
              evidence: a.evidence,
            })));
          if (alertError) console.error("Alert insert error:", alertError);
          else {
            abuseAlerts = newAlerts;
            const subject = `[Brand Abuse] New findings for ${rawDomainName}`;

            // Re-check authoritative monitoring eligibility immediately before dispatch
            const { data: freshDomain } = await supabase
              .from("domains")
              .select("id, user_id, enabled, alert_email")
              .eq("id", domainId)
              .maybeSingle();
            const fd = freshDomain as { id: string; user_id: string | null; enabled?: boolean | null; alert_email?: string | null } | null;
            const monitoringActive = Boolean(fd && fd.enabled === true && fd.user_id === typedDomain.user_id);

            let recipient: string | null = null;
            let alertsEnabled = false;
            if (typedDomain.user_id) {
              const { data: ownerProf } = await supabase
                .from("profiles")
                .select("alert_email, email, email_alerts_enabled")
                .eq("id", typedDomain.user_id)
                .maybeSingle();
              const p = ownerProf as { alert_email?: string | null; email?: string | null; email_alerts_enabled?: boolean | null } | null;
              alertsEnabled = p?.email_alerts_enabled === true;
              recipient = p?.alert_email?.trim() || fd?.alert_email?.trim() || typedDomain.alert_email?.trim() || p?.email?.trim() || null;
            } else {
              recipient = fd?.alert_email?.trim() || typedDomain.alert_email?.trim() || null;
            }

            if (!monitoringActive) {
              await supabase.from("email_alerts").insert({
                user_id: typedDomain.user_id,
                domain_id: domainId,
                domain_name: rawDomainName,
                alert_type: "brand_abuse",
                subject,
                recipient,
                sent_ok: false,
                delivery_status: "suppressed",
                last_attempt_at: nowIso,
                error: !fd ? "Domain no longer exists." : "Monitoring is paused for this domain.",
              });
            } else if (recipient && alertsEnabled) {
              try {
                const itemsHtml = newAlerts
                  .slice(0, 10)
                  .map((a) => `<li><strong>${a.matched_domain}</strong> — ${a.abuse_type}, ${a.risk_severity}</li>`)
                  .join("");
                const sendRes = await sendViaResend({
                  to: [recipient],
                  subject,
                  html: `<div style="font-family:sans-serif;max-width:520px;margin:0 auto;padding:24px">
                      <h2 style="color:#0f172a">Brand Abuse Alert: ${rawDomainName}</h2>
                      <p style="color:#334155;font-size:14px"><strong>Monitored target:</strong> ${rawDomainName}</p>
                      <p style="color:#334155;font-size:14px">New findings associated with this monitored target:</p>
                      <ul style="color:#334155;font-size:13px">${itemsHtml}</ul>
                    </div>`,
                });
                await supabase.from("email_alerts").insert({
                  user_id: typedDomain.user_id,
                  domain_id: domainId,
                  domain_name: rawDomainName,
                  alert_type: "brand_abuse",
                  subject,
                  recipient,
                  sender_email: sendRes.fromEmail,
                  provider: "resend",
                  provider_message_id: sendRes.messageId,
                  provider_response: sendRes.providerResponse,
                  sent_ok: sendRes.accepted,
                  delivery_status: sendRes.status,
                  last_attempt_at: nowIso,
                  accepted_at: sendRes.accepted ? nowIso : null,
                  failed_at: !sendRes.accepted ? nowIso : null,
                  permanent_failure: sendRes.permanentFailure,
                  error: sendRes.error,
                });
              } catch { /* best-effort notification */ }
            } else if (!alertsEnabled && typedDomain.user_id) {
              await supabase.from("email_alerts").insert({
                user_id: typedDomain.user_id,
                domain_id: domainId,
                domain_name: rawDomainName,
                alert_type: "brand_abuse",
                subject,
                recipient,
                sent_ok: false,
                delivery_status: "disabled",
                last_attempt_at: nowIso,
                error: "Email notifications are disabled in account settings.",
              });
            }
          }
        }
      } catch (abuseErr) {
        console.error("Brand abuse persistence error:", abuseErr);
      }
    }

    // Update domain metadata (parked status, reputation badge, SSL expiry)
    const domainUpdate: Record<string, unknown> = {
      is_parked: finalParked === true || finalForSale === true ? true : finalParked === false ? false : null,
      parked_reason: parkedReason,
      parked_checked_at: preservePreviousApiVoid ? (previousParked?.checked_at ?? nowIso) : nowIso,
      reputation_badge: reputationBadge,
    };
    if (sslInfo.valid_to) {
      domainUpdate.ssl_expires_at = sslInfo.valid_to;
    }

    const parkedIntel = preservePreviousApiVoid
      ? {
          source: "apivoid" as const,
          status: "cached" as const,
          cached: true,
          cached_at: previousParked?.checked_at ?? nowIso,
          fallback_used: false,
          fallback_note: parkedCheck.fallbackNote,
          is_parked: previousParked?.is_parked ?? null,
          is_inactive: previousParked?.is_inactive ?? null,
          is_for_sale: finalForSale,
          a_records_found: previousParked?.a_records_found ?? null,
          ns_records_found: previousParked?.ns_records_found ?? null,
          mx_records_found: previousParked?.mx_records_found ?? null,
          txt_records_found: previousParked?.txt_records_found ?? null,
          elapsed_ms: previousParked?.elapsed_ms ?? null,
          dns: previousParked?.dns ?? parkedCheck.dns,
          reason: parkedReason,
          error: parkedCheck.error,
          diagnosis_code: parkedCheck.diagnosisCode,
          last_error_at: nowIso,
          checked_at: previousParked?.checked_at ?? nowIso,
        }
      : {
          source: parkedCheck.source,
          status: parkedCheck.status,
          cached: false,
          cached_at: null,
          fallback_used: parkedCheck.fallbackUsed,
          fallback_note: parkedCheck.fallbackNote,
          is_parked: finalParked,
          is_inactive: parkedCheck.isInactive,
          is_for_sale: finalForSale,
          a_records_found: parkedCheck.aRecordsFound,
          ns_records_found: parkedCheck.nsRecordsFound,
          mx_records_found: parkedCheck.mxRecordsFound,
          txt_records_found: parkedCheck.txtRecordsFound,
          elapsed_ms: parkedCheck.elapsedMs,
          dns: parkedCheck.dns,
          reason: parkedReason,
          error: parkedCheck.error,
          diagnosis_code: parkedCheck.diagnosisCode,
          last_error_at: parkedCheck.error ? nowIso : null,
          checked_at: nowIso,
        };

    const baseIntelData = {
      domain_id: domainId,
      domain_name: rawDomainName,
      user_id: typedDomain.user_id,
      whois: whois as unknown as object,
      dns_records: dns as unknown as object,
      network_whois: networkWhois as unknown as object,
      service_scan: serviceScan as unknown as object,
      traceroute: traceroute as unknown as object,
      reputation: reputation as unknown as object,
      site_preview: sitePreview as unknown as object,
      parked_check: parkedIntel as unknown as object,
      error: reputation.status === "error" ? reputation.error : null,
      updated_at: nowIso,
    };

    const fullIntelData = {
      ...baseIntelData,
      ssl_info: sslInfo as unknown as object,
      threat_intel: threatIntel as unknown as object,
    };

    let savedRow: Record<string, unknown> | null = null;
    const [{ error: domainUpdateError }, { data: upsertData, error: upsertError }] = await Promise.all([
      supabase
        .from("domains")
        .update(domainUpdate)
        .eq("id", domainId),
      supabase
        .from("domain_intel")
        .upsert(fullIntelData, { onConflict: "domain_id" })
        .select()
        .maybeSingle(),
    ]);
    if (domainUpdateError) console.error("Domain update error:", domainUpdateError);

    if (upsertError) {
      console.error("Upsert intel error:", upsertError);
      // Graceful fallback if remote DB hasn't applied ssl_info / threat_intel migration yet
      if (/column|schema cache/i.test(upsertError.message)) {
        const { data: fallbackData, error: fallbackErr } = await supabase
          .from("domain_intel")
          .upsert(baseIntelData, { onConflict: "domain_id" })
          .select()
          .maybeSingle();
        if (fallbackErr) console.error("Fallback upsert intel error:", fallbackErr);
        else savedRow = fallbackData as Record<string, unknown> | null;
      }
    } else {
      savedRow = upsertData as Record<string, unknown> | null;
    }

    return jsonResponse({
      id: (savedRow?.id as string | undefined) ?? domainId,
      domain_id: domainId,
      domain_name: rawDomainName,
      user_id: typedDomain.user_id,
      whois,
      dns_records: dns,
      network_whois: networkWhois,
      service_scan: serviceScan,
      traceroute,
      reputation,
      site_preview: sitePreview,
      parked_check: parkedIntel,
      ssl_info: sslInfo,
      threat_intel: threatIntel,
      reputation_badge: reputationBadge,
      abuse_alerts: abuseAlerts,
      error: baseIntelData.error,
      updated_at: (savedRow?.updated_at as string | undefined) ?? nowIso,
      cached: false,
    }, 200);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error("domain-lookup unhandled error:", message);
    return jsonResponse({ error: message }, 500);
  }
});
