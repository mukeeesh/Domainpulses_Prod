import { generateRandomHex } from "./otp.ts";

export const ORG_VERIFY_HOST_PREFIX = "_domainpulses-verify";
export const ORG_VERIFY_TTL_HOURS = 24;

const RESERVED_TLDS = new Set(["local", "localhost", "invalid", "internal", "arpa"]);

export function normalizeOrganizationDomain(rawInput: string): string | null {
  let candidate = rawInput.trim().toLowerCase();
  if (!candidate || /\s/.test(candidate)) return null;
  candidate = candidate.replace(/^https?:\/\//i, "").split("/")[0].split(":")[0].replace(/^www\./, "").replace(/\.+$/, "");
  const labels = candidate.split(".");
  if (labels.length < 2 || candidate.length > 253) return null;
  const validLabels = labels.every((l) => l.length >= 1 && l.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(l));
  const tld = labels[labels.length - 1] ?? "";
  const validTld = /^(?:[a-z]{2,}|xn--[a-z0-9-]+)$/.test(tld) && !RESERVED_TLDS.has(tld);
  if (!validLabels || !validTld) return null;
  return candidate;
}

export function buildOrgVerificationChallenge(domain: string, nowMs = Date.now()): {
  domain: string;
  txtHost: string;
  txtRecordValue: string;
  expiresAtIso: string;
} {
  const token = generateRandomHex(24);
  return {
    domain,
    txtHost: `${ORG_VERIFY_HOST_PREFIX}.${domain}`,
    txtRecordValue: `domainpulses-verification=${token}`,
    expiresAtIso: new Date(nowMs + ORG_VERIFY_TTL_HOURS * 3600 * 1000).toISOString(),
  };
}

export type TxtDnsResolver = (txtHost: string) => Promise<string[]>;

export async function defaultTxtDnsResolver(txtHost: string): Promise<string[]> {
  const records: string[] = [];

  // Primary: native Deno DNS lookup when running inside Supabase Edge Runtime
  const denoObj = (globalThis as { Deno?: { resolveDns?: (query: string, type: string) => Promise<string[][]> } }).Deno;
  if (denoObj?.resolveDns) {
    try {
      const res = await denoObj.resolveDns(txtHost, "TXT");
      for (const entry of res) {
        if (Array.isArray(entry)) {
          records.push(entry.join(""));
        } else if (typeof entry === "string") {
          records.push(entry);
        }
      }
      if (records.length > 0) return records;
    } catch { /* fall through to DoH lookup */ }
  }

  // Fallback: DNS-over-HTTPS JSON query (Cloudflare)
  try {
    const dohUrl = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(txtHost)}&type=TXT`;
    const resp = await fetch(dohUrl, {
      headers: { Accept: "application/dns-json" },
      signal: AbortSignal.timeout(6000),
    });
    if (resp.ok) {
      const json = await resp.json() as { Answer?: Array<{ type?: number; data?: string }> };
      for (const ans of json.Answer ?? []) {
        if (typeof ans.data === "string") {
          // DoH TXT strings are often wrapped in quotes and split into chunks
          const cleaned = ans.data.replace(/^"|"$/g, "").replace(/"\s+"/g, "");
          records.push(cleaned);
        }
      }
    }
  } catch { /* ignore */ }

  return records;
}

export async function verifyOrgTxtChallenge(params: {
  txtHost: string;
  expectedValue: string;
  expiresAt: string;
  resolver?: TxtDnsResolver;
  nowMs?: number;
}): Promise<{ verified: boolean; observedRecords: string[]; error: string | null }> {
  const nowMs = params.nowMs ?? Date.now();
  const expMs = new Date(params.expiresAt).getTime();
  if (!Number.isFinite(expMs) || nowMs > expMs) {
    return {
      verified: false,
      observedRecords: [],
      error: "Verification challenge has expired. Generate a new DNS TXT challenge.",
    };
  }

  const resolver = params.resolver ?? defaultTxtDnsResolver;
  const observed = await resolver(params.txtHost);
  const matched = observed.some((val) => val.trim() === params.expectedValue.trim());

  if (!matched) {
    return {
      verified: false,
      observedRecords: observed,
      error: observed.length === 0
        ? `No TXT records found at ${params.txtHost}. Publish the TXT record and wait for DNS propagation.`
        : `TXT record at ${params.txtHost} does not match the expected verification value.`,
    };
  }

  return { verified: true, observedRecords: observed, error: null };
}
