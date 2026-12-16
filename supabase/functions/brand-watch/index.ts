import { createClient } from "npm:@supabase/supabase-js@2.57.4";
import { sendViaResend } from "../_shared/resend.ts";
import { assertUserEmailVerified } from "../_shared/authGuard.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
};

interface CertHit {
  name: string;
  issuer: string | null;
  notBefore: string | null;
  notAfter: string | null;
  certId: string | null;
  commonName: string | null;
  source: "crt.sh" | "certspotter";
  count: number;
}

interface WatchFinding {
  domain: string;
  matched_keyword: string;
  discovered_via: string;
  classification: "likely-legitimate" | "suspicious" | "unknown";
  abuse_type: "typosquatting" | "keyword" | "impersonation" | "homoglyph" | null;
  risk_severity: "low" | "medium" | "high" | "critical";
  whois: Record<string, unknown> | null;
  evidence: Record<string, unknown>;
}

const KNOWN_MORNINGSTAR_SUFFIXES = [
  "morningstar.com", "morningstar.co.uk", "morningstar.ca", "morningstar.de",
  "morningstar.fr", "morningstar.es", "morningstar.it", "morningstar.nl",
  "morningstar.in", "morningstar.com.au", "morningstar.com.br", "morningstar.co.in",
  "morningstar.se", "morningstar.ch", "morningstar.ae", "morningstar.sg",
  "morningstar.jp", "morningstar.hk", "morningstar.mx", "morningstar.za",
  "morningstarquest.com", "morningstarindex.com", "morningstarcredit.com",
  "pitchbook.com", "morningstar.systems", "morningstaritplanning.com",
  "dbrs.com", "dbrsmorningstar.com", "lumonic.com",
];

function jsonResponse(body: Record<string, unknown>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

async function verifyCallerUser(
  supabaseUrl: string,
  adminClient: ReturnType<typeof createClient>,
  anonKey: string,
  token: string,
): Promise<string | null> {
  try {
    const { data, error } = await adminClient.auth.getUser(token);
    if (!error && data?.user?.id) return data.user.id;
  } catch { /* fall through */ }

  if (!anonKey) return null;
  try {
    const resp = await fetch(`${supabaseUrl}/auth/v1/user`, {
      headers: { apikey: anonKey, Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(5000),
    });
    if (!resp.ok) return null;
    const u = await resp.json() as { id?: unknown };
    return typeof u?.id === "string" && u.id ? u.id : null;
  } catch {
    return null;
  }
}

function normalizeKeyword(raw: string): string {
  return raw.trim().toLowerCase().replace(/\s+/g, " ");
}

function isDomainKeyword(kw: string): boolean {
  return /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(kw) && !kw.includes(" ");
}

function buildSearchTermForKeyword(keyword: string): { queryTerm: string; baseBrand: string } {
  const norm = normalizeKeyword(keyword);
  if (isDomainKeyword(norm)) {
    const base = norm.split(".")[0].replace(/^www\./, "");
    return { queryTerm: norm, baseBrand: base };
  }
  const stripped = norm
    .replace(/\b(inc|incorporated|llc|ltd|limited|corp|corporation|co|plc|gmbh|sa)\b\.?/gi, "")
    .replace(/\s+/g, " ")
    .trim();
  const base = (stripped || norm).replace(/[^a-z0-9]/g, "");
  return { queryTerm: stripped || norm, baseBrand: base || norm.replace(/\s+/g, "") };
}

function isValidDiscoveredHostname(raw: string): string | null {
  const clean = raw.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
  if (!clean || !clean.includes(".") || clean.length > 253) return null;
  if (!/^[a-z0-9.-]+$/.test(clean)) return null;
  if (clean.startsWith(".") || clean.startsWith("-") || clean.includes("..")) return null;
  const labels = clean.split(".");
  if (labels.some((l) => !l || l.length > 63)) return null;
  return clean;
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const prev = new Array(n + 1).fill(0).map((_, j) => j);
  const curr = new Array(n + 1).fill(0);
  for (let i = 1; i <= m; i++) {
    curr[0] = i;
    for (let j = 1; j <= n; j++) {
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    for (let j = 0; j <= n; j++) prev[j] = curr[j];
  }
  return prev[n];
}

async function fetchCrtSh(queryTerm: string): Promise<{ hits: CertHit[]; ok: boolean; error: string | null }> {
  const hits: CertHit[] = [];
  let lastError = `crt.sh failed for "${queryTerm}"`;
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const url = `https://crt.sh/json?q=${encodeURIComponent(queryTerm)}&exclude=expired`;
      const resp = await fetch(url, {
        headers: {
          "User-Agent": "DomainPulses/1.0 (brand monitoring)",
          Accept: "application/json",
        },
        signal: AbortSignal.timeout(18000),
      });
      if (!resp.ok) {
        lastError = `crt.sh returned HTTP ${resp.status} for "${queryTerm}"`;
        if ((resp.status === 429 || resp.status >= 500) && attempt === 1) {
          await new Promise((r) => setTimeout(r, 700));
          continue;
        }
        return { hits, ok: false, error: lastError };
      }
      const raw = await resp.text();
      let entries: Array<{
        id?: number | string;
        common_name?: string;
        name_value?: string;
        issuer_name?: string;
        not_before?: string;
        not_after?: string;
      }> = [];
      try {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) entries = parsed;
      } catch {
        for (const line of raw.split("\n")) {
          const trimmed = line.trim();
          if (!trimmed) continue;
          try {
            const e = JSON.parse(trimmed);
            if (e && typeof e === "object") entries.push(e);
          } catch { /* skip malformed line */ }
        }
      }

      for (const e of entries.slice(0, 400)) {
        const issuerMatch = e.issuer_name?.match(/O=([^,]+)/);
        const issuer = issuerMatch?.[1]?.trim() ?? e.issuer_name?.trim() ?? null;
        const namesRaw = [e.name_value ?? "", e.common_name ?? ""].join("\n");
        for (const candidate of namesRaw.split("\n")) {
          const clean = isValidDiscoveredHostname(candidate);
          if (!clean) continue;
          hits.push({
            name: clean,
            issuer,
            notBefore: e.not_before ?? null,
            notAfter: e.not_after ?? null,
            certId: e.id !== undefined ? String(e.id) : null,
            commonName: e.common_name ?? null,
            source: "crt.sh",
            count: 1,
          });
        }
      }
      return { hits, ok: true, error: null };
    } catch (err) {
      lastError = `crt.sh failed for "${queryTerm}": ${err instanceof Error ? err.message : String(err)}`;
      if (attempt === 1) {
        await new Promise((r) => setTimeout(r, 700));
        continue;
      }
    }
  }
  return { hits, ok: false, error: lastError };
}

async function fetchCertSpotter(domainKeyword: string): Promise<{ hits: CertHit[]; ok: boolean; error: string | null }> {
  const hits: CertHit[] = [];
  if (!isDomainKeyword(domainKeyword)) {
    return { hits, ok: false, error: "CertSpotter requires a domain keyword" };
  }
  try {
    const url = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domainKeyword)}&include_subdomains=true&expand=dns_names&expand=issuer`;
    const resp = await fetch(url, {
      headers: {
        "User-Agent": "DomainPulses/1.0 (brand monitoring)",
        Accept: "application/json",
      },
      signal: AbortSignal.timeout(12000),
    });
    if (!resp.ok) {
      return { hits, ok: false, error: `CertSpotter returned HTTP ${resp.status} for "${domainKeyword}"` };
    }
    const items = await resp.json() as Array<{
      id?: string;
      dns_names?: string[];
      not_before?: string;
      not_after?: string;
      issuer?: { name?: string };
    }>;
    for (const item of (Array.isArray(items) ? items : []).slice(0, 200)) {
      const issuerMatch = item.issuer?.name?.match(/O=([^,]+)/);
      const issuer = issuerMatch?.[1]?.trim() ?? item.issuer?.name ?? null;
      for (const dnsName of item.dns_names ?? []) {
        const clean = isValidDiscoveredHostname(dnsName);
        if (!clean) continue;
        hits.push({
          name: clean,
          issuer,
          notBefore: item.not_before ?? null,
          notAfter: item.not_after ?? null,
          certId: item.id ?? null,
          commonName: clean,
          source: "certspotter",
          count: 1,
        });
      }
    }
    return { hits, ok: true, error: null };
  } catch (err) {
    return {
      hits,
      ok: false,
      error: `CertSpotter failed for "${domainKeyword}": ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

async function fetchRdap(domain: string): Promise<Record<string, unknown> | null> {
  try {
    const resp = await fetch(`https://rdap.org/domain/${domain}`, {
      headers: { Accept: "application/rdap+json" },
      signal: AbortSignal.timeout(6000),
    });
    if (!resp.ok) return null;
    const data = await resp.json();
    const registrar = data.entities?.find((e: { roles?: string[] }) => e.roles?.includes("registrar"))?.vcardArray?.[1]
      ?.find((v: unknown[]) => v[0] === "fn")?.[3] ?? null;
    const registrationDate = data.events?.find((ev: { eventAction: string }) => ev.eventAction === "registration")?.eventDate ?? null;
    const expiryDate = data.events?.find((ev: { eventAction: string }) => ev.eventAction === "expiration")?.eventDate ?? null;
    return {
      registrar,
      registration_date: registrationDate,
      expiry_date: expiryDate,
      status: data.status ?? [],
      name_servers: (data.nameservers ?? []).map((ns: { ldhName: string }) => ns.ldhName).filter(Boolean),
    };
  } catch {
    return null;
  }
}

function classify(
  hostname: string,
  keyword: string,
  baseBrand: string,
  monitoredDomains: Set<string>,
  cert: { issuer: string | null; notBefore: string | null },
): {
  classification: WatchFinding["classification"];
  abuse_type: WatchFinding["abuse_type"];
  risk_severity: WatchFinding["risk_severity"];
  edit_distance: number;
} {
  const lower = hostname.toLowerCase();
  const isUserDomain = [...monitoredDomains].some((d) => lower === d || lower.endsWith(`.${d}`));
  const isKnownBrandDomain =
    (isDomainKeyword(keyword) && (lower === keyword || lower.endsWith(`.${keyword}`))) ||
    (baseBrand.includes("morningstar") && KNOWN_MORNINGSTAR_SUFFIXES.some((sfx) => lower === sfx || lower.endsWith(`.${sfx}`)));

  if (isUserDomain || isKnownBrandDomain) {
    return { classification: "likely-legitimate", abuse_type: null, risk_severity: "low", edit_distance: 0 };
  }

  const primaryLabel = lower.split(".")[0].replace(/[-_.]/g, "");
  const dist = levenshtein(primaryLabel, baseBrand);
  const containsBrand = lower.includes(baseBrand);
  const isLookalike = !containsBrand && dist <= 3;

  const certDate = cert.notBefore ? new Date(cert.notBefore) : null;
  const daysSinceCert = certDate && !Number.isNaN(certDate.getTime())
    ? Math.floor((Date.now() - certDate.getTime()) / 86400000)
    : null;
  const freshCert = daysSinceCert !== null && daysSinceCert <= 60;

  let abuseType: WatchFinding["abuse_type"];
  if (isLookalike) abuseType = dist <= 2 ? "typosquatting" : "homoglyph";
  else if (containsBrand && /[-_]/.test(lower.split(".")[0])) abuseType = "keyword";
  else if (containsBrand) abuseType = "impersonation";
  else abuseType = "keyword";

  let severity: WatchFinding["risk_severity"];
  if (isLookalike && dist <= 2) severity = "critical";
  else if (isLookalike || (containsBrand && freshCert)) severity = "high";
  else if (containsBrand && dist <= 3) severity = "medium";
  else severity = "low";

  const classification: WatchFinding["classification"] =
    severity === "high" || severity === "critical" || severity === "medium"
      ? "suspicious"
      : "unknown";

  return { classification, abuse_type: abuseType, risk_severity: severity, edit_distance: dist };
}

async function runUserBrandWatchScan(
  admin: ReturnType<typeof createClient>,
  userId: string,
  keywordRows: Array<{ id: string; keyword: string }>,
): Promise<{
  run_id: string;
  status: "completed" | "partial" | "failed";
  keywords_scanned: number;
  results_retrieved: number;
  domains_scanned: number;
  new_findings: number;
  high_risk: number;
  api_errors: Array<{ keyword: string; source: string; error: string }>;
  sources_used: string[];
  duration_ms: number;
  email: { sent: boolean; error: string | null };
}> {
  const startedMs = Date.now();
  const startedIso = new Date().toISOString();

  const { data: run, error: runError } = await admin
    .from("brand_watch_runs")
    .insert({
      user_id: userId,
      status: "running",
      started_at: startedIso,
      keywords_scanned: keywordRows.length,
    })
    .select("id")
    .single();
  if (runError) throw runError;
  const runId = (run as { id: string }).id;

  try {
    const { data: userDomainsData } = await admin
      .from("domains")
      .select("name")
      .eq("user_id", userId);
    const monitoredDomains = new Set<string>(
      (userDomainsData ?? []).map((d) => String((d as { name: string }).name).toLowerCase()),
    );

    const apiErrors: Array<{ keyword: string; source: string; error: string }> = [];
    const sourcesUsed = new Set<string>();
    const allFindings: WatchFinding[] = [];
    let totalRetrieved = 0;
    let successfulQueries = 0;

    // Deduplicate across the entire user run, keeping the richest/freshest certificate hit
    const dedupedHits = new Map<string, { hit: CertHit; keyword: string; baseBrand: string }>();

    for (const kwRow of keywordRows) {
      const keyword = normalizeKeyword(kwRow.keyword);
      const { queryTerm, baseBrand } = buildSearchTermForKeyword(keyword);

      let kwHits: CertHit[] = [];
      let kwSucceeded = false;

      const crtRes = await fetchCrtSh(queryTerm);
      if (crtRes.ok) {
        kwSucceeded = true;
        sourcesUsed.add("crt.sh");
        kwHits = crtRes.hits;
      } else if (crtRes.error) {
        apiErrors.push({ keyword, source: "crt.sh", error: crtRes.error });
        // Fall back to CertSpotter if keyword is a domain
        if (isDomainKeyword(keyword)) {
          const csRes = await fetchCertSpotter(keyword);
          if (csRes.ok) {
            kwSucceeded = true;
            sourcesUsed.add("certspotter");
            kwHits = csRes.hits;
          } else if (csRes.error) {
            apiErrors.push({ keyword, source: "certspotter", error: csRes.error });
          }
        }
      }

      if (kwSucceeded) successfulQueries += 1;
      totalRetrieved += kwHits.length;

      for (const hit of kwHits) {
        const prev = dedupedHits.get(hit.name);
        if (!prev) {
          dedupedHits.set(hit.name, { hit: { ...hit }, keyword, baseBrand });
        } else {
          prev.hit.count += 1;
          if (!prev.hit.notBefore && hit.notBefore) prev.hit.notBefore = hit.notBefore;
          if (!prev.hit.issuer && hit.issuer) prev.hit.issuer = hit.issuer;
        }
      }
    }

    if (keywordRows.length > 0 && successfulQueries === 0) {
      const durationMs = Date.now() - startedMs;
      const errSummary = apiErrors.map((e) => e.error).slice(0, 3).join(" | ") || "Certificate transparency sources failed.";
      await admin
        .from("brand_watch_runs")
        .update({
          finished_at: new Date().toISOString(),
          keywords_scanned: keywordRows.length,
          results_retrieved: 0,
          domains_scanned: 0,
          new_findings: 0,
          duration_ms: durationMs,
          api_errors: apiErrors,
          sources_used: [...sourcesUsed],
          status: "failed",
          error: errSummary,
        })
        .eq("id", runId);

      return {
        run_id: runId,
        status: "failed",
        keywords_scanned: keywordRows.length,
        results_retrieved: 0,
        domains_scanned: 0,
        new_findings: 0,
        high_risk: 0,
        api_errors: apiErrors,
        sources_used: [...sourcesUsed],
        duration_ms: durationMs,
        email: { sent: false, error: errSummary },
      };
    }

    // Load existing discoveries for this user only (strict multi-tenant isolation)
    const { data: existingRows } = await admin
      .from("brand_watch_domains")
      .select("id, domain, risk_severity, certificate_count")
      .eq("user_id", userId);
    const existingMap = new Map<string, { id: string; risk_severity: string; certificate_count?: number }>();
    for (const r of existingRows ?? []) {
      const row = r as { id: string; domain: string; risk_severity: string; certificate_count?: number };
      existingMap.set(row.domain.toLowerCase(), row);
    }

    let rdapBudget = 10;
    const sevRank: Record<string, number> = { low: 0, medium: 1, high: 2, critical: 3 };
    const nowIso = new Date().toISOString();

    for (const [hostname, entry] of dedupedHits.entries()) {
      const { hit, keyword, baseBrand } = entry;
      const cls = classify(hostname, keyword, baseBrand, monitoredDomains, hit);
      const existing = existingMap.get(hostname);

      if (existing) {
        const updatePatch: Record<string, unknown> = {
          last_seen: nowIso,
          run_id: runId,
          certificate_count: Math.max(existing.certificate_count ?? 1, hit.count),
        };
        if (sevRank[cls.risk_severity] > (sevRank[existing.risk_severity] ?? 0)) {
          updatePatch.risk_severity = cls.risk_severity;
          updatePatch.abuse_type = cls.abuse_type;
          updatePatch.classification = cls.classification;
        }
        await admin.from("brand_watch_domains").update(updatePatch).eq("id", existing.id);
        continue;
      }

      let rdap: Record<string, unknown> | null = null;
      if (rdapBudget > 0 && hostname.split(".").length <= 3) {
        rdapBudget -= 1;
        rdap = await fetchRdap(hostname);
      }

      const evidence = {
        edit_distance: cls.edit_distance,
        certificate_issuer: hit.issuer,
        certificate_not_before: hit.notBefore,
        certificate_not_after: hit.notAfter,
        certificate_id: hit.certId,
        certificate_common_name: hit.commonName,
        source: hit.source === "crt.sh" ? "certificate-transparency logs (crt.sh)" : "certificate-transparency logs (CertSpotter)",
      };

      const finding: WatchFinding = {
        domain: hostname,
        matched_keyword: keyword,
        discovered_via: hit.source,
        classification: cls.classification,
        abuse_type: cls.abuse_type,
        risk_severity: cls.risk_severity,
        whois: rdap,
        evidence,
      };
      allFindings.push(finding);

      await admin.from("brand_watch_domains").insert({
        user_id: userId,
        run_id: runId,
        domain: hostname,
        matched_keyword: keyword,
        discovered_via: hit.source,
        classification: cls.classification,
        abuse_type: cls.abuse_type,
        risk_severity: cls.risk_severity,
        whois: rdap,
        evidence,
        certificate_id: hit.certId,
        certificate_common_name: hit.commonName,
        certificate_not_after: hit.notAfter,
        certificate_count: hit.count,
        first_seen: nowIso,
        last_seen: nowIso,
      });
    }

    // Email alert for new high/critical findings to the owning user
    let emailResult: { sent: boolean; error: string | null } = { sent: false, error: null };
    const highRisk = allFindings.filter((f) => f.risk_severity === "high" || f.risk_severity === "critical");
    if (highRisk.length > 0) {
      const { data: prof } = await admin
        .from("profiles")
        .select("alert_email, email, email_alerts_enabled")
        .eq("id", userId)
        .maybeSingle();
      const ownerProf = prof as { alert_email?: string | null; email?: string | null; email_alerts_enabled?: boolean | null } | null;
      const recipient = ownerProf?.alert_email?.trim() || ownerProf?.email?.trim() || null;

      if (ownerProf?.email_alerts_enabled === false) {
        emailResult = { sent: false, error: "Email notifications are disabled in account settings." };
      } else if (!recipient) {
        emailResult = { sent: false, error: "No alert email configured for this account." };
      } else {
        const subject = `[Brand Watch] ${highRisk.length} new high-risk domain(s) discovered`;
        const rowsHtml = highRisk.slice(0, 20).map((f) => `<tr>
          <td style="padding:6px;border:1px solid #ddd;font-family:monospace">${f.domain}</td>
          <td style="padding:6px;border:1px solid #ddd">${f.matched_keyword}</td>
          <td style="padding:6px;border:1px solid #ddd">${f.discovered_via}</td>
          <td style="padding:6px;border:1px solid #ddd;font-weight:bold">${f.risk_severity}</td>
          <td style="padding:6px;border:1px solid #ddd">${f.classification}</td>
        </tr>`).join("");
        const html = `
          <h2 style="font-family:sans-serif">New Brand Watch Findings</h2>
          <p style="font-family:sans-serif">${highRisk.length} new high/critical-risk domain(s) were discovered in certificate transparency logs.</p>
          <table style="border-collapse:collapse;font-family:sans-serif;font-size:13px">
            <thead><tr><th style="padding:6px;border:1px solid #ddd">Domain</th><th style="padding:6px;border:1px solid #ddd">Keyword</th><th style="padding:6px;border:1px solid #ddd">Source</th><th style="padding:6px;border:1px solid #ddd">Risk</th><th style="padding:6px;border:1px solid #ddd">Class</th></tr></thead>
            <tbody>${rowsHtml}</tbody>
          </table>
          <p style="font-family:sans-serif;font-size:12px;color:#666">Run ID: ${runId}</p>`;

        const sendRes = await sendViaResend({
          to: [recipient],
          subject,
          html,
          idempotencyHeaderKey: `brand-watch:${userId}:${runId}`,
        });
        emailResult = { sent: sendRes.accepted, error: sendRes.error };

        await admin.from("email_alerts").insert({
          user_id: userId,
          domain_name: highRisk[0].domain,
          alert_type: "brand_abuse",
          subject,
          recipient,
          sender_email: sendRes.fromEmail,
          provider: "resend",
          provider_message_id: sendRes.messageId,
          provider_response: sendRes.providerResponse,
          http_status: sendRes.httpStatus,
          sent_ok: sendRes.accepted,
          delivery_status: sendRes.status,
          last_attempt_at: nowIso,
          accepted_at: sendRes.accepted ? nowIso : null,
          failed_at: !sendRes.accepted ? nowIso : null,
          permanent_failure: sendRes.permanentFailure,
          error: sendRes.error,
        });

        await admin
          .from("brand_watch_domains")
          .update({ email_sent: sendRes.accepted, email_error: sendRes.error })
          .eq("user_id", userId)
          .in("domain", highRisk.map((f) => f.domain));
      }
    }

    const durationMs = Date.now() - startedMs;
    const finalStatus: "completed" | "partial" = apiErrors.length > 0 ? "partial" : "completed";
    await admin
      .from("brand_watch_runs")
      .update({
        finished_at: new Date().toISOString(),
        keywords_scanned: keywordRows.length,
        results_retrieved: totalRetrieved,
        domains_scanned: dedupedHits.size,
        new_findings: allFindings.length,
        duration_ms: durationMs,
        api_errors: apiErrors.length > 0 ? apiErrors : null,
        sources_used: [...sourcesUsed],
        status: finalStatus,
        error: apiErrors.length > 0 ? apiErrors.map((e) => e.error).join(" | ") : null,
      })
      .eq("id", runId);

    return {
      run_id: runId,
      status: finalStatus,
      keywords_scanned: keywordRows.length,
      results_retrieved: totalRetrieved,
      domains_scanned: dedupedHits.size,
      new_findings: allFindings.length,
      high_risk: highRisk.length,
      api_errors: apiErrors,
      sources_used: [...sourcesUsed],
      duration_ms: durationMs,
      email: emailResult,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    await admin
      .from("brand_watch_runs")
      .update({
        finished_at: new Date().toISOString(),
        duration_ms: Date.now() - startedMs,
        status: "failed",
        error: message,
      })
      .eq("id", runId);
    throw err;
  }
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 200, headers: corsHeaders });
  }
  if (req.method !== "POST") {
    return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL") as string;
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") as string;
  const anonKey = req.headers.get("apikey")?.trim() || Deno.env.get("SUPABASE_ANON_KEY") || "";
  const admin = createClient(supabaseUrl, serviceRoleKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  try {
    let body: { keyword?: unknown; trigger?: unknown } = {};
    try {
      const text = await req.text();
      if (text) body = JSON.parse(text) as { keyword?: unknown; trigger?: unknown };
    } catch { /* empty body allowed */ }

    const authHeader = req.headers.get("Authorization") ?? "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";

    let callerUserId: string | null = null;
    if (token && token !== serviceRoleKey && token !== anonKey) {
      callerUserId = await verifyCallerUser(supabaseUrl, admin, anonKey, token);
      if (!callerUserId) {
        return jsonResponse({ ok: false, error: "Invalid or expired session. Please sign in again." }, 401);
      }
    }

    const isCron = !callerUserId && (token === serviceRoleKey || token === anonKey || body.trigger === "cron");
    if (!callerUserId && !isCron) {
      return jsonResponse({ ok: false, error: "Authentication required." }, 401);
    }

    if (callerUserId) {
      const unverifiedResp = await assertUserEmailVerified(admin, callerUserId, corsHeaders);
      if (unverifiedResp) return unverifiedResp;

      let query = admin
        .from("brand_keywords")
        .select("id, keyword, user_id")
        .eq("user_id", callerUserId)
        .eq("active", true);

      if (typeof body.keyword === "string" && body.keyword.trim()) {
        query = query.ilike("keyword", normalizeKeyword(body.keyword));
      }

      const { data: kwRows, error: kwErr } = await query;
      if (kwErr) throw kwErr;

      const rows = (kwRows ?? []) as Array<{ id: string; keyword: string }>;
      if (rows.length === 0) {
        return jsonResponse({
          ok: false,
          error: "Add at least one active watched keyword before running a Brand Watch scan.",
        }, 400);
      }

      const scanRes = await runUserBrandWatchScan(admin, callerUserId, rows);
      if (scanRes.status === "failed") {
        return jsonResponse({
          ok: false,
          ...scanRes,
          error: scanRes.api_errors[0]?.error ?? "Brand Watch scan failed because CT log sources were unavailable.",
        }, 502);
      }

      return jsonResponse({ ok: true, ...scanRes });
    }

    // Scheduled cron run: execute isolated per-user scans for all active keyword owners
    const { data: allKeywords, error: allErr } = await admin
      .from("brand_keywords")
      .select("id, keyword, user_id")
      .eq("active", true)
      .not("user_id", "is", null);
    if (allErr) throw allErr;

    const byUser = new Map<string, Array<{ id: string; keyword: string }>>();
    for (const row of (allKeywords ?? []) as Array<{ id: string; keyword: string; user_id: string | null }>) {
      if (!row.user_id) continue;
      const list = byUser.get(row.user_id) ?? [];
      list.push({ id: row.id, keyword: row.keyword });
      byUser.set(row.user_id, list);
    }

    const summaries = [];
    for (const [uid, kws] of byUser.entries()) {
      summaries.push(await runUserBrandWatchScan(admin, uid, kws));
    }

    return jsonResponse({
      ok: true,
      users_scanned: summaries.length,
      runs: summaries,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error("brand-watch error:", message);
    return jsonResponse({ ok: false, error: message }, 500);
  }
});
