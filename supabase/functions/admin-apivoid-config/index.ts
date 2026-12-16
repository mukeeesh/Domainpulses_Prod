import { createClient } from "npm:@supabase/supabase-js@2.57.4";
import {
  fetchApiVoidAccountInfo,
  fetchApiVoidParkedDomain,
  normalizeApiVoidHost,
} from "../_shared/apivoid.ts";
import { assertUserEmailVerified } from "../_shared/authGuard.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
};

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
): Promise<{ id: string } | null> {
  try {
    const { data, error } = await adminClient.auth.getUser(token);
    if (!error && data?.user?.id) return { id: data.user.id };
  } catch { /* fall through */ }

  if (!anonKey) return null;
  try {
    const resp = await fetch(`${supabaseUrl}/auth/v1/user`, {
      headers: { apikey: anonKey, Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(5000),
    });
    if (!resp.ok) return null;
    const u = await resp.json() as { id?: unknown };
    return typeof u?.id === "string" && u.id ? { id: u.id } : null;
  } catch {
    return null;
  }
}

async function resolveOutboundIp(): Promise<string | null> {
  try {
    const resp = await fetch("https://api.ipify.org?format=json", {
      signal: AbortSignal.timeout(3000),
    });
    if (!resp.ok) return null;
    const json = await resp.json() as { ip?: unknown };
    return typeof json.ip === "string" ? json.ip : null;
  } catch {
    return null;
  }
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 200, headers: corsHeaders });
  }
  if (req.method !== "POST") {
    return jsonResponse({ error: "Method not allowed" }, 405);
  }

  try {
    const authHeader = req.headers.get("Authorization") ?? "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    if (!token) {
      return jsonResponse({ error: "Authentication required." }, 401);
    }

    const supabaseUrl = Deno.env.get("SUPABASE_URL") ?? "";
    const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
    const anonKey = req.headers.get("apikey")?.trim() || Deno.env.get("SUPABASE_ANON_KEY") || "";
    const adminClient = createClient(supabaseUrl, serviceRoleKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });

    const caller = await verifyCallerUser(supabaseUrl, adminClient, anonKey, token);
    if (!caller) {
      return jsonResponse({ error: "Invalid session." }, 401);
    }

    const unverifiedResp = await assertUserEmailVerified(adminClient, caller.id, corsHeaders);
    if (unverifiedResp) return unverifiedResp;

    const { data: callerProfile } = await adminClient
      .from("profiles")
      .select("role")
      .eq("id", caller.id)
      .maybeSingle();

    if ((callerProfile as { role?: string } | null)?.role !== "admin") {
      return jsonResponse({ error: "Forbidden: administrator access required." }, 403);
    }

    let reqBody: { mode?: unknown; test_host?: unknown } = {};
    try {
      const raw = await req.text();
      if (raw) reqBody = JSON.parse(raw) as { mode?: unknown; test_host?: unknown };
    } catch { /* empty body allowed */ }

    const mode = reqBody.mode === "test_auth"
      ? "test_auth"
      : reqBody.mode === "test_parked"
      ? "test_parked"
      : reqBody.mode === "test_connection"
      ? "test_connection"
      : "status";
    const requestedHost = typeof reqBody.test_host === "string" && reqBody.test_host.trim()
      ? reqBody.test_host.trim()
      : "example.com";
    const normalizedHost = normalizeApiVoidHost(requestedHost) ?? "example.com";

    // Never expose raw API keys — inspect presence only
    const apiKey = Deno.env.get("APIVOID_API_KEY")?.trim() ?? "";
    const isConfigured = apiKey.length > 0;

    const { data: existingConfig } = await adminClient
      .from("apivoid_provider_config")
      .select("*")
      .eq("id", 1)
      .maybeSingle();

    let currentConfig = existingConfig as Record<string, unknown> | null;
    const nowIso = new Date().toISOString();

    if (mode === "status") {
      const patch = {
        id: 1,
        provider: "apivoid",
        env_var_name: "APIVOID_API_KEY",
        is_configured: isConfigured,
        ...(!isConfigured
          ? {
              connection_status: "missing",
              account_auth_status: "missing",
              parked_api_status: "missing",
              last_error: "APIVOID_API_KEY is not configured in Supabase Edge Function secrets.",
            }
          : !existingConfig || (existingConfig as { connection_status?: string }).connection_status === "missing"
          ? {
              connection_status: "untested",
              account_auth_status: "unknown",
              parked_api_status: "unknown",
            }
          : {}),
        updated_at: nowIso,
      };
      const { data: upserted } = await adminClient
        .from("apivoid_provider_config")
        .upsert(patch, { onConflict: "id" })
        .select("*")
        .maybeSingle();
      if (upserted) currentConfig = upserted as Record<string, unknown>;

      return jsonResponse({
        ok: true,
        provider: "APIVoid v2",
        provider_website: "https://www.apivoid.com/",
        docs_url: "https://docs.apivoid.com/",
        env_var_name: "APIVOID_API_KEY",
        is_configured: isConfigured,
        config: currentConfig,
      });
    }

    // Live diagnostic execution:
    // - test_auth: Account Info API only (0 credits)
    // - test_parked: Parked Domain API only (2 credits)
    // - test_connection: Account Info + Parked Domain API
    let connectionStatus: "connected" | "failed" | "missing" | "untested" = isConfigured ? "untested" : "missing";
    let accountAuthStatus: "valid" | "invalid" | "unknown" | "missing" =
      (currentConfig?.account_auth_status as "valid" | "invalid" | "unknown" | "missing" | undefined) ??
      (isConfigured ? "unknown" : "missing");
    let parkedApiStatus:
      | "available"
      | "permission_denied"
      | "insufficient_credits"
      | "ip_restricted"
      | "error"
      | "unknown"
      | "missing" =
      (currentConfig?.parked_api_status as
        | "available"
        | "permission_denied"
        | "insufficient_credits"
        | "ip_restricted"
        | "error"
        | "unknown"
        | "missing"
        | undefined) ?? (isConfigured ? "unknown" : "missing");

    let planName: string | null = (currentConfig?.plan_name as string | null) ?? null;
    let availableCredits: number | null =
      typeof currentConfig?.available_credits === "number" ? currentConfig.available_credits : null;
    let creditsUsed: number | null =
      typeof currentConfig?.credits_used === "number" ? currentConfig.credits_used : null;
    let quotaSummary: Record<string, unknown> | null =
      (currentConfig?.quota_summary as Record<string, unknown> | null) ?? null;
    let lastSuccessAt: string | null = (currentConfig?.last_success_at as string | null) ?? null;
    let lastError: string | null = null;
    let lastErrorDetails: Record<string, unknown> | null = null;
    let parkedSampleResult: Record<string, unknown> | null = null;
    let lastHttpStatus: number | null = null;

    if (!isConfigured) {
      connectionStatus = "missing";
      accountAuthStatus = "missing";
      parkedApiStatus = "missing";
      lastError = "APIVOID_API_KEY is not configured in Supabase Edge Function secrets.";
    } else {
      const accountRes = mode === "test_auth" || mode === "test_connection"
        ? await fetchApiVoidAccountInfo(apiKey)
        : null;
      if (accountRes) {
        lastHttpStatus = accountRes.status;
        if (accountRes.ok) {
          accountAuthStatus = "valid";
          planName = accountRes.planName ?? planName;
          availableCredits = accountRes.availableCredits ?? availableCredits;
          creditsUsed = accountRes.creditsUsed ?? creditsUsed;
        } else {
          const errCode = accountRes.errorDetails?.code ?? "upstream_error";
          accountAuthStatus = errCode === "auth_invalid" || accountRes.status === 401 || accountRes.status === 403
            ? "invalid"
            : "unknown";
        }
      }

      const parkedRes = mode === "test_parked" || mode === "test_connection"
        ? await fetchApiVoidParkedDomain(apiKey, normalizedHost)
        : null;
      if (parkedRes) {
        lastHttpStatus = parkedRes.status;
      }

      const effectiveQuota = parkedRes?.quota.raw
        ? parkedRes.quota
        : accountRes?.quota.raw
        ? accountRes.quota
        : parkedRes?.quota ?? accountRes?.quota ?? null;
      if (effectiveQuota?.available !== null && effectiveQuota?.available !== undefined) {
        availableCredits = effectiveQuota.available;
      }
      if (effectiveQuota?.call_usage !== null && effectiveQuota?.call_usage !== undefined) {
        creditsUsed = effectiveQuota.call_usage;
      }

      quotaSummary = {
        ...(quotaSummary ?? {}),
        ...(effectiveQuota
          ? {
              raw: effectiveQuota.raw,
              overage_allowed: effectiveQuota.overage_allowed,
              overage_limit: effectiveQuota.overage_limit,
              reset: effectiveQuota.reset,
            }
          : {}),
        available: availableCredits,
        call_usage: creditsUsed,
        last_http_status: lastHttpStatus,
        ...(accountRes ? { account_info_status: accountRes.status } : {}),
        ...(parkedRes ? { parked_domain_status: parkedRes.status } : {}),
      };

      if (mode === "test_auth" && accountRes) {
        if (accountRes.ok) {
          connectionStatus = parkedApiStatus === "available" ? "connected" : "untested";
          lastSuccessAt = nowIso;
          lastError = null;
          lastErrorDetails = null;
        } else {
          connectionStatus = "failed";
          lastError = accountRes.error ?? "APIVoid authentication test failed.";
          const outboundIp = accountRes.status === 403 ? await resolveOutboundIp() : null;
          lastErrorDetails = {
            account_info: accountRes.errorDetails ? { ...accountRes.errorDetails } : { ok: false, http_status: accountRes.status },
            outbound_ip: outboundIp,
            last_http_status: accountRes.status,
            checked_at: nowIso,
          };
        }
      } else if (parkedRes) {
        if (parkedRes.ok) {
          connectionStatus = "connected";
          parkedApiStatus = "available";
          lastSuccessAt = nowIso;
          lastError = null;
          lastErrorDetails = null;
          if (accountAuthStatus !== "valid") {
            accountAuthStatus = "valid";
          }
          parkedSampleResult = {
            host: parkedRes.host,
            parked_domain: parkedRes.parkedDomain,
            a_records_found: parkedRes.aRecordsFound,
            ns_records_found: parkedRes.nsRecordsFound,
            mx_records_found: parkedRes.mxRecordsFound,
            txt_records_found: parkedRes.txtRecordsFound,
            elapsed_ms: parkedRes.elapsedMs,
          };
        } else {
          connectionStatus = "failed";
          const code = parkedRes.errorDetails?.code ?? accountRes?.errorDetails?.code ?? "upstream_error";
          if (code === "insufficient_credits") {
            parkedApiStatus = "insufficient_credits";
          } else if (code === "ip_restricted") {
            parkedApiStatus = "ip_restricted";
          } else if (code === "permission_denied" || code === "auth_invalid") {
            parkedApiStatus = "permission_denied";
          } else {
            parkedApiStatus = "error";
          }

          const outboundIp =
            parkedRes.status === 403 || accountRes?.status === 403 ? await resolveOutboundIp() : null;

          lastError = parkedRes.error ?? accountRes?.error ?? "APIVoid Parked Domain test failed.";
          lastErrorDetails = {
            ...(accountRes
              ? {
                  account_info: accountRes.errorDetails
                    ? { ...accountRes.errorDetails }
                    : { ok: accountRes.ok, http_status: accountRes.status, plan_name: accountRes.planName },
                }
              : {}),
            parked_domain: parkedRes.errorDetails
              ? { ...parkedRes.errorDetails }
              : { ok: parkedRes.ok, http_status: parkedRes.status },
            test_host: normalizedHost,
            outbound_ip: outboundIp,
            last_http_status: parkedRes.status,
            checked_at: nowIso,
          };
        }
      }
    }

    const { data: updatedConfig } = await adminClient
      .from("apivoid_provider_config")
      .upsert(
        {
          id: 1,
          provider: "apivoid",
          env_var_name: "APIVOID_API_KEY",
          is_configured: isConfigured,
          connection_status: connectionStatus,
          account_auth_status: accountAuthStatus,
          parked_api_status: parkedApiStatus,
          plan_name: planName,
          available_credits: availableCredits,
          credits_used: creditsUsed,
          quota_summary: quotaSummary,
          last_tested_at: nowIso,
          last_success_at: lastSuccessAt,
          last_error: lastError,
          last_error_details: lastErrorDetails,
          updated_at: nowIso,
        },
        { onConflict: "id" },
      )
      .select("*")
      .maybeSingle();

    return jsonResponse({
      ok: mode === "test_auth" ? accountAuthStatus === "valid" : connectionStatus === "connected",
      provider: "APIVoid v2",
      provider_website: "https://www.apivoid.com/",
      docs_url: "https://docs.apivoid.com/",
      env_var_name: "APIVOID_API_KEY",
      is_configured: isConfigured,
      connection_status: connectionStatus,
      account_auth_status: accountAuthStatus,
      parked_api_status: parkedApiStatus,
      plan_name: planName,
      available_credits: availableCredits,
      credits_used: creditsUsed,
      last_http_status: lastHttpStatus,
      last_tested_at: nowIso,
      last_success_at: lastSuccessAt,
      last_error: lastError,
      last_error_details: lastErrorDetails,
      parked_sample: parkedSampleResult,
      config: updatedConfig ?? currentConfig,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Failed to inspect APIVoid configuration.";
    return jsonResponse({ error: message }, 500);
  }
});
