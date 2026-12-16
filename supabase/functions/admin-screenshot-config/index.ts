import { createClient } from "npm:@supabase/supabase-js@2.57.4";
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

    let reqBody: { mode?: unknown } = {};
    try {
      const raw = await req.text();
      if (raw) reqBody = JSON.parse(raw) as { mode?: unknown };
    } catch { /* empty body allowed */ }
    const mode = reqBody.mode === "test_connection" ? "test_connection" : "status";

    // Never read or return raw secret values to callers — check boolean presence only
    const directS1Key = Deno.env.get("SCREENSHOTONE_ACCESS_KEY")?.trim() ?? "";
    const fallbackUrl = Deno.env.get("SCREENSHOT_SERVICE_URL")?.trim() ?? "";
    const fallbackSecret = Deno.env.get("SCREENSHOT_API_KEY")?.trim() ?? "";
    const urlIsScreenshotOne = fallbackUrl.includes("screenshotone.com");
    const accessKey = directS1Key || (urlIsScreenshotOne ? fallbackSecret : "");
    const isConfigured = accessKey.length > 0;
    const fallbackConfigured = !urlIsScreenshotOne && fallbackUrl.length > 0 && fallbackSecret.length > 0;

    // Collect capture stats from incidents table
    const since30d = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString();
    const [totalRes, capturedRes, failedRes, recentRes] = await Promise.all([
      adminClient.from("monitoring_incidents").select("id", { count: "exact", head: true }),
      adminClient.from("monitoring_incidents").select("id", { count: "exact", head: true }).in("screenshot_status", ["captured", "error_page_captured"]),
      adminClient.from("monitoring_incidents").select("id", { count: "exact", head: true }).in("screenshot_status", ["failed", "unavailable", "retry_scheduled"]),
      adminClient.from("monitoring_incidents").select("id", { count: "exact", head: true }).gte("detected_at", since30d).in("screenshot_status", ["captured", "error_page_captured"]),
    ]);

    const captureStats = {
      total_incidents: totalRes.count ?? 0,
      captured_count: capturedRes.count ?? 0,
      failed_count: failedRes.count ?? 0,
      last_30d_captured: recentRes.count ?? 0,
    };

    const { data: existingConfig } = await adminClient
      .from("screenshot_provider_config")
      .select("*")
      .eq("id", 1)
      .maybeSingle();

    let nextConfig = existingConfig as Record<string, unknown> | null;
    const nowIso = new Date().toISOString();

    if (mode === "status") {
      const patch = {
        id: 1,
        provider: "screenshotone",
        env_var_name: "SCREENSHOTONE_ACCESS_KEY",
        fallback_provider: "playwright",
        fallback_env_var: "SCREENSHOT_SERVICE_URL",
        is_configured: isConfigured,
        ...(!isConfigured && (!existingConfig || (existingConfig as { last_test_status?: string }).last_test_status === "valid")
          ? {
              last_test_status: "missing",
              last_error: "SCREENSHOTONE_ACCESS_KEY is not configured in Supabase Edge Function secrets.",
            }
          : {}),
        usage_summary: {
          ...((existingConfig as { usage_summary?: Record<string, unknown> } | null)?.usage_summary ?? {}),
          ...captureStats,
        },
        updated_at: nowIso,
      };
      const { data: upserted } = await adminClient
        .from("screenshot_provider_config")
        .upsert(patch, { onConflict: "id" })
        .select("*")
        .maybeSingle();
      if (upserted) nextConfig = upserted as Record<string, unknown>;

      return jsonResponse({
        ok: true,
        provider: "ScreenshotOne",
        provider_website: "https://screenshotone.com/",
        docs_url: "https://screenshotone.com/docs/options/",
        env_var_name: "SCREENSHOTONE_ACCESS_KEY",
        is_configured: isConfigured,
        fallback_provider: "Self-Hosted Playwright",
        fallback_env_var: "SCREENSHOT_SERVICE_URL / SCREENSHOT_API_KEY",
        fallback_configured: fallbackConfigured,
        config: nextConfig,
        capture_stats: captureStats,
      });
    }

    // Live authenticated backend test without leaking credentials
    let testOk = false;
    let testStatus: "valid" | "invalid" | "missing" | "error" = "missing";
    let testError: string | null = null;
    let lastSuccessAt = (existingConfig as { last_success_at?: string | null } | null)?.last_success_at ?? null;
    let quotaRemaining: string | null = null;
    let quotaLimit: string | null = null;
    let fallbackHealthy: boolean | null = null;
    let fallbackError: string | null = null;

    if (!isConfigured) {
      testStatus = "missing";
      testError = "SCREENSHOTONE_ACCESS_KEY is not configured in Supabase Edge Function secrets.";
    } else {
      try {
        const testUrl = new URL("https://api.screenshotone.com/take");
        testUrl.searchParams.set("url", "https://example.com");
        testUrl.searchParams.set("format", "png");
        testUrl.searchParams.set("viewport_width", "640");
        testUrl.searchParams.set("viewport_height", "360");
        testUrl.searchParams.set("cache", "false");
        testUrl.searchParams.set("timeout", "10");

        const resp = await fetch(testUrl.toString(), {
          method: "GET",
          headers: { "X-Access-Key": accessKey },
          signal: AbortSignal.timeout(15000),
        });

        quotaRemaining = resp.headers.get("x-ratelimit-remaining");
        quotaLimit = resp.headers.get("x-ratelimit-limit");

        if (resp.ok) {
          const contentType = resp.headers.get("content-type") ?? "";
          const bytes = new Uint8Array(await resp.arrayBuffer());
          const isPng = bytes.length >= 8 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47;
          if (contentType.includes("image/") || isPng) {
            testOk = true;
            testStatus = "valid";
            lastSuccessAt = nowIso;
            testError = null;
          } else {
            testStatus = "error";
            testError = `Unexpected content-type from ScreenshotOne (${contentType || "unknown"})`;
          }
        } else {
          const txt = await resp.text();
          let code = `http_${resp.status}`;
          let msg = `ScreenshotOne returned HTTP ${resp.status}`;
          try {
            const parsed = JSON.parse(txt) as { error_code?: string; error_message?: string };
            if (parsed.error_code) code = parsed.error_code;
            if (parsed.error_message) msg = `ScreenshotOne (${code}): ${parsed.error_message}`;
          } catch {
            if (txt) msg += `: ${txt.slice(0, 140)}`;
          }
          testStatus = code.includes("access_key") || resp.status === 401 || resp.status === 403 ? "invalid" : "error";
          testError = msg;
        }
      } catch (err) {
        testStatus = "error";
        testError = err instanceof Error ? err.message : String(err);
      }
    }

    if (fallbackConfigured) {
      try {
        if (fallbackUrl.includes(".netlify/functions/")) {
          const hResp = await fetch(fallbackUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-Screenshot-Secret": fallbackSecret },
            body: JSON.stringify({ mode: "health" }),
            signal: AbortSignal.timeout(8000),
          });
          const hJson = await hResp.json().catch(() => ({})) as { ok?: boolean; error?: string };
          fallbackHealthy = Boolean(hResp.ok && hJson.ok);
          if (!fallbackHealthy) {
            fallbackError = hJson.error ?? `Netlify screenshot proxy returned HTTP ${hResp.status}`;
          } else if (!isConfigured) {
            testOk = true;
            testStatus = "valid";
            lastSuccessAt = nowIso;
            testError = null;
          }
        } else {
          const healthUrl = fallbackUrl.replace(/\/capture\/?$/, "/health");
          const hResp = await fetch(healthUrl, { signal: AbortSignal.timeout(6000) });
          fallbackHealthy = hResp.ok;
          if (!hResp.ok) fallbackError = `Playwright /health returned HTTP ${hResp.status}`;
        }
      } catch (err) {
        fallbackHealthy = false;
        fallbackError = err instanceof Error ? err.message : String(err);
      }
    }

    const usageSummary = {
      ...captureStats,
      ...(quotaRemaining !== null ? { provider_quota_remaining: quotaRemaining } : {}),
      ...(quotaLimit !== null ? { provider_quota_limit: quotaLimit } : {}),
      ...(fallbackConfigured ? { fallback_healthy: fallbackHealthy, fallback_error: fallbackError } : {}),
    };

    const { data: updatedConfig } = await adminClient
      .from("screenshot_provider_config")
      .upsert(
        {
          id: 1,
          provider: "screenshotone",
          env_var_name: "SCREENSHOTONE_ACCESS_KEY",
          fallback_provider: "playwright",
          fallback_env_var: "SCREENSHOT_SERVICE_URL",
          is_configured: isConfigured,
          last_test_status: testStatus,
          last_tested_at: nowIso,
          last_success_at: lastSuccessAt,
          last_error: testError,
          usage_summary: usageSummary,
          updated_at: nowIso,
        },
        { onConflict: "id" },
      )
      .select("*")
      .maybeSingle();

    return jsonResponse({
      ok: testOk,
      provider: "ScreenshotOne",
      provider_website: "https://screenshotone.com/",
      docs_url: "https://screenshotone.com/docs/options/",
      env_var_name: "SCREENSHOTONE_ACCESS_KEY",
      is_configured: isConfigured,
      fallback_provider: "Self-Hosted Playwright",
      fallback_env_var: "SCREENSHOT_SERVICE_URL / SCREENSHOT_API_KEY",
      fallback_configured: fallbackConfigured,
      fallback_healthy: fallbackHealthy,
      fallback_error: fallbackError,
      test_status: testStatus,
      test_error: testError,
      config: updatedConfig ?? nextConfig,
      capture_stats: captureStats,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Failed to inspect screenshot configuration.";
    return jsonResponse({ error: message }, 500);
  }
});
