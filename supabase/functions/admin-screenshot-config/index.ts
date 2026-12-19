import { createClient } from "npm:@supabase/supabase-js@2.57.4";
import { assertUserEmailVerified } from "../_shared/authGuard.ts";
import {
  buildSignedScreenshotOneUrl,
  captureScreenshotRaw,
  isValidImageSignature,
  resolveScreenshotEnvConfig,
} from "../_shared/screenshot.ts";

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

function uint8ToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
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

async function collectTelemetry(adminClient: ReturnType<typeof createClient>) {
  const since30d = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString();
  const [totalRes, capturedRes, failedRes, recentRes, pwRes, s1Res, durRes] = await Promise.all([
    adminClient.from("monitoring_incidents").select("id", { count: "exact", head: true }),
    adminClient
      .from("monitoring_incidents")
      .select("id", { count: "exact", head: true })
      .in("screenshot_status", ["captured", "error_page_captured"]),
    adminClient
      .from("monitoring_incidents")
      .select("id", { count: "exact", head: true })
      .in("screenshot_status", ["failed", "unavailable", "retry_scheduled"]),
    adminClient
      .from("monitoring_incidents")
      .select("id", { count: "exact", head: true })
      .gte("detected_at", since30d)
      .in("screenshot_status", ["captured", "error_page_captured"]),
    adminClient
      .from("monitoring_incidents")
      .select("id", { count: "exact", head: true })
      .eq("screenshot_provider", "playwright")
      .in("screenshot_status", ["captured", "error_page_captured"]),
    adminClient
      .from("monitoring_incidents")
      .select("id", { count: "exact", head: true })
      .eq("screenshot_provider", "screenshotone")
      .in("screenshot_status", ["captured", "error_page_captured"]),
    adminClient
      .from("monitoring_incidents")
      .select("screenshot_duration_ms, screenshot_size_bytes")
      .not("screenshot_duration_ms", "is", null)
      .limit(200),
  ]);

  let avgDurationMs: number | null = null;
  let storageBytesUsed: number | null = null;

  if (!durRes.error && Array.isArray(durRes.data) && durRes.data.length > 0) {
    const rows = durRes.data as Array<{ screenshot_duration_ms?: number | null; screenshot_size_bytes?: number | null }>;
    const durations = rows
      .map((r) => r.screenshot_duration_ms)
      .filter((v): v is number => typeof v === "number" && Number.isFinite(v) && v >= 0);
    if (durations.length > 0) {
      avgDurationMs = Math.round(durations.reduce((a, b) => a + b, 0) / durations.length);
    }
    const sizes = rows
      .map((r) => r.screenshot_size_bytes)
      .filter((v): v is number => typeof v === "number" && Number.isFinite(v) && v >= 0);
    if (sizes.length > 0) {
      storageBytesUsed = sizes.reduce((a, b) => a + b, 0);
    }
  }

  return {
    total_incidents: totalRes.count ?? 0,
    captured_count: capturedRes.count ?? 0,
    failed_count: failedRes.count ?? 0,
    last_30d_captured: recentRes.count ?? 0,
    playwright_captured_count: pwRes.count ?? 0,
    screenshotone_captured_count: s1Res.count ?? 0,
    avg_capture_duration_ms: avgDurationMs,
    storage_bytes_used: storageBytesUsed,
  };
}

async function upsertProviderConfig(
  adminClient: ReturnType<typeof createClient>,
  patch: Record<string, unknown>,
): Promise<Record<string, unknown> | null> {
  const { data, error } = await adminClient
    .from("screenshot_provider_config")
    .upsert(patch, { onConflict: "id" })
    .select("*")
    .maybeSingle();

  if (!error) return (data as Record<string, unknown> | null) ?? null;

  // Graceful fallback if DP-025 columns are not migrated yet
  const legacyPatch = { ...patch };
  delete legacyPatch.fallback_enabled;
  delete legacyPatch.browser_available;
  delete legacyPatch.avg_capture_duration_ms;
  delete legacyPatch.storage_bytes_used;
  const fallback = await adminClient
    .from("screenshot_provider_config")
    .upsert(legacyPatch, { onConflict: "id" })
    .select("*")
    .maybeSingle();
  return (fallback.data as Record<string, unknown> | null) ?? null;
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

    let reqBody: {
      mode?: unknown;
      url?: unknown;
      format?: unknown;
      full_page?: unknown;
      fallback_enabled?: unknown;
    } = {};
    try {
      const raw = await req.text();
      if (raw) reqBody = JSON.parse(raw) as typeof reqBody;
    } catch { /* empty body allowed */ }

    const mode =
      reqBody.mode === "test_connection" ||
      reqBody.mode === "capture_test" ||
      reqBody.mode === "set_fallback_enabled"
        ? reqBody.mode
        : "status";

    // Never return raw secret values — boolean presence flags only
    const env = resolveScreenshotEnvConfig();
    const isConfigured = env.playwrightConfigured;
    const fallbackConfigured = env.screenshotOneConfigured;
    const fallbackHasSecretKey = env.screenshotOneSecretKey.length > 0;

    const { data: existingRow } = await adminClient
      .from("screenshot_provider_config")
      .select("*")
      .eq("id", 1)
      .maybeSingle();
    const existingConfig = (existingRow as Record<string, unknown> | null) ?? null;
    const currentFallbackEnabled =
      typeof existingConfig?.fallback_enabled === "boolean"
        ? existingConfig.fallback_enabled
        : true;

    const captureStats = await collectTelemetry(adminClient);
    const nowIso = new Date().toISOString();

    const baseResponse = (overrides: Record<string, unknown>) => ({
      provider: "Self-Hosted Playwright",
      provider_website: "https://playwright.dev/",
      docs_url: "https://playwright.dev/python/docs/intro",
      env_var_name: "SCREENSHOT_SERVICE_URL / SCREENSHOT_API_KEY",
      is_configured: isConfigured,
      fallback_provider: "ScreenshotOne",
      fallback_env_var: "SCREENSHOTONE_ACCESS_KEY / SCREENSHOTONE_SECRET_KEY",
      fallback_configured: fallbackConfigured,
      fallback_has_secret_key: fallbackHasSecretKey,
      fallback_enabled: currentFallbackEnabled,
      capture_stats: captureStats,
      ...overrides,
    });

    // 1. Toggle fallback on/off in backend DB
    if (mode === "set_fallback_enabled") {
      if (typeof reqBody.fallback_enabled !== "boolean") {
        return jsonResponse({ error: "fallback_enabled boolean is required." }, 400);
      }
      const nextEnabled = reqBody.fallback_enabled;
      const updated = await upsertProviderConfig(adminClient, {
        id: 1,
        provider: "playwright",
        env_var_name: "SCREENSHOT_SERVICE_URL",
        fallback_provider: "screenshotone",
        fallback_env_var: "SCREENSHOTONE_ACCESS_KEY",
        is_configured: isConfigured,
        fallback_enabled: nextEnabled,
        usage_summary: {
          ...((existingConfig?.usage_summary as Record<string, unknown> | null) ?? {}),
          ...captureStats,
        },
        updated_at: nowIso,
      });

      return jsonResponse(
        baseResponse({
          ok: true,
          fallback_enabled: nextEnabled,
          config: updated ?? existingConfig,
        }),
      );
    }

    // 2. Status summary (no fake connectivity claim)
    if (mode === "status") {
      const updated = await upsertProviderConfig(adminClient, {
        id: 1,
        provider: "playwright",
        env_var_name: "SCREENSHOT_SERVICE_URL",
        fallback_provider: "screenshotone",
        fallback_env_var: "SCREENSHOTONE_ACCESS_KEY",
        is_configured: isConfigured,
        fallback_enabled: currentFallbackEnabled,
        avg_capture_duration_ms: captureStats.avg_capture_duration_ms,
        storage_bytes_used: captureStats.storage_bytes_used,
        usage_summary: {
          ...((existingConfig?.usage_summary as Record<string, unknown> | null) ?? {}),
          ...captureStats,
        },
        updated_at: nowIso,
      });

      return jsonResponse(
        baseResponse({
          ok: true,
          browser_available:
            typeof existingConfig?.browser_available === "boolean"
              ? existingConfig.browser_available
              : null,
          config: updated ?? existingConfig,
        }),
      );
    }

    // 3. Test Connection (probes Playwright /health + optional ScreenshotOne status)
    if (mode === "test_connection") {
      let primaryOk = false;
      let testStatus: "valid" | "invalid" | "missing" | "error" = "missing";
      let testError: string | null = null;
      let browserAvailable: boolean | null = null;
      let fallbackHealthy: boolean | null = null;
      let fallbackError: string | null = null;
      let quotaRemaining: string | null = null;
      let quotaLimit: string | null = null;
      let lastSuccessAt = (existingConfig?.last_success_at as string | null) ?? null;

      if (!isConfigured) {
        testStatus = "missing";
        testError = "Self-hosted Playwright is not configured (set SCREENSHOT_SERVICE_URL and SCREENSHOT_API_KEY in Supabase Edge Function secrets).";
      } else {
        try {
          const healthUrl = env.playwrightUrl.replace(/\/capture\/?$/, "/health");
          const hResp = await fetch(healthUrl, { signal: AbortSignal.timeout(8000) });
          const hJson = await hResp.json().catch(() => ({})) as {
            status?: string;
            browser_available?: boolean;
            browser_error?: string | null;
          };
          if (hResp.ok && hJson.browser_available !== false) {
            primaryOk = true;
            testStatus = "valid";
            browserAvailable = true;
            testError = null;
          } else if (hResp.ok && hJson.browser_available === false) {
            testStatus = "error";
            browserAvailable = false;
            testError = hJson.browser_error || "Playwright service reachable, but Chromium binary is unavailable.";
          } else {
            testStatus = "error";
            browserAvailable = false;
            testError = `Playwright /health returned HTTP ${hResp.status}.`;
          }
        } catch (err) {
          testStatus = "error";
          browserAvailable = false;
          testError = `Playwright service unreachable: ${err instanceof Error ? err.message : String(err)}`;
        }
      }

      if (fallbackConfigured && currentFallbackEnabled) {
        try {
          const { url: signedUrl, headers } = await buildSignedScreenshotOneUrl({
            targetUrl: "https://example.com",
            accessKey: env.screenshotOneAccessKey,
            secretKey: env.screenshotOneSecretKey,
            format: "png",
            fullPage: false,
            viewportWidth: 640,
            viewportHeight: 360,
            ignoreHostErrors: false,
            timeoutSec: 10,
          });
          const sResp = await fetch(signedUrl, {
            method: "GET",
            headers,
            signal: AbortSignal.timeout(15000),
          });
          quotaRemaining = sResp.headers.get("x-ratelimit-remaining");
          quotaLimit = sResp.headers.get("x-ratelimit-limit");
          if (sResp.ok) {
            const bytes = new Uint8Array(await sResp.arrayBuffer());
            fallbackHealthy = isValidImageSignature(bytes, "png");
            if (fallbackHealthy) {
              fallbackError = null;
              if (!primaryOk) {
                lastSuccessAt = nowIso;
              }
            } else {
              fallbackError = "ScreenshotOne returned non-PNG response payload.";
            }
          } else {
            const txt = await sResp.text();
            let code = `http_${sResp.status}`;
            let msg = `ScreenshotOne returned HTTP ${sResp.status}`;
            try {
              const parsed = JSON.parse(txt) as { error_code?: string; error_message?: string };
              if (parsed.error_code) code = parsed.error_code;
              if (parsed.error_message) msg = `ScreenshotOne (${code}): ${parsed.error_message}`;
            } catch {
              if (txt) msg += `: ${txt.slice(0, 140)}`;
            }
            fallbackHealthy = false;
            fallbackError = msg;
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
        ...(fallbackConfigured && currentFallbackEnabled
          ? { fallback_healthy: fallbackHealthy, fallback_error: fallbackError }
          : {}),
      };

      const updated = await upsertProviderConfig(adminClient, {
        id: 1,
        provider: "playwright",
        env_var_name: "SCREENSHOT_SERVICE_URL",
        fallback_provider: "screenshotone",
        fallback_env_var: "SCREENSHOTONE_ACCESS_KEY",
        is_configured: isConfigured,
        fallback_enabled: currentFallbackEnabled,
        browser_available: browserAvailable,
        last_test_status: testStatus,
        last_tested_at: nowIso,
        last_success_at: lastSuccessAt,
        last_error: testError,
        avg_capture_duration_ms: captureStats.avg_capture_duration_ms,
        storage_bytes_used: captureStats.storage_bytes_used,
        usage_summary: usageSummary,
        updated_at: nowIso,
      });

      return jsonResponse(
        baseResponse({
          ok: primaryOk,
          browser_available: browserAvailable,
          fallback_healthy: fallbackHealthy,
          fallback_error: fallbackError,
          test_status: testStatus,
          test_error: testError,
          config: updated ?? existingConfig,
        }),
      );
    }

    // 4. Live Capture Test Screenshot (uses Playwright primary -> optional ScreenshotOne fallback)
    const inputUrl = typeof reqBody.url === "string" && reqBody.url.trim()
      ? reqBody.url.trim()
      : "https://example.com";
    const rawTarget = /^https?:\/\//i.test(inputUrl) ? inputUrl : `https://${inputUrl}`;
    const format: "png" | "jpeg" = reqBody.format === "jpeg" ? "jpeg" : "png";
    const fullPage = Boolean(reqBody.full_page);

    const captureRes = await captureScreenshotRaw(adminClient, {
      domainUrl: rawTarget,
      incidentRef: "ADMIN-TEST",
      options: {
        format,
        fullPage,
        viewportWidth: 1280,
        viewportHeight: 720,
        timeoutMs: 15000,
      },
    });

    const testStatus: "valid" | "error" | "missing" = captureRes.ok
      ? "valid"
      : isConfigured || (currentFallbackEnabled && fallbackConfigured)
      ? "error"
      : "missing";

    const usageSummary = {
      ...((existingConfig?.usage_summary as Record<string, unknown> | null) ?? {}),
      ...captureStats,
      ...captureRes.fallbackQuotaInfo,
      last_test_capture_provider: captureRes.provider,
      last_test_capture_duration_ms: captureRes.durationMs,
      last_test_capture_size_bytes: captureRes.bytes?.length ?? null,
    };

    const updated = await upsertProviderConfig(adminClient, {
      id: 1,
      provider: "playwright",
      env_var_name: "SCREENSHOT_SERVICE_URL",
      fallback_provider: "screenshotone",
      fallback_env_var: "SCREENSHOTONE_ACCESS_KEY",
      is_configured: isConfigured,
      fallback_enabled: currentFallbackEnabled,
      browser_available: captureRes.provider === "playwright" && captureRes.ok
        ? true
        : (existingConfig?.browser_available as boolean | null) ?? null,
      last_test_status: testStatus,
      last_tested_at: nowIso,
      last_success_at: captureRes.ok ? nowIso : (existingConfig?.last_success_at as string | null) ?? null,
      last_error: captureRes.ok ? null : captureRes.error,
      avg_capture_duration_ms: captureStats.avg_capture_duration_ms,
      storage_bytes_used: captureStats.storage_bytes_used,
      usage_summary: usageSummary,
      updated_at: nowIso,
    });

    return jsonResponse(
      baseResponse({
        ok: captureRes.ok,
        test_status: testStatus,
        test_error: captureRes.error,
        fallback_error: captureRes.fallbackError,
        config: updated ?? existingConfig,
        test_capture: {
          captured: captureRes.ok,
          provider: captureRes.provider,
          status: captureRes.status,
          format: captureRes.format,
          full_page: fullPage,
          url: rawTarget,
          duration_ms: captureRes.durationMs,
          size_bytes: captureRes.bytes?.length ?? null,
          image_data_url: captureRes.ok && captureRes.bytes
            ? `data:${captureRes.format === "jpeg" ? "image/jpeg" : "image/png"};base64,${uint8ToBase64(captureRes.bytes)}`
            : null,
          error: captureRes.error,
        },
      }),
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : "Failed to inspect screenshot configuration.";
    return jsonResponse({ error: message }, 500);
  }
});
