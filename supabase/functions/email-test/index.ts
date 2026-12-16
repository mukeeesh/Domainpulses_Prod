import { createClient } from "npm:@supabase/supabase-js@2.57.4";
import { inspectResendConfiguration, sendViaResend } from "../_shared/resend.ts";
import { assertUserEmailVerified } from "../_shared/authGuard.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
};

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 200, headers: corsHeaders });
  }

  try {
    const authHeader = req.headers.get("Authorization") ?? "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    if (!token) {
      return new Response(
        JSON.stringify({ sent: false, error: "Please sign in again to inspect or test alert email." }),
        { status: 401, headers: { ...corsHeaders, "Content-Type": "application/json" } },
      );
    }

    const supabaseUrl = Deno.env.get("SUPABASE_URL") as string;
    const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") as string;
    const anonKey = req.headers.get("apikey")?.trim() || Deno.env.get("SUPABASE_ANON_KEY") || "";
    const admin = createClient(supabaseUrl, serviceRoleKey);

    let user: { id: string; email?: string | null } | null = null;
    try {
      const { data: userData, error: authErr } = await admin.auth.getUser(token);
      if (!authErr && userData?.user?.id) {
        user = { id: userData.user.id, email: userData.user.email ?? null };
      }
    } catch { /* fall through */ }
    if (!user && anonKey) {
      const authResp = await fetch(`${supabaseUrl}/auth/v1/user`, {
        headers: { apikey: anonKey, Authorization: `Bearer ${token}` },
        signal: AbortSignal.timeout(5000),
      });
      if (authResp.ok) {
        const u = await authResp.json() as { id?: unknown; email?: string | null };
        if (typeof u?.id === "string" && u.id) user = { id: u.id, email: u.email ?? null };
      }
    }
    if (!user) {
      return new Response(
        JSON.stringify({ sent: false, error: "Invalid session. Please sign in again." }),
        { status: 401, headers: { ...corsHeaders, "Content-Type": "application/json" } },
      );
    }

    const unverifiedResp = await assertUserEmailVerified(admin, user.id, corsHeaders);
    if (unverifiedResp) return unverifiedResp;

    let reqBody: { mode?: unknown; email?: unknown; domain_id?: unknown } = {};
    try {
      const raw = await req.text();
      if (raw) reqBody = JSON.parse(raw) as { mode?: unknown; email?: unknown; domain_id?: unknown };
    } catch { /* empty body allowed */ }

    const mode = reqBody.mode === "config_status" ? "config_status" : "send_test";
    const diag = await inspectResendConfiguration(admin);

    if (mode === "config_status") {
      const fullyConfigured = Boolean(
        diag.apiKeyConfigured &&
          !diag.usingDefaultOnboarding &&
          diag.domainVerified &&
          diag.webhookSecretConfigured,
      );
      const { data: cfgRow } = await admin
        .from("email_provider_config")
        .select("last_accepted_at, last_delivered_at, last_failed_at, last_error")
        .eq("id", 1)
        .maybeSingle();
      const cfg = cfgRow as {
        last_accepted_at?: string | null;
        last_delivered_at?: string | null;
        last_failed_at?: string | null;
        last_error?: string | null;
      } | null;
      const configurationStatus = !diag.apiKeyConfigured
        ? "missing_api_key"
        : diag.usingDefaultOnboarding
        ? "missing_sender_config"
        : !diag.domainVerified
        ? "domain_unverified"
        : !diag.webhookSecretConfigured
        ? "webhook_missing"
        : "ready";
      return new Response(
        JSON.stringify({
          ok: true,
          fully_configured: fullyConfigured,
          configuration_status: configurationStatus,
          provider: diag.provider,
          api_key_configured: diag.apiKeyConfigured,
          webhook_secret_configured: diag.webhookSecretConfigured,
          from_email: diag.fromEmail,
          sender_email: diag.fromEmail,
          sender_domain: diag.senderDomain,
          using_default_onboarding: diag.usingDefaultOnboarding,
          domain_verified: diag.domainVerified,
          domain_status: diag.domainStatus,
          domains: diag.domains,
          diagnostic_error: diag.diagnosticError,
          webhook_url: `${supabaseUrl}/functions/v1/resend-webhook`,
          last_accepted_at: cfg?.last_accepted_at ?? null,
          last_delivered_at: cfg?.last_delivered_at ?? null,
          last_failed_at: cfg?.last_failed_at ?? null,
          last_error: cfg?.last_error ?? null,
        }),
        { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } },
      );
    }

    if (!diag.apiKeyConfigured) {
      return new Response(
        JSON.stringify({
          sent: false,
          delivery_status: "not_configured",
          sender_email: diag.fromEmail,
          error: "Email service is not configured (missing RESEND_API_KEY).",
        }),
        { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } },
      );
    }

    const userClient = anonKey
      ? createClient(supabaseUrl, anonKey, {
          global: { headers: { Authorization: `Bearer ${token}` } },
          auth: { autoRefreshToken: false, persistSession: false },
        })
      : admin;

    const domainId = typeof reqBody.domain_id === "string" && reqBody.domain_id.trim()
      ? reqBody.domain_id.trim()
      : null;
    const requestedEmail = typeof reqBody.email === "string" && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(reqBody.email.trim())
      ? reqBody.email.trim().toLowerCase()
      : null;

    let domainName: string | null = null;
    let domainAlertEmail: string | null = null;
    if (domainId) {
      const domRes = await admin
        .from("domains")
        .select("name, alert_email")
        .eq("id", domainId)
        .eq("user_id", user.id)
        .maybeSingle();
      let domRow = domRes.data;
      if (domRes.error && userClient !== admin) {
        ({ data: domRow } = await userClient
          .from("domains")
          .select("name, alert_email")
          .eq("id", domainId)
          .eq("user_id", user.id)
          .maybeSingle());
      }
      domainName = (domRow as { name?: string; alert_email?: string | null } | null)?.name ?? null;
      domainAlertEmail = (domRow as { name?: string; alert_email?: string | null } | null)?.alert_email ?? null;
    }

    const profRes = await admin
      .from("profiles")
      .select("alert_email, email, email_alerts_enabled")
      .eq("id", user.id)
      .maybeSingle();
    let profileRow = profRes.data;
    if (profRes.error && userClient !== admin) {
      ({ data: profileRow } = await userClient
        .from("profiles")
        .select("alert_email, email, email_alerts_enabled")
        .eq("id", user.id)
        .maybeSingle());
    }
    const profileTyped = profileRow as { alert_email?: string | null; email?: string | null; email_alerts_enabled?: boolean | null } | null;
    const profileAlertEmail = profileTyped?.alert_email ?? null;
    const recipient = requestedEmail || domainAlertEmail || profileAlertEmail || profileTyped?.email || user.email || null;
    const subject = domainName
      ? `Alert email confirmed for ${domainName} — Domain Monitor`
      : "Alert email confirmed — Domain Monitor";

    if (!recipient) {
      return new Response(
        JSON.stringify({ sent: false, delivery_status: "not_configured", sender_email: diag.fromEmail, error: "No alert email is saved yet" }),
        { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } },
      );
    }

    const scopeLabel = domainName
      ? `<strong>${domainName}</strong>`
      : "your monitored domains in this console";

    const sendRes = await sendViaResend({
      to: [recipient],
      subject,
      html: `<div style="font-family:sans-serif;max-width:480px;margin:0 auto;padding:24px">
        <h2 style="color:#0f172a">Alert email confirmed</h2>
        <p style="color:#334155;font-size:14px;line-height:1.6">
          Uptime alerts and brand abuse findings for ${scopeLabel}
          will be sent to <strong>${recipient}</strong>.
        </p>
        <p style="color:#64748b;font-size:12px">
          You received this because the address was saved in your Domain Monitor console.
        </p>
      </div>`,
    });

    const nowIso = new Date().toISOString();

    await admin.from("email_alerts").insert({
      user_id: user.id,
      domain_id: domainId,
      domain_name: domainName,
      alert_type: "test_email",
      subject,
      recipient,
      sender_email: sendRes.fromEmail,
      provider: "resend",
      provider_message_id: sendRes.messageId,
      provider_response: sendRes.providerResponse,
      http_status: sendRes.httpStatus,
      sent_ok: sendRes.accepted,
      delivery_status: sendRes.status,
      permanent_failure: sendRes.permanentFailure,
      accepted_at: sendRes.accepted ? nowIso : null,
      failed_at: !sendRes.accepted ? nowIso : null,
      last_attempt_at: nowIso,
      error: sendRes.error,
    });

    await admin.from("email_provider_config").upsert(
      {
        id: 1,
        ...(sendRes.accepted
          ? { last_accepted_at: nowIso, last_error: null }
          : { last_failed_at: nowIso, last_error: sendRes.error }),
        updated_at: nowIso,
      },
      { onConflict: "id" },
    );

    return new Response(
      JSON.stringify({
        sent: sendRes.accepted,
        delivery_status: sendRes.status,
        provider: "resend",
        from_email: sendRes.fromEmail,
        sender_email: sendRes.fromEmail,
        recipient,
        http_status: sendRes.httpStatus,
        domain_verified: diag.domainVerified,
        domain_status: diag.domainStatus,
        provider_message_id: sendRes.messageId,
        provider_response: sendRes.providerResponse,
        permanent_failure: sendRes.permanentFailure,
        error: sendRes.error,
      }),
      { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } },
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    return new Response(
      JSON.stringify({ sent: false, error: message }),
      { status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" } },
    );
  }
});
