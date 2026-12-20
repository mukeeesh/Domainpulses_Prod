import { createClient } from "npm:@supabase/supabase-js@2.57.4";
import { captureIncidentScreenshot } from "../_shared/screenshot.ts";
import { sendViaResend } from "../_shared/resend.ts";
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
    return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
  }

  try {
    const authHeader = req.headers.get("Authorization") ?? "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    if (!token) {
      return jsonResponse({ ok: false, error: "Authentication required." }, 401);
    }

    const supabaseUrl = Deno.env.get("SUPABASE_URL") ?? "";
    const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
    const anonKey = req.headers.get("apikey")?.trim() || Deno.env.get("SUPABASE_ANON_KEY") || "";
    const adminClient = createClient(supabaseUrl, serviceRoleKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });

    const caller = await verifyCallerUser(supabaseUrl, adminClient, anonKey, token);
    if (!caller) {
      return jsonResponse({ ok: false, error: "Invalid session." }, 401);
    }

    const unverifiedResp = await assertUserEmailVerified(adminClient, caller.id, corsHeaders);
    if (unverifiedResp) return unverifiedResp;

    const { data: callerProfile } = await adminClient
      .from("profiles")
      .select("role")
      .eq("id", caller.id)
      .maybeSingle();
    const isAdmin = (callerProfile as { role?: string } | null)?.role === "admin";

    const body = await req.json() as {
      alert_id?: unknown;
      incident_id?: unknown;
      domain_id?: unknown;
      target?: unknown;
      mode?: unknown;
    };
    const mode = body?.mode === "sync_status"
      ? "sync_status"
      : body?.mode === "capture_screenshot"
      ? "capture_screenshot"
      : "retry";
    const nowIso = new Date().toISOString();

    if (mode === "capture_screenshot") {
      let incidentId = typeof body?.incident_id === "string" ? body.incident_id.trim() : "";
      const domainIdParam = typeof body?.domain_id === "string" ? body.domain_id.trim() : "";
      const targetParam = body?.target === "recovery" ? "recovery" : body?.target === "outage" ? "outage" : null;

      if (!incidentId && domainIdParam) {
        const { data: latestInc } = await adminClient
          .from("monitoring_incidents")
          .select("id")
          .eq("domain_id", domainIdParam)
          .order("detected_at", { ascending: false })
          .limit(1)
          .maybeSingle();
        incidentId = (latestInc as { id?: string } | null)?.id ?? "";
      }

      if (!incidentId) {
        return jsonResponse({ ok: false, error: "incident_id or domain_id with an incident is required." }, 400);
      }

      const { data: incRow, error: incErr } = await adminClient
        .from("monitoring_incidents")
        .select("*")
        .eq("id", incidentId)
        .maybeSingle();
      if (incErr) throw incErr;
      if (!incRow) {
        return jsonResponse({ ok: false, error: "Incident record not found." }, 404);
      }

      const inc = incRow as {
        id: string;
        user_id: string | null;
        domain_id: string | null;
        domain_name: string;
        incident_ref: string;
        status: "OPEN" | "RESOLVED";
        http_status: number | null;
        recovery_http_status?: number | null;
      };
      if (!isAdmin && inc.user_id !== caller.id) {
        return jsonResponse({ ok: false, error: "Forbidden: cannot access another user's incident." }, 403);
      }

      const isRecoveryCapture = targetParam === "recovery" || (!targetParam && inc.status === "RESOLVED");

      let domainUrl = `https://${inc.domain_name}`;
      if (inc.domain_id) {
        const { data: domRow } = await adminClient
          .from("domains")
          .select("url")
          .eq("id", inc.domain_id)
          .maybeSingle();
        const u = (domRow as { url?: string } | null)?.url;
        if (u) domainUrl = u;
      }

      const shot = await captureIncidentScreenshot(adminClient, {
        domainUrl,
        domainName: inc.domain_name,
        ownerId: inc.user_id,
        incidentRef: isRecoveryCapture ? `${inc.incident_ref}-ONLINE` : inc.incident_ref,
        targetHttpStatus: isRecoveryCapture ? (inc.recovery_http_status ?? 200) : inc.http_status,
      });

      const patch = isRecoveryCapture
        ? {
            recovery_screenshot_provider: shot.provider,
            recovery_screenshot_status: shot.status,
            recovery_screenshot_path: shot.path,
            recovery_screenshot_captured_at: shot.path ? shot.completedAt : null,
            recovery_screenshot_error: shot.error,
            ...(shot.path
              ? { last_good_screenshot_path: shot.path, last_good_screenshot_at: shot.completedAt }
              : {}),
            updated_at: new Date().toISOString(),
          }
        : {
            screenshot_provider: shot.provider,
            screenshot_requested_at: shot.requestedAt,
            screenshot_completed_at: shot.completedAt,
            screenshot_status: shot.status,
            screenshot_path: shot.path,
            screenshot_captured_at: shot.path ? shot.completedAt : null,
            screenshot_error: shot.error,
            ...(shot.path
              ? { last_good_screenshot_path: shot.path, last_good_screenshot_at: shot.completedAt }
              : {}),
            updated_at: new Date().toISOString(),
          };

      const { data: updatedInc } = await adminClient
        .from("monitoring_incidents")
        .update(patch)
        .eq("id", inc.id)
        .select("*")
        .maybeSingle();

      if (inc.domain_id) {
        await adminClient
          .from("domains")
          .update(
            isRecoveryCapture
              ? {
                  recovery_screenshot_path: shot.path,
                  recovery_screenshot_at: shot.completedAt,
                  recovery_screenshot_status: shot.status,
                  recovery_screenshot_error: shot.error,
                  recovery_incident_ref: inc.incident_ref,
                  latest_screenshot_path: shot.path,
                  latest_screenshot_at: shot.completedAt,
                  latest_screenshot_status: shot.status,
                  latest_screenshot_event: "recovered",
                  latest_screenshot_error: shot.error,
                }
              : {
                  outage_screenshot_path: shot.path,
                  outage_screenshot_at: shot.completedAt,
                  outage_screenshot_status: shot.status,
                  outage_screenshot_error: shot.error,
                  outage_incident_ref: inc.incident_ref,
                  latest_screenshot_path: shot.path,
                  latest_screenshot_at: shot.completedAt,
                  latest_screenshot_status: shot.status,
                  latest_screenshot_event: "offline",
                  latest_screenshot_error: shot.error,
                },
          )
          .eq("id", inc.domain_id);
      }

      if (inc.user_id) {
        await adminClient.from("incident_events").insert({
          user_id: inc.user_id,
          domain_id: inc.domain_id,
          domain_name: inc.domain_name,
          incident_id: inc.id,
          incident_ref: inc.incident_ref,
          event_type: shot.path ? "screenshot_captured" : "screenshot_failed",
          title: shot.path
            ? `On-demand screenshot captured via ${shot.provider} (${shot.status})`
            : `On-demand screenshot ${shot.status} (${shot.provider}): ${shot.error ?? "Unavailable"}`,
          details: {
            screenshot_provider: shot.provider,
            screenshot_status: shot.status,
            screenshot_path: shot.path,
            error: shot.error,
          },
        });
      }

      return jsonResponse({
        ok: Boolean(shot.path),
        screenshot_status: shot.status,
        screenshot_provider: shot.provider,
        screenshot_path: shot.path,
        signed_url: shot.signedUrl,
        incident: updatedInc ?? { ...incRow, ...patch },
        error: shot.error,
      });
    }

    const alertId = typeof body?.alert_id === "string" ? body.alert_id.trim() : "";
    if (!alertId) {
      return jsonResponse({ ok: false, error: "alert_id is required." }, 400);
    }

    const { data: alertRow, error: alertErr } = await adminClient
      .from("email_alerts")
      .select("*")
      .eq("id", alertId)
      .maybeSingle();

    if (alertErr) throw alertErr;
    if (!alertRow) {
      return jsonResponse({ ok: false, error: "Notification record not found." }, 404);
    }

    const alert = alertRow as {
      id: string;
      user_id: string | null;
      domain_id: string | null;
      domain_name: string | null;
      incident_id: string | null;
      incident_ref: string | null;
      alert_type: string;
      subject: string | null;
      recipient: string | null;
      sent_ok: boolean;
      delivery_status: string;
      provider_message_id: string | null;
      retry_count: number;
    };

    if (!isAdmin && alert.user_id !== caller.id) {
      return jsonResponse({ ok: false, error: "Forbidden: cannot access another user's notification." }, 403);
    }

    const resendKey = Deno.env.get("RESEND_API_KEY")?.trim();

    if (mode === "sync_status") {
      if (!alert.provider_message_id || !resendKey) {
        return jsonResponse({
          ok: true,
          delivery_status: alert.delivery_status,
          error: !resendKey ? "RESEND_API_KEY not configured" : "No provider message ID stored for this notification",
        });
      }
      const statusResp = await fetch(`https://api.resend.com/emails/${alert.provider_message_id}`, {
        headers: { Authorization: `Bearer ${resendKey}` },
        signal: AbortSignal.timeout(8000),
      });
      if (!statusResp.ok) {
        return jsonResponse({
          ok: false,
          delivery_status: alert.delivery_status,
          error: `Provider status lookup returned HTTP ${statusResp.status}`,
        });
      }
      const info = await statusResp.json() as { last_event?: string };
      const lastEvent = (info.last_event ?? "").toLowerCase();
      let nextStatus = alert.delivery_status;
      let nextSentOk = alert.sent_ok;
      let nextError: string | null = null;
      if (lastEvent === "delivered") {
        nextStatus = "delivered";
        nextSentOk = true;
      } else if (lastEvent === "bounced" || lastEvent === "complained") {
        nextStatus = "bounced";
        nextSentOk = false;
        nextError = `Provider reported: ${lastEvent}`;
      } else if (lastEvent === "sent" || lastEvent === "delivery_delayed") {
        nextStatus = "accepted";
        nextSentOk = true;
      }
      await adminClient
        .from("email_alerts")
        .update({ delivery_status: nextStatus, sent_ok: nextSentOk, error: nextError, last_attempt_at: nowIso })
        .eq("id", alert.id);
      if (alert.incident_id) {
        await adminClient
          .from("monitoring_incidents")
          .update({ email_notification_status: nextStatus, updated_at: nowIso })
          .eq("id", alert.incident_id);
      }
      return jsonResponse({ ok: true, delivery_status: nextStatus, last_event: lastEvent, error: nextError });
    }

    // Retry delivery mode — strictly block re-sending already accepted or delivered notifications
    if (alert.delivery_status === "delivered" || alert.delivery_status === "accepted") {
      return jsonResponse({
        ok: false,
        delivery_status: alert.delivery_status,
        error: "Notification was already accepted or delivered by the email provider.",
      }, 409);
    }

    if (!resendKey) {
      await adminClient
        .from("email_alerts")
        .update({
          delivery_status: "not_configured",
          sent_ok: false,
          retry_count: (alert.retry_count ?? 0) + 1,
          last_attempt_at: nowIso,
          error: "RESEND_API_KEY is not configured on the backend.",
        })
        .eq("id", alert.id);
      return jsonResponse({
        ok: false,
        delivery_status: "not_configured",
        error: "RESEND_API_KEY is not configured on the backend.",
      });
    }

    let recipient = alert.recipient?.trim() || null;
    if (alert.user_id) {
      const { data: ownerProf } = await adminClient
        .from("profiles")
        .select("email, alert_email, role, membership_status, paid_until, verified_by_admin, email_alerts_enabled")
        .eq("id", alert.user_id)
        .maybeSingle();
      const prof = ownerProf as {
        email?: string | null;
        alert_email?: string | null;
        role?: string | null;
        membership_status?: string | null;
        paid_until?: string | null;
        verified_by_admin?: boolean | null;
        email_alerts_enabled?: boolean | null;
      } | null;
      const isAdminOwner = prof?.role === "admin";
      const paidUntilMs = prof?.paid_until ? new Date(prof.paid_until).getTime() : NaN;
      const isActivePaidOwner =
        prof?.membership_status === "PAID" &&
        prof?.verified_by_admin === true &&
        Number.isFinite(paidUntilMs) &&
        paidUntilMs > Date.now();
      if (!isAdminOwner && !isActivePaidOwner) {
        const msg = "Alert suppressed — free or expired account does not receive automated email alerts.";
        await adminClient
          .from("email_alerts")
          .update({
            delivery_status: "suppressed",
            sent_ok: false,
            last_attempt_at: nowIso,
            error: msg,
          })
          .eq("id", alert.id);
        return jsonResponse({
          ok: false,
          delivery_status: "suppressed",
          error: msg,
        });
      }
      if (prof?.email_alerts_enabled === false) {
        await adminClient
          .from("email_alerts")
          .update({
            delivery_status: "disabled",
            sent_ok: false,
            last_attempt_at: nowIso,
            error: "Email notifications are disabled in account settings.",
          })
          .eq("id", alert.id);
        return jsonResponse({
          ok: false,
          delivery_status: "disabled",
          error: "Email notifications are disabled in account settings.",
        });
      }
      if (!recipient) {
        recipient = prof?.alert_email?.trim() || prof?.email?.trim() || null;
      }
    }

    if (!recipient) {
      await adminClient
        .from("email_alerts")
        .update({
          delivery_status: "not_configured",
          sent_ok: false,
          retry_count: (alert.retry_count ?? 0) + 1,
          last_attempt_at: nowIso,
          error: "No recipient email address is configured.",
        })
        .eq("id", alert.id);
      return jsonResponse({
        ok: false,
        delivery_status: "not_configured",
        error: "No recipient email address is configured.",
      });
    }

    const appUrl = (Deno.env.get("APP_PUBLIC_URL") ?? "https://domainpulses.netlify.app").replace(/\/+$/, "");
    const incLink = alert.incident_ref
      ? `${appUrl}/#/alerts?incident=${encodeURIComponent(alert.incident_ref)}`
      : `${appUrl}/#/alerts`;

    const subject = alert.subject || `[DomainPulses] ${alert.alert_type} – ${alert.domain_name ?? "Account"}`;
    const html = `<div style="font-family:sans-serif;max-width:560px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px">
      <h2 style="color:#0f172a;margin-top:0">DomainPulses Monitoring Notification</h2>
      <p style="color:#334155;font-size:14px">Domain: <strong>${alert.domain_name ?? "—"}</strong></p>
      <p style="color:#334155;font-size:14px">Alert Type: ${alert.alert_type}${alert.incident_ref ? ` · Incident: <strong>${alert.incident_ref}</strong>` : ""}</p>
      <p style="margin-top:16px"><a href="${incLink}" style="display:inline-block;background:#2563eb;color:#ffffff;padding:8px 14px;border-radius:8px;text-decoration:none;font-size:13px">View Incident Details</a></p>
    </div>`;

    const sendRes = await sendViaResend({
      to: [recipient],
      subject,
      html,
      idempotencyHeaderKey: `email-alert-retry:${alert.id}:${alert.retry_count ?? 0}`,
    });

    if (!sendRes.accepted) {
      await adminClient
        .from("email_alerts")
        .update({
          delivery_status: sendRes.status,
          sent_ok: false,
          recipient,
          sender_email: sendRes.fromEmail,
          provider_response: sendRes.providerResponse,
          http_status: sendRes.httpStatus,
          permanent_failure: sendRes.permanentFailure,
          failed_at: nowIso,
          retry_count: (alert.retry_count ?? 0) + 1,
          last_attempt_at: nowIso,
          error: sendRes.error,
        })
        .eq("id", alert.id);
      if (alert.incident_id) {
        await adminClient
          .from("monitoring_incidents")
          .update({ email_notification_status: sendRes.status, updated_at: nowIso })
          .eq("id", alert.incident_id);
      }
      await adminClient
        .from("email_provider_config")
        .upsert({ id: 1, last_failed_at: nowIso, last_error: sendRes.error, updated_at: nowIso }, { onConflict: "id" });
      return jsonResponse({
        ok: false,
        delivery_status: sendRes.status,
        sender_email: sendRes.fromEmail,
        provider_response: sendRes.providerResponse,
        permanent_failure: sendRes.permanentFailure,
        error: sendRes.error,
      });
    }

    const messageId = sendRes.messageId;

    await adminClient
      .from("email_alerts")
      .update({
        delivery_status: "accepted",
        sent_ok: true,
        recipient,
        sender_email: sendRes.fromEmail,
        provider_message_id: messageId,
        provider_response: sendRes.providerResponse,
        http_status: sendRes.httpStatus,
        permanent_failure: false,
        accepted_at: nowIso,
        retry_count: (alert.retry_count ?? 0) + 1,
        last_attempt_at: nowIso,
        error: null,
      })
      .eq("id", alert.id);

    await adminClient
      .from("email_provider_config")
      .upsert({ id: 1, last_accepted_at: nowIso, last_error: null, updated_at: nowIso }, { onConflict: "id" });

    if (alert.incident_id) {
      const patch = alert.alert_type === "website_recovered"
        ? { recovery_email_sent: true, email_notification_status: "accepted", updated_at: nowIso }
        : { downtime_email_sent: true, email_notification_status: "accepted", updated_at: nowIso };
      await adminClient.from("monitoring_incidents").update(patch).eq("id", alert.incident_id);
    }

    if (alert.user_id) {
      await adminClient.from("incident_events").insert({
        user_id: alert.user_id,
        domain_id: alert.domain_id,
        domain_name: alert.domain_name ?? "account",
        incident_id: alert.incident_id,
        incident_ref: alert.incident_ref,
        event_type: "email_dispatched",
        title: `Email retry accepted by provider for ${recipient}`,
        details: { delivery_status: "accepted", provider_message_id: messageId },
      });
    }

    return jsonResponse({
      ok: true,
      delivery_status: "accepted",
      sender_email: sendRes.fromEmail,
      provider_message_id: messageId,
      provider_response: sendRes.providerResponse,
      recipient,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Failed to retry notification.";
    return jsonResponse({ ok: false, error: message }, 500);
  }
});
