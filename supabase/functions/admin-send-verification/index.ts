import { createClient } from "npm:@supabase/supabase-js@2.57.4";
import { assertUserEmailVerified, resolveAuthenticatedUser } from "../_shared/authGuard.ts";
import { buildCorsHeaders, isJsonContentType, isOriginAllowed } from "../_shared/cors.ts";
import { generateRandomHex, sha256Hex } from "../_shared/otp.ts";
import { sendViaResend } from "../_shared/resend.ts";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const LINK_TTL_HOURS = 24;
const DEFAULT_APP_URL = "https://domainpulses.netlify.app";

function json(body: Record<string, unknown>, corsHeaders: Record<string, string>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function resolveAppBaseUrl(req: Request): string {
  const origin = req.headers.get("Origin")?.trim().replace(/\/+$/, "") ?? "";
  if (origin && isOriginAllowed(origin)) {
    return origin;
  }
  const configured = Deno.env.get("APP_BASE_URL")?.trim().replace(/\/+$/, "") ?? "";
  if (configured && /^https?:\/\//i.test(configured)) {
    return configured;
  }
  return DEFAULT_APP_URL;
}

function buildVerificationLinkEmailHtml(params: {
  recipientEmail: string;
  recipientName: string | null;
  verifyUrl: string;
  expiryHours: number;
}): { subject: string; html: string } {
  const safeName = escapeHtml(params.recipientName?.trim() || params.recipientEmail);
  const safeUrl = escapeHtml(params.verifyUrl);
  const subject = "Verify your DomainPulses account";
  const html = `<!doctype html>
<html>
  <body style="margin:0;padding:24px;background:#0f172a;font-family:Inter,system-ui,-apple-system,sans-serif;color:#e2e8f0;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:560px;margin:0 auto;background:#111827;border:1px solid #1e293b;border-radius:16px;overflow:hidden;">
      <tr>
        <td style="height:4px;background:linear-gradient(90deg,#1d6af2,#10b981,#d4af37);"></td>
      </tr>
      <tr>
        <td style="padding:28px;">
          <p style="margin:0 0 8px;font-size:12px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:#60a5fa;">DomainPulses Security</p>
          <h1 style="margin:0 0 12px;font-size:20px;font-weight:700;color:#ffffff;">Verify your account email</h1>
          <p style="margin:0 0 16px;font-size:14px;line-height:1.6;color:#cbd5e1;">
            Hi ${safeName}, an administrator requested email verification for your DomainPulses account. Click the button below to verify your email address immediately:
          </p>
          <p style="margin:24px 0;">
            <a href="${safeUrl}" style="display:inline-block;padding:12px 24px;background:#1d6af2;color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;border-radius:10px;">
              Verify My Account
            </a>
          </p>
          <p style="margin:0 0 12px;font-size:12px;line-height:1.5;color:#94a3b8;">
            This secure link expires in ${params.expiryHours} hours and can only be used once. If the button does not work, copy and paste this URL into your browser:
          </p>
          <p style="margin:0 0 18px;font-size:11px;line-height:1.5;word-break:break-all;color:#60a5fa;">${safeUrl}</p>
          <p style="margin:0;font-size:12px;line-height:1.5;color:#94a3b8;border-top:1px solid #1e293b;padding-top:14px;">
            Prefer not to use the link? Sign in to DomainPulses and complete verification using a 6-digit OTP code. If you did not expect this email, you can ignore it safely.
          </p>
        </td>
      </tr>
    </table>
  </body>
</html>`;
  return { subject, html };
}

Deno.serve(async (req: Request) => {
  const corsHeaders = buildCorsHeaders(req);
  if (!isOriginAllowed(req.headers.get("Origin"))) {
    return json({ ok: false, error: "Origin not allowed." }, corsHeaders, 403);
  }
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders });
  if (req.method !== "POST") return json({ ok: false, error: "Method not allowed" }, corsHeaders, 405);
  if (!isJsonContentType(req)) {
    return json({ ok: false, error: "Content-Type must be application/json." }, corsHeaders, 415);
  }

  try {
    const authHeader = req.headers.get("Authorization") ?? "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    if (!token) {
      return json({ ok: false, error: "Authentication required." }, corsHeaders, 401);
    }

    const supabaseUrl = Deno.env.get("SUPABASE_URL") ?? "";
    const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
    const anonKey = req.headers.get("apikey")?.trim() || Deno.env.get("SUPABASE_ANON_KEY") || "";
    const adminClient = createClient(supabaseUrl, serviceRoleKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });

    const caller = await resolveAuthenticatedUser(supabaseUrl, adminClient, anonKey, token);
    if (!caller) {
      return json({ ok: false, error: "Invalid or expired session." }, corsHeaders, 401);
    }

    const unverifiedResp = await assertUserEmailVerified(adminClient, caller.id, corsHeaders);
    if (unverifiedResp) return unverifiedResp;

    const { data: callerProfile, error: callerErr } = await adminClient
      .from("profiles")
      .select("id, email, role")
      .eq("id", caller.id)
      .maybeSingle();

    if (callerErr) throw callerErr;
    const callerRow = callerProfile as { role?: string; email?: string } | null;
    if (callerRow?.role !== "admin") {
      return json({ ok: false, error: "Forbidden: administrator privileges required." }, corsHeaders, 403);
    }
    const callerEmail = callerRow.email ?? caller.email ?? null;

    const body = (await req.json().catch(() => ({}))) as {
      target_user_ids?: unknown;
      require_reverify_free?: unknown;
    };
    const rawIds = Array.isArray(body.target_user_ids) ? body.target_user_ids : [];
    const targetIds = Array.from(
      new Set(
        rawIds
          .filter((id): id is string => typeof id === "string")
          .map((id) => id.trim())
          .filter((id) => UUID_RE.test(id)),
      ),
    );

    if (targetIds.length === 0) {
      return json({ ok: false, error: "Select at least one valid user ID." }, corsHeaders, 400);
    }
    if (targetIds.length > 50) {
      return json({ ok: false, error: "Cannot send more than 50 verification links at once." }, corsHeaders, 400);
    }

    const requireReverifyFree = body.require_reverify_free !== false;
    const baseUrl = resolveAppBaseUrl(req);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresAtIso = new Date(nowMs + LINK_TTL_HOURS * 3600 * 1000).toISOString();

    const results: Array<{
      user_id: string;
      email: string | null;
      status: "sent" | "skipped" | "failed";
      message: string;
    }> = [];

    let sentCount = 0;
    let skippedCount = 0;
    let failedCount = 0;

    for (const targetId of targetIds) {
      const { data: targetRow, error: targetErr } = await adminClient
        .from("profiles")
        .select("id, email, full_name, role, membership_status, email_verified")
        .eq("id", targetId)
        .maybeSingle();

      if (targetErr || !targetRow) {
        failedCount++;
        results.push({
          user_id: targetId,
          email: null,
          status: "failed",
          message: "User profile not found.",
        });
        continue;
      }

      const target = targetRow as {
        id: string;
        email: string;
        full_name: string | null;
        role: string;
        membership_status: string;
        email_verified: boolean;
      };

      if (target.role === "admin" && target.email_verified === true) {
        skippedCount++;
        results.push({
          user_id: target.id,
          email: target.email,
          status: "skipped",
          message: "Admin account is already verified.",
        });
        continue;
      }

      // Determine whether an already-verified FREE member should be required
      // to re-verify on next login once the verification email is accepted.
      const shouldResetFreeVerification =
        requireReverifyFree &&
        target.role !== "admin" &&
        target.membership_status === "FREE" &&
        target.email_verified === true;

      // Invalidate previous active links for this user
      await adminClient
        .from("email_verification_links")
        .update({ invalidated_at: nowIso })
        .eq("user_id", target.id)
        .is("consumed_at", null)
        .is("invalidated_at", null);

      const rawToken = generateRandomHex(32);
      const tokenHash = await sha256Hex(rawToken);
      const verifyUrl = `${baseUrl}/#verify-email?token=${rawToken}`;

      const { data: inserted, error: insertErr } = await adminClient
        .from("email_verification_links")
        .insert({
          user_id: target.id,
          email: target.email.trim().toLowerCase(),
          token_hash: tokenHash,
          sent_by_admin_id: caller.id,
          expires_at: expiresAtIso,
          delivery_status: "pending",
        })
        .select("id")
        .single();

      if (insertErr || !inserted?.id) {
        failedCount++;
        results.push({
          user_id: target.id,
          email: target.email,
          status: "failed",
          message: "Unable to create verification link record.",
        });
        continue;
      }

      const { subject, html } = buildVerificationLinkEmailHtml({
        recipientEmail: target.email,
        recipientName: target.full_name,
        verifyUrl,
        expiryHours: LINK_TTL_HOURS,
      });

      const outcome = await sendViaResend({
        to: [target.email],
        subject,
        html,
        idempotencyHeaderKey: `verify-link:${inserted.id}`,
      });

      await adminClient
        .from("email_verification_links")
        .update({
          delivery_status: outcome.status,
          delivery_error: outcome.error,
          provider_message_id: outcome.messageId,
        })
        .eq("id", inserted.id);

      const emailAccepted = outcome.accepted;
      if (emailAccepted && shouldResetFreeVerification) {
        await adminClient
          .from("profiles")
          .update({
            email_verified: false,
            email_verified_at: null,
            verification_status: "PENDING",
            updated_at: nowIso,
          })
          .eq("id", target.id);
      }

      // Never store raw verification token in audit logs or alerts
      await adminClient.from("admin_audit_logs").insert({
        admin_id: caller.id,
        admin_email: callerEmail,
        action: "verification_link_sent",
        target_user_id: target.id,
        target_email: target.email,
        details: {
          membership_status: target.membership_status,
          delivery_status: outcome.status,
          email_sent: emailAccepted,
          reverify_flagged: emailAccepted && shouldResetFreeVerification,
          expires_at: expiresAtIso,
        },
      });

      if (outcome.accepted) {
        sentCount++;
        results.push({
          user_id: target.id,
          email: target.email,
          status: "sent",
          message: shouldResetFreeVerification
            ? "Verification link sent and next-login verification enabled."
            : "Verification link sent.",
        });
      } else {
        failedCount++;
        results.push({
          user_id: target.id,
          email: target.email,
          status: "failed",
          message: outcome.error || "Email delivery failed.",
        });
      }
    }

    return json(
      {
        ok: true,
        sent_count: sentCount,
        skipped_count: skippedCount,
        failed_count: failedCount,
        results,
      },
      corsHeaders,
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : "Failed to send verification links.";
    return json({ ok: false, error: message }, corsHeaders, 500);
  }
});
