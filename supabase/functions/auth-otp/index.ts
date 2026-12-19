import { createClient, type SupabaseClient } from "npm:@supabase/supabase-js@2.57.4";
import { validateSignupEmail } from "../_shared/emailValidation.ts";
import { resolveAuthenticatedUser } from "../_shared/authGuard.ts";
import { buildCorsHeaders, isJsonContentType, isOriginAllowed } from "../_shared/cors.ts";
import {
  createVerificationChallengeToken,
  extractClientIp,
  sha256Hex,
  verifyChallengeToken,
  verifySubmittedOtp,
} from "../_shared/otp.ts";
import {
  createSupabaseOtpVerifyStore,
  getOtpSecret,
  issueAndSendOtp,
} from "../_shared/otpDb.ts";

function json(body: Record<string, unknown>, corsHeaders: Record<string, string>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function normalizeAction(raw: unknown): string {
  if (typeof raw !== "string") return "";
  const cleaned = raw.trim().toUpperCase();
  if (cleaned === "SEND_OTP" || cleaned === "SEND" || cleaned === "RESEND" || cleaned === "RESEND_OTP") {
    return "SEND_OTP";
  }
  if (cleaned === "VERIFY_OTP" || cleaned === "VERIFY") {
    return "VERIFY_OTP";
  }
  if (cleaned === "LOGIN_CHECK") return "LOGIN_CHECK";
  if (cleaned === "VERIFY_LINK") return "VERIFY_LINK";
  if (cleaned === "STATUS") return "STATUS";
  if (cleaned === "CHANGE_EMAIL") return "CHANGE_EMAIL";
  return cleaned;
}

async function resolveVerificationActor(params: {
  req: Request;
  body: Record<string, unknown>;
  supabaseUrl: string;
  adminClient: SupabaseClient;
  anonKey: string;
}): Promise<{ userId: string; email: string; fromSession: boolean } | null> {
  const { req, body, supabaseUrl, adminClient, anonKey } = params;
  const authHeader = req.headers.get("Authorization") ?? "";
  const bearer = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";

  if (bearer && bearer !== anonKey) {
    const sessionUser = await resolveAuthenticatedUser(supabaseUrl, adminClient, anonKey, bearer);
    if (sessionUser?.id) {
      const { data: prof } = await adminClient
        .from("profiles")
        .select("email")
        .eq("id", sessionUser.id)
        .maybeSingle();
      const email = ((prof as { email?: string } | null)?.email ?? sessionUser.email ?? "").trim().toLowerCase();
      if (email) {
        return { userId: sessionUser.id, email, fromSession: true };
      }
    }
  }

  const verificationToken = typeof body.verification_token === "string" ? body.verification_token.trim() : "";
  if (verificationToken) {
    const payload = await verifyChallengeToken(verificationToken, getOtpSecret());
    if (payload) {
      const { data: prof } = await adminClient
        .from("profiles")
        .select("email")
        .eq("id", payload.uid)
        .maybeSingle();
      const currentEmail = ((prof as { email?: string } | null)?.email ?? "").trim().toLowerCase();
      if (currentEmail && currentEmail === payload.email) {
        return { userId: payload.uid, email: currentEmail, fromSession: false };
      }
    }
  }

  return null;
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
    const body = (await req.json().catch(() => ({}))) as Record<string, unknown>;
    const action = normalizeAction(body.action);

    const supabaseUrl = Deno.env.get("SUPABASE_URL") ?? "";
    const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
    const anonKey = req.headers.get("apikey")?.trim() || Deno.env.get("SUPABASE_ANON_KEY") || "";
    const adminClient = createClient(supabaseUrl, serviceRoleKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });
    const clientIp = extractClientIp(req.headers);

    // 1. Login check for unconfirmed/unverified accounts (verifies password on backend)
    if (action === "LOGIN_CHECK") {
      const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
      const password = typeof body.password === "string" ? body.password : "";
      if (!email || !password) {
        return json({ ok: false, error: "Email and password are required." }, corsHeaders, 400);
      }

      const { data: rows, error: rpcErr } = await adminClient.rpc("verify_unconfirmed_user_password", {
        p_email: email,
        p_password: password,
      });

      const match = Array.isArray(rows) ? (rows[0] as { user_id?: string; email?: string } | undefined) : undefined;
      if (rpcErr || !match?.user_id) {
        return json({ ok: false, error: "Incorrect email or password." }, corsHeaders, 401);
      }

      const userId = match.user_id;
      const userEmail = (match.email ?? email).trim().toLowerCase();
      const { data: profileRow } = await adminClient
        .from("profiles")
        .select("email_verified, verification_status")
        .eq("id", userId)
        .maybeSingle();

      const profile = profileRow as { email_verified?: boolean; verification_status?: string } | null;
      if (profile?.email_verified === true) {
        return json({ ok: true, verification_required: false }, corsHeaders);
      }

      const verificationToken = await createVerificationChallengeToken(userId, userEmail, getOtpSecret());

      const { data: existingOtp } = await adminClient
        .from("email_verification_otps")
        .select("expires_at, resend_available_at, delivery_status, delivery_error")
        .eq("user_id", userId)
        .eq("email", userEmail)
        .is("consumed_at", null)
        .is("invalidated_at", null)
        .order("created_at", { ascending: false })
        .limit(1)
        .maybeSingle();

      const active = existingOtp as {
        expires_at?: string;
        resend_available_at?: string;
        delivery_status?: string;
        delivery_error?: string | null;
      } | null;

      const hasUnexpiredOtp = Boolean(active?.expires_at && new Date(active.expires_at).getTime() > Date.now());
      if (hasUnexpiredOtp) {
        return json(
          {
            ok: true,
            verification_required: true,
            verification_token: verificationToken,
            email: userEmail,
            verification_status: profile?.verification_status ?? "PENDING",
            expires_at: active?.expires_at ?? null,
            resend_available_at: active?.resend_available_at ?? null,
            email_sent: active?.delivery_status === "accepted",
            delivery_status: active?.delivery_status ?? "pending",
            delivery_error: active?.delivery_error ?? null,
          },
          corsHeaders,
        );
      }

      const issued = await issueAndSendOtp({
        adminClient,
        userId,
        email: userEmail,
        clientIp,
        skipCooldown: false,
      });

      return json(
        {
          ok: true,
          verification_required: true,
          verification_token: verificationToken,
          email: userEmail,
          verification_status: profile?.verification_status ?? "PENDING",
          expires_at: issued.expiresAt ?? null,
          resend_available_at: issued.resendAvailableAt ?? null,
          email_sent: issued.emailSent,
          delivery_status: issued.deliveryStatus,
          delivery_error: issued.deliveryError,
          rate_limited: Boolean(issued.rateLimited),
          cooldown_active: Boolean(issued.cooldownActive),
          error: issued.ok ? null : (issued.error ?? null),
        },
        corsHeaders,
      );
    }

    // 1b. Consume admin-issued single-use email verification link (no session required)
    if (action === "VERIFY_LINK") {
      const rawToken = typeof body.token === "string" ? body.token.trim().toLowerCase() : "";
      if (!/^[0-9a-f]{64}$/.test(rawToken)) {
        return json({ ok: false, error: "Invalid verification link token." }, corsHeaders, 400);
      }

      const tokenHash = await sha256Hex(rawToken);
      const { data: linkRow, error: linkErr } = await adminClient
        .from("email_verification_links")
        .select("id, user_id, email, expires_at, consumed_at, invalidated_at")
        .eq("token_hash", tokenHash)
        .maybeSingle();

      if (linkErr || !linkRow) {
        return json({ ok: false, error: "Verification link is invalid or has expired." }, corsHeaders, 400);
      }

      const link = linkRow as {
        id: string;
        user_id: string;
        email: string;
        expires_at: string;
        consumed_at: string | null;
        invalidated_at: string | null;
      };

      if (link.consumed_at) {
        return json({ ok: false, error: "This verification link has already been used." }, corsHeaders, 400);
      }
      if (link.invalidated_at || new Date(link.expires_at).getTime() <= Date.now()) {
        return json({ ok: false, error: "This verification link has expired. Please sign in to request a new OTP." }, corsHeaders, 400);
      }

      const nowIso = new Date().toISOString();
      const { data: consumed, error: consumeErr } = await adminClient
        .from("email_verification_links")
        .update({ consumed_at: nowIso })
        .eq("id", link.id)
        .is("consumed_at", null)
        .is("invalidated_at", null)
        .select("id")
        .maybeSingle();

      if (consumeErr || !consumed?.id) {
        return json({ ok: false, error: "This verification link has already been used." }, corsHeaders, 400);
      }

      const { error: authUpdateErr } = await adminClient.auth.admin.updateUserById(link.user_id, {
        email_confirm: true,
      });
      if (authUpdateErr) {
        return json({ ok: false, error: "Unable to confirm account email. Please try again." }, corsHeaders, 500);
      }

      let { error: profileUpdateErr } = await adminClient
        .from("profiles")
        .update({
          email_verified: true,
          email_verified_at: nowIso,
          verification_status: "VERIFIED",
          expired_marked_at: null,
          expired_reverify_deadline_at: null,
          updated_at: nowIso,
        })
        .eq("id", link.user_id);

      if (profileUpdateErr) {
        const msg = (profileUpdateErr.message ?? "").toLowerCase();
        const code = (profileUpdateErr as { code?: string }).code ?? "";
        if (code === "42703" || code === "PGRST204" || msg.includes("does not exist")) {
          const fallback = await adminClient
            .from("profiles")
            .update({
              email_verified: true,
              email_verified_at: nowIso,
              verification_status: "VERIFIED",
              updated_at: nowIso,
            })
            .eq("id", link.user_id);
          profileUpdateErr = fallback.error;
        }
      }

      if (profileUpdateErr) {
        return json({ ok: false, error: "Unable to update verification status." }, corsHeaders, 500);
      }

      return json(
        {
          ok: true,
          email_verified: true,
          email: link.email,
          message: "Your email address has been verified. You can now sign in and access DomainPulses.",
        },
        corsHeaders,
      );
    }

    // All remaining actions require a verified session OR valid HMAC-signed verification_token
    const actor = await resolveVerificationActor({
      req,
      body,
      supabaseUrl,
      adminClient,
      anonKey,
    });
    if (!actor) {
      return json({ ok: false, error: "Verification session expired. Please sign in again." }, corsHeaders, 401);
    }

    const { data: profileRow } = await adminClient
      .from("profiles")
      .select("email_verified, verification_status")
      .eq("id", actor.userId)
      .maybeSingle();
    const profile = profileRow as { email_verified?: boolean; verification_status?: string } | null;

    // 2. Status
    if (action === "STATUS") {
      const { data: activeOtp } = await adminClient
        .from("email_verification_otps")
        .select("expires_at, resend_available_at, attempts, max_attempts, delivery_status, delivery_error")
        .eq("user_id", actor.userId)
        .eq("email", actor.email)
        .is("consumed_at", null)
        .is("invalidated_at", null)
        .order("created_at", { ascending: false })
        .limit(1)
        .maybeSingle();

      const active = activeOtp as {
        expires_at?: string;
        resend_available_at?: string;
        attempts?: number;
        max_attempts?: number;
        delivery_status?: string;
        delivery_error?: string | null;
      } | null;

      return json(
        {
          ok: true,
          email: actor.email,
          email_verified: profile?.email_verified === true,
          verification_status: profile?.verification_status ?? "PENDING",
          expires_at: active?.expires_at ?? null,
          resend_available_at: active?.resend_available_at ?? null,
          attempts_remaining: active ? Math.max(0, (active.max_attempts ?? 5) - (active.attempts ?? 0)) : 5,
          email_sent: active?.delivery_status === "accepted",
          delivery_status: active?.delivery_status ?? null,
          delivery_error: active?.delivery_error ?? null,
        },
        corsHeaders,
      );
    }

    if (profile?.email_verified === true) {
      return json({ ok: true, email_verified: true, email: actor.email }, corsHeaders);
    }

    // 3. SEND_OTP (initial send & resend)
    if (action === "SEND_OTP") {
      const issued = await issueAndSendOtp({
        adminClient,
        userId: actor.userId,
        email: actor.email,
        clientIp,
        skipCooldown: false,
      });

      if (!issued.ok) {
        const status = issued.rateLimited || issued.cooldownActive ? 429 : 400;
        return json(
          {
            ok: false,
            error: issued.error ?? "OTP dispatch failed.",
            cooldown_active: Boolean(issued.cooldownActive),
            rate_limited: Boolean(issued.rateLimited),
            retry_after_seconds: issued.retryAfterSeconds ?? null,
            resend_available_at: issued.resendAvailableAt ?? null,
          },
          corsHeaders,
          status,
        );
      }

      return json(
        {
          ok: true,
          email: actor.email,
          expires_at: issued.expiresAt ?? null,
          resend_available_at: issued.resendAvailableAt ?? null,
          email_sent: issued.emailSent,
          delivery_status: issued.deliveryStatus,
          delivery_error: issued.deliveryError,
        },
        corsHeaders,
      );
    }

    // 4. VERIFY_OTP
    if (action === "VERIFY_OTP") {
      const otpInput = typeof body.otp === "string" ? body.otp.trim() : "";
      const store = createSupabaseOtpVerifyStore(adminClient);
      const outcome = await verifySubmittedOtp({
        store,
        userId: actor.userId,
        email: actor.email,
        otpInput,
        secret: getOtpSecret(),
      });

      if (!outcome.ok) {
        return json(
          {
            ok: false,
            code: outcome.code,
            error: outcome.error ?? "Invalid OTP.",
            attempts_remaining: outcome.attemptsRemaining ?? null,
          },
          corsHeaders,
          400,
        );
      }

      const nowIso = new Date().toISOString();
      const { error: authUpdateErr } = await adminClient.auth.admin.updateUserById(actor.userId, {
        email_confirm: true,
      });
      if (authUpdateErr) {
        return json({ ok: false, error: "Unable to activate account. Please try again." }, corsHeaders, 500);
      }

      let { error: profileUpdateErr } = await adminClient
        .from("profiles")
        .update({
          email_verified: true,
          email_verified_at: nowIso,
          verification_status: "VERIFIED",
          expired_marked_at: null,
          expired_reverify_deadline_at: null,
          updated_at: nowIso,
        })
        .eq("id", actor.userId);

      // Graceful fallback if expired re-verification columns are not migrated yet
      if (profileUpdateErr) {
        const msg = (profileUpdateErr.message ?? "").toLowerCase();
        const code = (profileUpdateErr as { code?: string }).code ?? "";
        if (code === "42703" || code === "PGRST204" || msg.includes("does not exist")) {
          const fallback = await adminClient
            .from("profiles")
            .update({
              email_verified: true,
              email_verified_at: nowIso,
              verification_status: "VERIFIED",
              updated_at: nowIso,
            })
            .eq("id", actor.userId);
          profileUpdateErr = fallback.error;
        }
      }

      if (profileUpdateErr) {
        return json({ ok: false, error: "Unable to update verification status." }, corsHeaders, 500);
      }

      return json(
        {
          ok: true,
          email_verified: true,
          email: actor.email,
          message: "Email verified successfully.",
        },
        corsHeaders,
      );
    }

    // 5. CHANGE_EMAIL (only before verification)
    if (action === "CHANGE_EMAIL") {
      const newEmail = typeof body.new_email === "string" ? body.new_email.trim().toLowerCase() : "";
      const emailCheck = validateSignupEmail(newEmail);
      if (!emailCheck.valid) {
        return json({ ok: false, error: emailCheck.error ?? "Enter a valid email address." }, corsHeaders, 400);
      }
      if (newEmail === actor.email) {
        return json({ ok: false, error: "New email must be different from your current email." }, corsHeaders, 400);
      }

      const { data: conflict } = await adminClient
        .from("profiles")
        .select("id")
        .ilike("email", newEmail)
        .neq("id", actor.userId)
        .limit(1)
        .maybeSingle();
      if (conflict) {
        return json({ ok: false, error: "An account with this email already exists." }, corsHeaders, 409);
      }

      const nowIso = new Date().toISOString();
      await adminClient
        .from("email_verification_otps")
        .update({ invalidated_at: nowIso })
        .eq("user_id", actor.userId)
        .is("consumed_at", null)
        .is("invalidated_at", null);

      const { error: updateAuthErr } = await adminClient.auth.admin.updateUserById(actor.userId, {
        email: newEmail,
        email_confirm: false,
      });
      if (updateAuthErr) {
        return json({ ok: false, error: "Unable to update email address." }, corsHeaders, 400);
      }

      await adminClient
        .from("profiles")
        .update({
          email: newEmail,
          email_verified: false,
          email_verified_at: null,
          verification_status: "PENDING",
          updated_at: nowIso,
        })
        .eq("id", actor.userId);

      const issued = await issueAndSendOtp({
        adminClient,
        userId: actor.userId,
        email: newEmail,
        clientIp,
        skipCooldown: true,
      });

      const newToken = await createVerificationChallengeToken(actor.userId, newEmail, getOtpSecret());

      return json(
        {
          ok: true,
          email: newEmail,
          verification_token: newToken,
          expires_at: issued.expiresAt ?? null,
          resend_available_at: issued.resendAvailableAt ?? null,
          email_sent: issued.emailSent,
          delivery_status: issued.deliveryStatus,
          delivery_error: issued.deliveryError,
          rate_limited: Boolean(issued.rateLimited),
          error: issued.ok ? null : (issued.error ?? null),
        },
        corsHeaders,
      );
    }

    return json({ ok: false, error: "Unsupported action." }, corsHeaders, 400);
  } catch {
    return json({ ok: false, error: "Verification request failed. Please try again." }, corsHeaders, 500);
  }
});
