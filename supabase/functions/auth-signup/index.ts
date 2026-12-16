import { createClient } from "npm:@supabase/supabase-js@2.57.4";
import { validateSignupEmail } from "../_shared/emailValidation.ts";
import { buildCorsHeaders, isJsonContentType, isOriginAllowed } from "../_shared/cors.ts";
import { createVerificationChallengeToken, extractClientIp } from "../_shared/otp.ts";
import { getOtpSecret, issueAndSendOtp } from "../_shared/otpDb.ts";

function jsonResponse(body: Record<string, unknown>, corsHeaders: Record<string, string>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function validPassword(password: unknown): password is string {
  return typeof password === "string" &&
    password.length >= 12 &&
    /[A-Z]/.test(password) &&
    /[a-z]/.test(password) &&
    /\d/.test(password) &&
    /[^A-Za-z0-9]/.test(password);
}

Deno.serve(async (req: Request) => {
  const corsHeaders = buildCorsHeaders(req);
  if (!isOriginAllowed(req.headers.get("Origin"))) {
    return jsonResponse({ error: "Origin not allowed." }, corsHeaders, 403);
  }
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders });
  if (req.method !== "POST") return jsonResponse({ error: "Method not allowed" }, corsHeaders, 405);
  if (!isJsonContentType(req)) {
    return jsonResponse({ error: "Content-Type must be application/json." }, corsHeaders, 415);
  }

  try {
    const body = await req.json();
    const email = typeof body?.email === "string" ? body.email.trim().toLowerCase() : "";
    const fullName = typeof body?.full_name === "string" ? body.full_name.trim().slice(0, 120) : "";
    const password = body?.password;
    const sendOtpInline = body?.send_otp === true;

    const emailCheck = validateSignupEmail(email);
    if (!emailCheck.valid) {
      return jsonResponse({ error: emailCheck.error ?? "Enter a valid email address." }, corsHeaders, 400);
    }
    if (!validPassword(password)) {
      return jsonResponse({ error: "Password does not meet the required security policy." }, corsHeaders, 400);
    }

    const admin = createClient(
      Deno.env.get("SUPABASE_URL") ?? "",
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "",
      { auth: { autoRefreshToken: false, persistSession: false } },
    );

    // Check whether an account already exists before creating
    const { data: existingProfile } = await admin
      .from("profiles")
      .select("id, email_verified")
      .ilike("email", email)
      .limit(1)
      .maybeSingle();

    if (existingProfile) {
      const verified = (existingProfile as { email_verified?: boolean }).email_verified === true;
      return jsonResponse(
        {
          error: verified
            ? "An account with this email already exists. Try signing in."
            : "An account with this email already exists and is awaiting verification. Sign in to verify your email.",
          code: verified ? "ACCOUNT_EXISTS" : "ACCOUNT_EXISTS_UNVERIFIED",
        },
        corsHeaders,
        409,
      );
    }

    // Create the account in an unconfirmed/pending state (email_confirm: false)
    const { data: created, error: createErr } = await admin.auth.admin.createUser({
      email,
      password,
      email_confirm: false,
      user_metadata: { full_name: fullName },
    });

    if (createErr || !created?.user?.id) {
      return jsonResponse(
        { error: "Unable to create this account. If you already have an account, sign in instead." },
        corsHeaders,
        409,
      );
    }

    const userId = created.user.id;
    await admin
      .from("profiles")
      .update({
        email_verified: false,
        email_verified_at: null,
        verification_status: "PENDING",
      })
      .eq("id", userId);

    const verificationToken = await createVerificationChallengeToken(userId, email, getOtpSecret());

    if (!sendOtpInline) {
      // Standard signup-to-OTP sequence: frontend immediately invokes auth-otp (SEND_OTP)
      return jsonResponse(
        {
          ok: true,
          account_created: true,
          verification_required: true,
          verification_token: verificationToken,
          email,
        },
        corsHeaders,
      );
    }

    const clientIp = extractClientIp(req.headers);
    let otpOutcome: Awaited<ReturnType<typeof issueAndSendOtp>> = {
      ok: false,
      emailSent: false,
      deliveryStatus: "failed",
      deliveryError: "OTP dispatch failed. Please retry.",
      error: "OTP dispatch failed. Please retry.",
    };
    try {
      otpOutcome = await issueAndSendOtp({
        adminClient: admin,
        userId,
        email,
        clientIp,
        skipCooldown: true,
      });
    } catch (dispatchErr) {
      const msg = dispatchErr instanceof Error ? dispatchErr.message : "OTP dispatch failed.";
      otpOutcome = {
        ok: false,
        emailSent: false,
        deliveryStatus: "failed",
        deliveryError: msg,
        error: msg,
      };
    }

    return jsonResponse(
      {
        ok: true,
        account_created: true,
        verification_required: true,
        verification_token: verificationToken,
        email,
        expires_at: otpOutcome.expiresAt ?? null,
        resend_available_at: otpOutcome.resendAvailableAt ?? null,
        email_sent: otpOutcome.emailSent,
        delivery_status: otpOutcome.deliveryStatus,
        delivery_error: otpOutcome.deliveryError,
        rate_limited: Boolean(otpOutcome.rateLimited),
        rate_limit_error: otpOutcome.ok ? null : (otpOutcome.error ?? null),
      },
      corsHeaders,
    );
  } catch {
    return jsonResponse({ error: "Unable to create the account. Please try again." }, corsHeaders, 500);
  }
});
