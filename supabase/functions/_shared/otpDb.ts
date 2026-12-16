import type { SupabaseClient } from "npm:@supabase/supabase-js@2.57.4";
import { sendViaResend, type SendResendOutcome } from "./resend.ts";
import {
  buildOtpEmailHtml,
  consumeRateLimit,
  generateOtpCode,
  generateRandomHex,
  hashOtp,
  OTP_EMAIL_MAX_REQUESTS,
  OTP_EMAIL_WINDOW_SECONDS,
  OTP_EXPIRY_SECONDS,
  OTP_IP_MAX_REQUESTS,
  OTP_IP_WINDOW_SECONDS,
  OTP_MAX_ATTEMPTS,
  OTP_RESEND_COOLDOWN_SECONDS,
  sha256Hex,
  type OtpRecord,
  type OtpVerifyStore,
  type RateLimitRecord,
  type RateLimitStore,
} from "./otp.ts";

export function getOtpSecret(): string {
  const secret = Deno.env.get("OTP_HMAC_SECRET")?.trim() || Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")?.trim() || "";
  if (!secret) throw new Error("OTP_HMAC_SECRET or SUPABASE_SERVICE_ROLE_KEY is required.");
  return secret;
}

export function createSupabaseRateLimitStore(adminClient: SupabaseClient): RateLimitStore {
  return {
    async get(bucketKey: string): Promise<RateLimitRecord | null> {
      const { data } = await adminClient
        .from("otp_rate_limits")
        .select("window_started_at, request_count, last_request_at")
        .eq("bucket_key", bucketKey)
        .maybeSingle();
      return (data as RateLimitRecord | null) ?? null;
    },
    async upsert(bucketKey: string, record: RateLimitRecord): Promise<void> {
      await adminClient
        .from("otp_rate_limits")
        .upsert(
          {
            bucket_key: bucketKey,
            window_started_at: record.window_started_at,
            request_count: record.request_count,
            last_request_at: record.last_request_at,
          },
          { onConflict: "bucket_key" },
        );
    },
  };
}

export function createSupabaseOtpVerifyStore(adminClient: SupabaseClient): OtpVerifyStore {
  return {
    async getLatestActiveOtp(userId: string, email: string): Promise<OtpRecord | null> {
      const { data } = await adminClient
        .from("email_verification_otps")
        .select("id, user_id, email, otp_hash, salt, expires_at, attempts, max_attempts, consumed_at, invalidated_at, resend_available_at")
        .eq("user_id", userId)
        .eq("email", email.trim().toLowerCase())
        .is("consumed_at", null)
        .is("invalidated_at", null)
        .order("created_at", { ascending: false })
        .limit(1)
        .maybeSingle();
      return (data as OtpRecord | null) ?? null;
    },
    async incrementAttempts(otpId: string, nextAttempts: number, invalidate: boolean): Promise<void> {
      const patch: Record<string, unknown> = { attempts: nextAttempts };
      if (invalidate) {
        patch.invalidated_at = new Date().toISOString();
      }
      await adminClient
        .from("email_verification_otps")
        .update(patch)
        .eq("id", otpId);
    },
    async consumeOtpAtomic(otpId: string, consumedAtIso: string): Promise<boolean> {
      const { data, error } = await adminClient
        .from("email_verification_otps")
        .update({ consumed_at: consumedAtIso })
        .eq("id", otpId)
        .is("consumed_at", null)
        .is("invalidated_at", null)
        .select("id")
        .maybeSingle();
      return !error && Boolean(data?.id);
    },
  };
}

export interface IssueOtpResult {
  ok: boolean;
  rateLimited?: boolean;
  cooldownActive?: boolean;
  retryAfterSeconds?: number;
  expiresAt?: string;
  resendAvailableAt?: string;
  emailSent: boolean;
  deliveryStatus: string;
  deliveryError: string | null;
  error?: string;
}

export async function issueAndSendOtp(params: {
  adminClient: SupabaseClient;
  userId: string;
  email: string;
  clientIp: string;
  skipCooldown?: boolean;
}): Promise<IssueOtpResult> {
  const { adminClient, userId, clientIp, skipCooldown = false } = params;
  const normalizedEmail = params.email.trim().toLowerCase();
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const secret = getOtpSecret();

  // Check 60s resend cooldown against the latest unconsumed OTP
  if (!skipCooldown) {
    const { data: latestRow } = await adminClient
      .from("email_verification_otps")
      .select("resend_available_at")
      .eq("user_id", userId)
      .eq("email", normalizedEmail)
      .order("created_at", { ascending: false })
      .limit(1)
      .maybeSingle();

    const resendAt = (latestRow as { resend_available_at?: string } | null)?.resend_available_at;
    if (resendAt) {
      const resendMs = new Date(resendAt).getTime();
      if (Number.isFinite(resendMs) && resendMs > nowMs) {
        const waitSec = Math.max(1, Math.ceil((resendMs - nowMs) / 1000));
        return {
          ok: false,
          cooldownActive: true,
          retryAfterSeconds: waitSec,
          resendAvailableAt: resendAt,
          emailSent: false,
          deliveryStatus: "cooldown",
          deliveryError: null,
          error: `Please wait ${waitSec}s before requesting a new verification code.`,
        };
      }
    }
  }

  // Rate limits per email and per IP
  const rlStore = createSupabaseRateLimitStore(adminClient);
  const emailBucket = `otp_email:${await sha256Hex(normalizedEmail)}`;
  const emailRl = await consumeRateLimit({
    store: rlStore,
    bucketKey: emailBucket,
    windowSeconds: OTP_EMAIL_WINDOW_SECONDS,
    maxRequests: OTP_EMAIL_MAX_REQUESTS,
    nowMs,
  });
  if (!emailRl.allowed) {
    return {
      ok: false,
      rateLimited: true,
      retryAfterSeconds: emailRl.retryAfterSeconds,
      emailSent: false,
      deliveryStatus: "rate_limited",
      deliveryError: null,
      error: `Too many verification code requests for this email. Try again in ${emailRl.retryAfterSeconds}s.`,
    };
  }

  const ipBucket = `otp_ip:${await sha256Hex(clientIp || "unknown")}`;
  const ipRl = await consumeRateLimit({
    store: rlStore,
    bucketKey: ipBucket,
    windowSeconds: OTP_IP_WINDOW_SECONDS,
    maxRequests: OTP_IP_MAX_REQUESTS,
    nowMs,
  });
  if (!ipRl.allowed) {
    return {
      ok: false,
      rateLimited: true,
      retryAfterSeconds: ipRl.retryAfterSeconds,
      emailSent: false,
      deliveryStatus: "rate_limited",
      deliveryError: null,
      error: `Too many requests from your network. Try again in ${ipRl.retryAfterSeconds}s.`,
    };
  }

  // Invalidate any previous active OTPs for this user
  await adminClient
    .from("email_verification_otps")
    .update({ invalidated_at: nowIso })
    .eq("user_id", userId)
    .is("consumed_at", null)
    .is("invalidated_at", null);

  const otp = generateOtpCode();
  const salt = generateRandomHex(16);
  const otpHash = await hashOtp({ otp, salt, userId, email: normalizedEmail, secret });
  const expiresAtIso = new Date(nowMs + OTP_EXPIRY_SECONDS * 1000).toISOString();
  const resendAvailableAtIso = new Date(nowMs + OTP_RESEND_COOLDOWN_SECONDS * 1000).toISOString();
  const ipHash = await sha256Hex(clientIp || "unknown");

  const { data: otpRow, error: insertErr } = await adminClient
    .from("email_verification_otps")
    .insert({
      user_id: userId,
      email: normalizedEmail,
      otp_hash: otpHash,
      salt,
      expires_at: expiresAtIso,
      attempts: 0,
      max_attempts: OTP_MAX_ATTEMPTS,
      resend_available_at: resendAvailableAtIso,
      requested_ip_hash: ipHash,
      delivery_status: "pending",
    })
    .select("id")
    .single();

  if (insertErr || !otpRow?.id) {
    throw insertErr ?? new Error("Failed to store verification challenge.");
  }

  const { subject, html } = buildOtpEmailHtml({
    otp,
    recipientEmail: normalizedEmail,
    expiryMinutes: Math.round(OTP_EXPIRY_SECONDS / 60),
  });

  // Never log OTP value; send via existing Resend integration
  const outcome: SendResendOutcome = await sendViaResend({
    to: [normalizedEmail],
    subject,
    html,
    idempotencyHeaderKey: `otp:${otpRow.id}`,
  });

  await adminClient
    .from("email_verification_otps")
    .update({
      delivery_status: outcome.status,
      delivery_error: outcome.error,
      provider_message_id: outcome.messageId,
    })
    .eq("id", otpRow.id);

  // Record notification status in email_alerts without logging OTP values
  try {
    await adminClient.from("email_alerts").insert({
      user_id: userId,
      domain_id: null,
      domain_name: normalizedEmail.split("@")[1] ?? null,
      alert_type: "email_otp",
      subject,
      recipient: normalizedEmail,
      sent_ok: outcome.accepted,
      delivery_status: outcome.status,
      provider: "resend",
      provider_message_id: outcome.messageId,
      http_status: outcome.httpStatus,
      error: outcome.error,
      last_attempt_at: nowIso,
    });
  } catch { /* non-blocking audit log */ }

  return {
    ok: true,
    expiresAt: expiresAtIso,
    resendAvailableAt: resendAvailableAtIso,
    emailSent: outcome.accepted,
    deliveryStatus: outcome.status,
    deliveryError: outcome.error,
  };
}
