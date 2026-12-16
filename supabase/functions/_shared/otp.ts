export const OTP_LENGTH = 6;
export const OTP_EXPIRY_SECONDS = 5 * 60; // 5 minutes
export const OTP_MAX_ATTEMPTS = 5;
export const OTP_RESEND_COOLDOWN_SECONDS = 60;
export const OTP_EMAIL_WINDOW_SECONDS = 15 * 60;
export const OTP_EMAIL_MAX_REQUESTS = 5;
export const OTP_IP_WINDOW_SECONDS = 15 * 60;
export const OTP_IP_MAX_REQUESTS = 10;
export const CHALLENGE_TOKEN_TTL_SECONDS = 30 * 60;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex: string): Uint8Array | null {
  if (!/^[0-9a-f]+$/i.test(hex) || hex.length % 2 !== 0) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function base64UrlEncode(data: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < data.length; i++) {
    binary += String.fromCharCode(data[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlDecode(input: string): Uint8Array | null {
  try {
    const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Generates a cryptographically secure 6-digit OTP using rejection sampling
 * to eliminate modulo bias. Never uses Math.random().
 */
export function generateOtpCode(): string {
  const maxUnbiased = 4_294_000_000; // Largest multiple of 1_000_000 below 2^32
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    const val = buf[0];
    if (val < maxUnbiased) {
      return String(val % 1_000_000).padStart(OTP_LENGTH, "0");
    }
  }
}

export function generateRandomHex(byteLength = 16): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  return await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

export async function hmacSha256Hex(message: string, secret: string): Promise<string> {
  if (!secret) throw new Error("OTP signing secret is not configured.");
  const key = await importHmacKey(secret);
  const sig = await crypto.subtle.sign("HMAC", key, textEncoder.encode(message));
  return bytesToHex(new Uint8Array(sig));
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(value));
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Computes a keyed HMAC-SHA256 hash of (userId, email, salt, otp).
 */
export async function hashOtp(params: {
  otp: string;
  salt: string;
  userId: string;
  email: string;
  secret: string;
}): Promise<string> {
  const payload = `${params.userId}:${params.email.trim().toLowerCase()}:${params.salt}:${params.otp}`;
  return await hmacSha256Hex(payload, params.secret);
}

export async function verifyOtpHash(params: {
  otp: string;
  salt: string;
  userId: string;
  email: string;
  expectedHash: string;
  secret: string;
}): Promise<boolean> {
  const candidateHex = await hashOtp({
    otp: params.otp,
    salt: params.salt,
    userId: params.userId,
    email: params.email,
    secret: params.secret,
  });
  const a = hexToBytes(candidateHex);
  const b = hexToBytes(params.expectedHash);
  if (!a || !b) return false;
  return timingSafeEqualBytes(a, b);
}

export interface VerificationChallengePayload {
  uid: string;
  email: string;
  purpose: "email_verification";
  iat: number;
  exp: number;
}

export async function createVerificationChallengeToken(
  userId: string,
  email: string,
  secret: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<string> {
  const payload: VerificationChallengePayload = {
    uid: userId,
    email: email.trim().toLowerCase(),
    purpose: "email_verification",
    iat: nowSeconds,
    exp: nowSeconds + CHALLENGE_TOKEN_TTL_SECONDS,
  };
  const encodedPayload = base64UrlEncode(textEncoder.encode(JSON.stringify(payload)));
  const sigHex = await hmacSha256Hex(encodedPayload, secret);
  const sigBytes = hexToBytes(sigHex)!;
  return `${encodedPayload}.${base64UrlEncode(sigBytes)}`;
}

export async function verifyChallengeToken(
  token: string,
  secret: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<VerificationChallengePayload | null> {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [encodedPayload, encodedSig] = parts;
  const sigBytes = base64UrlDecode(encodedSig);
  if (!sigBytes) return null;

  const expectedHex = await hmacSha256Hex(encodedPayload, secret);
  const expectedBytes = hexToBytes(expectedHex);
  if (!expectedBytes || !timingSafeEqualBytes(sigBytes, expectedBytes)) {
    return null;
  }

  try {
    const payloadBytes = base64UrlDecode(encodedPayload);
    if (!payloadBytes) return null;
    const parsed = JSON.parse(textDecoder.decode(payloadBytes)) as Partial<VerificationChallengePayload>;
    if (
      parsed.purpose !== "email_verification" ||
      typeof parsed.uid !== "string" ||
      !parsed.uid ||
      typeof parsed.email !== "string" ||
      !parsed.email ||
      typeof parsed.exp !== "number" ||
      parsed.exp <= nowSeconds
    ) {
      return null;
    }
    return parsed as VerificationChallengePayload;
  } catch {
    return null;
  }
}

export function extractClientIp(headers: Headers): string {
  const cfIp = headers.get("cf-connecting-ip")?.trim();
  if (cfIp) return cfIp;
  const forwarded = headers.get("x-forwarded-for")?.split(",")[0]?.trim();
  if (forwarded) return forwarded;
  const realIp = headers.get("x-real-ip")?.trim();
  if (realIp) return realIp;
  return "unknown";
}

export interface RateLimitRecord {
  window_started_at: string;
  request_count: number;
  last_request_at: string;
}

export interface RateLimitStore {
  get(bucketKey: string): Promise<RateLimitRecord | null>;
  upsert(bucketKey: string, record: RateLimitRecord): Promise<void>;
}

export async function consumeRateLimit(params: {
  store: RateLimitStore;
  bucketKey: string;
  windowSeconds: number;
  maxRequests: number;
  nowMs?: number;
}): Promise<{ allowed: boolean; retryAfterSeconds: number; remaining: number }> {
  const nowMs = params.nowMs ?? Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const existing = await params.store.get(params.bucketKey);

  if (!existing) {
    await params.store.upsert(params.bucketKey, {
      window_started_at: nowIso,
      request_count: 1,
      last_request_at: nowIso,
    });
    return { allowed: true, retryAfterSeconds: 0, remaining: Math.max(0, params.maxRequests - 1) };
  }

  const windowStartMs = new Date(existing.window_started_at).getTime();
  const windowDurationMs = params.windowSeconds * 1000;
  if (!Number.isFinite(windowStartMs) || nowMs - windowStartMs >= windowDurationMs) {
    await params.store.upsert(params.bucketKey, {
      window_started_at: nowIso,
      request_count: 1,
      last_request_at: nowIso,
    });
    return { allowed: true, retryAfterSeconds: 0, remaining: Math.max(0, params.maxRequests - 1) };
  }

  if (existing.request_count >= params.maxRequests) {
    const retryAfterSeconds = Math.max(1, Math.ceil((windowStartMs + windowDurationMs - nowMs) / 1000));
    return { allowed: false, retryAfterSeconds, remaining: 0 };
  }

  const nextCount = existing.request_count + 1;
  await params.store.upsert(params.bucketKey, {
    window_started_at: existing.window_started_at,
    request_count: nextCount,
    last_request_at: nowIso,
  });
  return { allowed: true, retryAfterSeconds: 0, remaining: Math.max(0, params.maxRequests - nextCount) };
}

export interface OtpRecord {
  id: string;
  user_id: string;
  email: string;
  otp_hash: string;
  salt: string;
  expires_at: string;
  attempts: number;
  max_attempts: number;
  consumed_at: string | null;
  invalidated_at: string | null;
  resend_available_at: string;
}

export interface OtpVerifyStore {
  getLatestActiveOtp(userId: string, email: string): Promise<OtpRecord | null>;
  incrementAttempts(otpId: string, nextAttempts: number, invalidate: boolean): Promise<void>;
  consumeOtpAtomic(otpId: string, consumedAtIso: string): Promise<boolean>;
}

export async function verifySubmittedOtp(params: {
  store: OtpVerifyStore;
  userId: string;
  email: string;
  otpInput: string;
  secret: string;
  nowMs?: number;
}): Promise<{
  ok: boolean;
  code:
    | "VERIFIED"
    | "INVALID_FORMAT"
    | "NO_ACTIVE_OTP"
    | "EXPIRED"
    | "MAX_ATTEMPTS_EXCEEDED"
    | "INCORRECT_OTP"
    | "REPLAY_BLOCKED";
  error?: string;
  attemptsRemaining?: number;
}> {
  const otp = params.otpInput.trim();
  if (!/^\d{6}$/.test(otp)) {
    return { ok: false, code: "INVALID_FORMAT", error: "Enter the 6-digit verification code." };
  }

  const nowMs = params.nowMs ?? Date.now();
  const record = await params.store.getLatestActiveOtp(params.userId, params.email.trim().toLowerCase());
  if (!record || record.consumed_at || record.invalidated_at) {
    return {
      ok: false,
      code: "NO_ACTIVE_OTP",
      error: "No active verification code found. Please request a new code.",
    };
  }

  const expiresMs = new Date(record.expires_at).getTime();
  if (!Number.isFinite(expiresMs) || nowMs > expiresMs) {
    await params.store.incrementAttempts(record.id, record.attempts, true);
    return {
      ok: false,
      code: "EXPIRED",
      error: "This verification code has expired. Please request a new code.",
      attemptsRemaining: 0,
    };
  }

  if (record.attempts >= record.max_attempts) {
    await params.store.incrementAttempts(record.id, record.attempts, true);
    return {
      ok: false,
      code: "MAX_ATTEMPTS_EXCEEDED",
      error: "Maximum verification attempts exceeded. Please request a new code.",
      attemptsRemaining: 0,
    };
  }

  const matches = await verifyOtpHash({
    otp,
    salt: record.salt,
    userId: params.userId,
    email: params.email,
    expectedHash: record.otp_hash,
    secret: params.secret,
  });

  if (!matches) {
    const nextAttempts = record.attempts + 1;
    const exhausted = nextAttempts >= record.max_attempts;
    await params.store.incrementAttempts(record.id, nextAttempts, exhausted);
    const remaining = Math.max(0, record.max_attempts - nextAttempts);
    return {
      ok: false,
      code: exhausted ? "MAX_ATTEMPTS_EXCEEDED" : "INCORRECT_OTP",
      error: exhausted
        ? "Maximum verification attempts exceeded. Please request a new code."
        : `Incorrect verification code. ${remaining} attempt${remaining === 1 ? "" : "s"} remaining.`,
      attemptsRemaining: remaining,
    };
  }

  const consumed = await params.store.consumeOtpAtomic(record.id, new Date(nowMs).toISOString());
  if (!consumed) {
    return {
      ok: false,
      code: "REPLAY_BLOCKED",
      error: "This verification code has already been used. Please request a new code.",
    };
  }

  return { ok: true, code: "VERIFIED" };
}

export function buildOtpEmailHtml(params: { otp: string; recipientEmail: string; expiryMinutes?: number }): {
  subject: string;
  html: string;
} {
  const mins = params.expiryMinutes ?? 5;
  return {
    subject: "DomainPulses — Verify your email address",
    html: `
      <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 520px; margin: 0 auto; padding: 28px; color: #0f172a;">
        <h2 style="margin: 0 0 12px; font-size: 20px; color: #0f172a;">Verify your DomainPulses email</h2>
        <p style="margin: 0 0 18px; font-size: 14px; line-height: 1.5; color: #334155;">
          Use the 6-digit verification code below to confirm ownership of <strong>${params.recipientEmail}</strong> and activate your account:
        </p>
        <div style="margin: 20px 0; padding: 16px 24px; background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 10px; text-align: center; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 30px; font-weight: 700; letter-spacing: 8px; color: #0f172a;">
          ${params.otp}
        </div>
        <p style="margin: 0 0 8px; font-size: 13px; color: #475569;">
          This code expires in <strong>${mins} minutes</strong> and can only be used once.
        </p>
        <p style="margin: 0; font-size: 12px; color: #64748b;">
          If you did not request this verification code, you can safely ignore this email.
        </p>
      </div>
    `,
  };
}
