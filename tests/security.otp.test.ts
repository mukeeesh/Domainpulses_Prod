import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import { validateSignupEmail, isDisposableEmailDomain } from '../src/lib/emailValidation.ts';
import {
  generateOtpCode,
  generateRandomHex,
  hashOtp,
  verifyOtpHash,
  verifySubmittedOtp,
  createVerificationChallengeToken,
  verifyChallengeToken,
  consumeRateLimit,
  OTP_EXPIRY_SECONDS,
  OTP_MAX_ATTEMPTS,
  OTP_EMAIL_MAX_REQUESTS,
  OTP_IP_MAX_REQUESTS,
  type OtpRecord,
  type OtpVerifyStore,
  type RateLimitRecord,
  type RateLimitStore,
} from '../supabase/functions/_shared/otp.ts';
import {
  buildOrgVerificationChallenge,
  normalizeOrganizationDomain,
  verifyOrgTxtChallenge,
} from '../supabase/functions/_shared/orgVerification.ts';
import { classifyResendHttpFailure, sendViaResend } from '../supabase/functions/_shared/resend.ts';
import { buildCorsHeaders, isJsonContentType, isOriginAllowed } from '../supabase/functions/_shared/cors.ts';
import { postVerificationEndpoint } from '../src/lib/api.ts';

const repoRoot = process.cwd();

function createInMemoryOtpHarness(secret: string) {
  const otps: OtpRecord[] = [];
  const rateLimits = new Map<string, RateLimitRecord>();
  let idCounter = 1;

  const rateLimitStore: RateLimitStore = {
    async get(key) {
      return rateLimits.get(key) ?? null;
    },
    async upsert(key, rec) {
      rateLimits.set(key, { ...rec });
    },
  };

  const otpStore: OtpVerifyStore = {
    async getLatestActiveOtp(userId, email) {
      const normalized = email.trim().toLowerCase();
      for (let i = otps.length - 1; i >= 0; i--) {
        const row = otps[i];
        if (row.user_id === userId && row.email === normalized && !row.consumed_at && !row.invalidated_at) {
          return { ...row };
        }
      }
      return null;
    },
    async incrementAttempts(otpId, nextAttempts, invalidate) {
      const target = otps.find((o) => o.id === otpId);
      if (!target) return;
      target.attempts = nextAttempts;
      if (invalidate) target.invalidated_at = new Date().toISOString();
    },
    async consumeOtpAtomic(otpId, consumedAtIso) {
      const target = otps.find((o) => o.id === otpId);
      if (!target || target.consumed_at || target.invalidated_at) return false;
      target.consumed_at = consumedAtIso;
      return true;
    },
  };

  async function issueOtp(userId: string, email: string, nowMs: number): Promise<string> {
    const normalized = email.trim().toLowerCase();
    for (const row of otps) {
      if (row.user_id === userId && !row.consumed_at && !row.invalidated_at) {
        row.invalidated_at = new Date(nowMs).toISOString();
      }
    }
    const otp = generateOtpCode();
    const salt = generateRandomHex(16);
    const otpHash = await hashOtp({ otp, salt, userId, email: normalized, secret });
    otps.push({
      id: `otp-${idCounter++}`,
      user_id: userId,
      email: normalized,
      otp_hash: otpHash,
      salt,
      expires_at: new Date(nowMs + OTP_EXPIRY_SECONDS * 1000).toISOString(),
      attempts: 0,
      max_attempts: OTP_MAX_ATTEMPTS,
      consumed_at: null,
      invalidated_at: null,
      resend_available_at: new Date(nowMs + 60 * 1000).toISOString(),
    });
    return otp;
  }

  return { otps, rateLimitStore, otpStore, issueOtp };
}

test('1. Email & disposable domain validation blocks disposable providers and malformed domains', () => {
  assert.equal(validateSignupEmail('alice@company.com').valid, true);
  assert.equal(validateSignupEmail('bob.smith@sub.enterprise.co.uk').valid, true);

  assert.equal(isDisposableEmailDomain('mailinator.com'), true);
  assert.equal(isDisposableEmailDomain('team.yopmail.com'), true);

  const disp1 = validateSignupEmail('attacker@mailinator.com');
  assert.equal(disp1.valid, false);
  assert.match(disp1.error ?? '', /Disposable or temporary/i);

  const disp2 = validateSignupEmail('attacker@sub.10minutemail.com');
  assert.equal(disp2.valid, false);

  assert.equal(validateSignupEmail('user@localhost').valid, false);
  assert.equal(validateSignupEmail('user@bad..domain.com').valid, false);
  assert.equal(validateSignupEmail('user@test.local').valid, false);
});

test('2. Valid email + correct OTP succeeds, and OTP is stored hashed with keyed HMAC (never plaintext)', async () => {
  const secret = 'test-hmac-secret-material-32-bytes';
  const harness = createInMemoryOtpHarness(secret);
  const nowMs = Date.now();
  const otp = await harness.issueOtp('user-1', 'alice@company.com', nowMs);

  assert.match(otp, /^\d{6}$/);
  assert.notEqual(harness.otps[0].otp_hash, otp);
  assert.equal(harness.otps[0].otp_hash.includes(otp), false);

  const hashValid = await verifyOtpHash({
    otp,
    salt: harness.otps[0].salt,
    userId: 'user-1',
    email: 'alice@company.com',
    expectedHash: harness.otps[0].otp_hash,
    secret,
  });
  assert.equal(hashValid, true);

  const res = await verifySubmittedOtp({
    store: harness.otpStore,
    userId: 'user-1',
    email: 'alice@company.com',
    otpInput: otp,
    secret,
    nowMs: nowMs + 10_000,
  });
  assert.equal(res.ok, true);
  assert.equal(res.code, 'VERIFIED');
});

test('3. Unowned/inaccessible email cannot verify without the exact OTP', async () => {
  const secret = 'test-hmac-secret-material-32-bytes';
  const harness = createInMemoryOtpHarness(secret);
  const nowMs = Date.now();
  await harness.issueOtp('user-1', 'ceo@victimcorp.com', nowMs);

  const res = await verifySubmittedOtp({
    store: harness.otpStore,
    userId: 'user-1',
    email: 'ceo@victimcorp.com',
    otpInput: '000000',
    secret,
    nowMs,
  });
  assert.equal(res.ok, false);
  assert.equal(res.code, 'INCORRECT_OTP');
});

test('4. Incorrect OTP increments attempts and enforces 5-attempt limit even if real OTP is tried afterward', async () => {
  const secret = 'test-hmac-secret-material-32-bytes';
  const harness = createInMemoryOtpHarness(secret);
  const nowMs = Date.now();
  const realOtp = await harness.issueOtp('user-2', 'user@company.com', nowMs);
  const wrongOtp = realOtp === '123456' ? '654321' : '123456';

  for (let i = 1; i <= OTP_MAX_ATTEMPTS - 1; i++) {
    const r = await verifySubmittedOtp({
      store: harness.otpStore,
      userId: 'user-2',
      email: 'user@company.com',
      otpInput: wrongOtp,
      secret,
      nowMs: nowMs + i * 1000,
    });
    assert.equal(r.ok, false);
    assert.equal(r.code, 'INCORRECT_OTP');
    assert.equal(r.attemptsRemaining, OTP_MAX_ATTEMPTS - i);
  }

  // 5th wrong attempt exhausts limit and invalidates OTP
  const fifth = await verifySubmittedOtp({
    store: harness.otpStore,
    userId: 'user-2',
    email: 'user@company.com',
    otpInput: wrongOtp,
    secret,
    nowMs: nowMs + 6000,
  });
  assert.equal(fifth.ok, false);
  assert.equal(fifth.code, 'MAX_ATTEMPTS_EXCEEDED');

  // Trying real OTP afterward must fail
  const afterExhaustion = await verifySubmittedOtp({
    store: harness.otpStore,
    userId: 'user-2',
    email: 'user@company.com',
    otpInput: realOtp,
    secret,
    nowMs: nowMs + 7000,
  });
  assert.equal(afterExhaustion.ok, false);
});

test('5. Expired OTP (>5 minutes) is rejected', async () => {
  const secret = 'test-hmac-secret-material-32-bytes';
  const harness = createInMemoryOtpHarness(secret);
  const nowMs = Date.now();
  const otp = await harness.issueOtp('user-3', 'user@company.com', nowMs);

  const expiredRes = await verifySubmittedOtp({
    store: harness.otpStore,
    userId: 'user-3',
    email: 'user@company.com',
    otpInput: otp,
    secret,
    nowMs: nowMs + OTP_EXPIRY_SECONDS * 1000 + 1000,
  });
  assert.equal(expiredRes.ok, false);
  assert.equal(expiredRes.code, 'EXPIRED');
});

test('6. Replay / reuse of a successfully verified OTP is blocked', async () => {
  const secret = 'test-hmac-secret-material-32-bytes';
  const harness = createInMemoryOtpHarness(secret);
  const nowMs = Date.now();
  const otp = await harness.issueOtp('user-4', 'user@company.com', nowMs);

  const first = await verifySubmittedOtp({
    store: harness.otpStore,
    userId: 'user-4',
    email: 'user@company.com',
    otpInput: otp,
    secret,
    nowMs: nowMs + 5000,
  });
  assert.equal(first.ok, true);

  const replay = await verifySubmittedOtp({
    store: harness.otpStore,
    userId: 'user-4',
    email: 'user@company.com',
    otpInput: otp,
    secret,
    nowMs: nowMs + 6000,
  });
  assert.equal(replay.ok, false);
});

test('7. Multiple OTP requests invalidate previous OTP immediately', async () => {
  const secret = 'test-hmac-secret-material-32-bytes';
  const harness = createInMemoryOtpHarness(secret);
  const nowMs = Date.now();
  const firstOtp = await harness.issueOtp('user-5', 'user@company.com', nowMs);
  const secondOtp = await harness.issueOtp('user-5', 'user@company.com', nowMs + 61_000);

  // First OTP was invalidated when second was issued
  const useFirst = await verifySubmittedOtp({
    store: harness.otpStore,
    userId: 'user-5',
    email: 'user@company.com',
    otpInput: firstOtp,
    secret,
    nowMs: nowMs + 62_000,
  });
  if (firstOtp !== secondOtp) {
    assert.equal(useFirst.ok, false);
  }
  // Second OTP works
  if (firstOtp !== secondOtp) {
    const useSecond = await verifySubmittedOtp({
      store: harness.otpStore,
      userId: 'user-5',
      email: 'user@company.com',
      otpInput: secondOtp,
      secret,
      nowMs: nowMs + 63_000,
    });
    assert.equal(useSecond.ok, true);
  }
});

test('8. Rate limits enforce per-email and per-IP caps and challenge tokens reject tampering', async () => {
  const secret = 'test-hmac-secret-material-32-bytes';
  const harness = createInMemoryOtpHarness(secret);
  const nowMs = Date.now();

  for (let i = 0; i < OTP_EMAIL_MAX_REQUESTS; i++) {
    const rl = await consumeRateLimit({
      store: harness.rateLimitStore,
      bucketKey: 'otp_email:hash1',
      windowSeconds: 900,
      maxRequests: OTP_EMAIL_MAX_REQUESTS,
      nowMs,
    });
    assert.equal(rl.allowed, true);
  }
  const blockedEmail = await consumeRateLimit({
    store: harness.rateLimitStore,
    bucketKey: 'otp_email:hash1',
    windowSeconds: 900,
    maxRequests: OTP_EMAIL_MAX_REQUESTS,
    nowMs,
  });
  assert.equal(blockedEmail.allowed, false);

  for (let i = 0; i < OTP_IP_MAX_REQUESTS; i++) {
    const rl = await consumeRateLimit({
      store: harness.rateLimitStore,
      bucketKey: 'otp_ip:iphash1',
      windowSeconds: 900,
      maxRequests: OTP_IP_MAX_REQUESTS,
      nowMs,
    });
    assert.equal(rl.allowed, true);
  }
  const blockedIp = await consumeRateLimit({
    store: harness.rateLimitStore,
    bucketKey: 'otp_ip:iphash1',
    windowSeconds: 900,
    maxRequests: OTP_IP_MAX_REQUESTS,
    nowMs,
  });
  assert.equal(blockedIp.allowed, false);

  // Challenge token verification & tamper protection
  const tok = await createVerificationChallengeToken('uid-1', 'user@company.com', secret, 1_000_000);
  const validPayload = await verifyChallengeToken(tok, secret, 1_000_010);
  assert.equal(validPayload?.uid, 'uid-1');
  assert.equal(validPayload?.email, 'user@company.com');

  const tampered = `${tok.slice(0, -1)}${tok.endsWith('a') ? 'b' : 'a'}`;
  assert.equal(await verifyChallengeToken(tampered, secret, 1_000_010), null);
  assert.equal(await verifyChallengeToken(tok, secret, 1_005_000), null);
});

test('9. Organization DNS TXT verification is separate from mailbox verification and validates TXT records', async () => {
  assert.equal(normalizeOrganizationDomain('https://www.AcmeCorp.com/login'), 'acmecorp.com');
  assert.equal(normalizeOrganizationDomain('localhost'), null);

  const nowMs = Date.now();
  const challenge = buildOrgVerificationChallenge('acmecorp.com', nowMs);
  assert.equal(challenge.txtHost, '_domainpulses-verify.acmecorp.com');
  assert.match(challenge.txtRecordValue, /^domainpulses-verification=[0-9a-f]{48}$/);

  // Missing TXT fails
  const missingRes = await verifyOrgTxtChallenge({
    txtHost: challenge.txtHost,
    expectedValue: challenge.txtRecordValue,
    expiresAt: challenge.expiresAtIso,
    resolver: async () => [],
    nowMs,
  });
  assert.equal(missingRes.verified, false);

  // Wrong TXT fails
  const wrongRes = await verifyOrgTxtChallenge({
    txtHost: challenge.txtHost,
    expectedValue: challenge.txtRecordValue,
    expiresAt: challenge.expiresAtIso,
    resolver: async () => ['domainpulses-verification=wrong'],
    nowMs,
  });
  assert.equal(wrongRes.verified, false);

  // Matching TXT succeeds
  const okRes = await verifyOrgTxtChallenge({
    txtHost: challenge.txtHost,
    expectedValue: challenge.txtRecordValue,
    expiresAt: challenge.expiresAtIso,
    resolver: async () => ['v=spf1 ~all', challenge.txtRecordValue],
    nowMs,
  });
  assert.equal(okRes.verified, true);
});

test('10. Resend delivery handles HTTP 200, 403, 500, and network failures without exposing secrets or marking verified', async () => {
  const perm = classifyResendHttpFailure(403, { message: 'Domain not verified' }, '');
  assert.equal(perm.permanent, true);
  assert.equal(perm.deliveryStatus, 'failed');

  const transient = classifyResendHttpFailure(503, { message: 'Service unavailable' }, '');
  assert.equal(transient.permanent, false);
  assert.equal(transient.deliveryStatus, 'retry_scheduled');

  const prevDeno = (globalThis as { Deno?: unknown }).Deno;
  const prevFetch = globalThis.fetch;
  const mockEnv: Record<string, string> = {
    RESEND_API_KEY: 're_test_key',
    RESEND_FROM_EMAIL: 'DomainPulses <alerts@domainpulses.com>',
  };
  (globalThis as { Deno?: unknown }).Deno = {
    env: { get: (k: string) => mockEnv[k] },
  };

  try {
    // 1) Resend HTTP 200 accepted -> exact recipient & verified sender used
    let capturedBody: Record<string, unknown> | null = null;
    globalThis.fetch = (async (_url: unknown, init?: RequestInit) => {
      capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      return new Response(JSON.stringify({ id: 'msg_123' }), { status: 200 });
    }) as typeof fetch;

    const okOutcome = await sendViaResend({
      to: ['exact.user@company.com'],
      subject: 'Verify email',
      html: '<p>Code</p>',
    });
    assert.equal(okOutcome.accepted, true);
    assert.equal(okOutcome.status, 'accepted');
    assert.equal(okOutcome.messageId, 'msg_123');
    assert.deepEqual(capturedBody?.to, ['exact.user@company.com']);
    assert.equal(capturedBody?.from, 'DomainPulses <alerts@domainpulses.com>');

    // 2) Resend HTTP 403 -> permanent failure, exact API error surfaced
    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ message: 'The domain is not verified' }), { status: 403 })) as typeof fetch;

    const err403 = await sendViaResend({
      to: ['exact.user@company.com'],
      subject: 'Verify email',
      html: '<p>Code</p>',
    });
    assert.equal(err403.accepted, false);
    assert.equal(err403.status, 'failed');
    assert.equal(err403.httpStatus, 403);
    assert.match(err403.error ?? '', /403.*not verified/i);

    // 3) Resend HTTP 500 -> transient failure after retry
    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ message: 'Upstream failure' }), { status: 500 })) as typeof fetch;

    const err500 = await sendViaResend({
      to: ['exact.user@company.com'],
      subject: 'Verify email',
      html: '<p>Code</p>',
    });
    assert.equal(err500.accepted, false);
    assert.equal(err500.httpStatus, 500);
    assert.match(err500.error ?? '', /500/);

    // 4) Resend network failure -> handled cleanly without crashing
    globalThis.fetch = (async () => {
      throw new TypeError('network connection lost');
    }) as typeof fetch;

    const errNet = await sendViaResend({
      to: ['exact.user@company.com'],
      subject: 'Verify email',
      html: '<p>Code</p>',
    });
    assert.equal(errNet.accepted, false);
    assert.match(errNet.error ?? '', /network connection lost/i);

    // 5) When RESEND_FROM_EMAIL is unset, resolveResendSenderAsync picks a verified non-resend.dev domain dynamically
    delete mockEnv.RESEND_FROM_EMAIL;
    mockEnv.RESEND_API_KEY = 're_auto_domain_key_1';
    let sentFromHeader: unknown = null;
    globalThis.fetch = (async (url: unknown, init?: RequestInit) => {
      const target = String(url);
      if (target.endsWith('/domains')) {
        return new Response(
          JSON.stringify({
            data: [
              { name: 'unverified.example.com', status: 'pending', capabilities: { sending: 'enabled' } },
              { name: 'alert.domainpulses.com', status: 'verified', capabilities: { sending: 'enabled' } },
            ],
          }),
          { status: 200 },
        );
      }
      sentFromHeader = (JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>).from;
      return new Response(JSON.stringify({ id: 'msg_auto_1' }), { status: 200 });
    }) as typeof fetch;

    const autoOutcome = await sendViaResend({
      to: ['exact.user@company.com'],
      subject: 'Verify email',
      html: '<p>Code</p>',
    });
    assert.equal(autoOutcome.accepted, true);
    assert.equal(sentFromHeader, 'DomainPulses <alerts@alert.domainpulses.com>');

    // 6) Rejects sending if RESEND_FROM_EMAIL is unset and only unverified or resend.dev domains exist
    mockEnv.RESEND_API_KEY = 're_no_verified_domain_key';
    globalThis.fetch = (async () =>
      new Response(
        JSON.stringify({ data: [{ name: 'onboarding.resend.dev', status: 'verified' }, { name: 'unverified.org', status: 'pending' }] }),
        { status: 200 },
      )) as typeof fetch;
    const unverifiedOutcome = await sendViaResend({
      to: ['exact.user@company.com'],
      subject: 'Verify email',
      html: '<p>Code</p>',
    });
    assert.equal(unverifiedOutcome.accepted, false);
    assert.equal(unverifiedOutcome.status, 'not_configured');
  } finally {
    globalThis.fetch = prevFetch;
    if (prevDeno === undefined) {
      delete (globalThis as { Deno?: unknown }).Deno;
    } else {
      (globalThis as { Deno?: unknown }).Deno = prevDeno;
    }
  }
});

test('10b. Frontend postVerificationEndpoint distinguishes Failed to fetch / 404 / timeout from Resend provider failures', async () => {
  const headers = { 'Content-Type': 'application/json' };

  const networkFail = await postVerificationEndpoint(
    'auth-otp',
    { action: 'resend' },
    headers,
    async () => {
      throw new TypeError('Failed to fetch');
    },
  );
  assert.equal(networkFail.networkFailure, true);
  assert.equal(networkFail.status, 0);
  assert.match(networkFail.body.error ?? '', /Verification service unavailable/i);
  assert.equal((networkFail.body.error ?? '').includes('Failed to fetch'), false);

  const notFound = await postVerificationEndpoint(
    'auth-otp',
    { action: 'resend' },
    headers,
    async () => new Response(JSON.stringify({ code: 'NOT_FOUND' }), { status: 404 }),
  );
  assert.equal(notFound.status, 404);
  assert.match(notFound.body.error ?? '', /HTTP 404/i);

  const timeoutFail = await postVerificationEndpoint(
    'auth-otp',
    { action: 'resend' },
    headers,
    async () => {
      const e = new Error('The operation timed out.');
      e.name = 'TimeoutError';
      throw e;
    },
  );
  assert.equal(timeoutFail.networkFailure, true);
  assert.match(timeoutFail.body.error ?? '', /timed out/i);
});

test('10c. CORS helper restricts origins to configured frontend domains and validates JSON content-type', () => {
  assert.equal(isOriginAllowed('https://domainpulses.netlify.app'), true);
  assert.equal(isOriginAllowed('http://localhost:5173'), true);
  assert.equal(isOriginAllowed('https://evil.attacker.example'), false);

  const prodReq = new Request('https://example.supabase.co/functions/v1/auth-otp', {
    method: 'OPTIONS',
    headers: { Origin: 'https://domainpulses.netlify.app', 'Content-Type': 'application/json' },
  });
  const cors = buildCorsHeaders(prodReq);
  assert.equal(cors['Access-Control-Allow-Origin'], 'https://domainpulses.netlify.app');
  assert.match(cors['Access-Control-Allow-Headers'], /Content-Type/i);
  assert.equal(isJsonContentType(prodReq), true);

  const evilReq = new Request('https://example.supabase.co/functions/v1/auth-otp', {
    method: 'POST',
    headers: { Origin: 'https://evil.attacker.example', 'Content-Type': 'text/plain' },
  });
  assert.equal(buildCorsHeaders(evilReq)['Access-Control-Allow-Origin'], undefined);
  assert.equal(isJsonContentType(evilReq), false);
});

test('11. Backend & DB authorization enforce verification before dashboard, API, or subscription access', () => {
  const migrationSql = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'migrations', '20261216010000_email_otp_and_org_domain_verification.sql'),
    'utf8',
  );
  // Column-level UPDATE grants never allow users to modify email_verified or org_domain_verified
  assert.match(migrationSql, /REVOKE UPDATE ON public\.profiles FROM authenticated/i);
  assert.match(migrationSql, /GRANT UPDATE \(full_name, alert_email, email_alerts_enabled, updated_at\)\s+ON public\.profiles TO authenticated/i);
  // OTP table has zero client grants
  assert.match(migrationSql, /REVOKE ALL ON public\.email_verification_otps FROM PUBLIC, anon, authenticated/i);
  // RLS & subscription activation enforce is_email_verified()
  assert.match(migrationSql, /CREATE OR REPLACE FUNCTION public\.is_email_verified\(\)/i);
  assert.match(migrationSql, /Cannot activate subscription before email verification/i);
  // Existing users without confirmation-sent evidence require re-verification
  assert.match(migrationSql, /REVERIFICATION_REQUIRED/);

  // Every user-facing Edge Function verifies email_verified on the backend
  const guardedFunctions = [
    'check-domains',
    'domain-lookup',
    'cve-scan',
    'brand-watch',
    'email-test',
    'retry-email-alert',
    'admin-delete-user',
    'admin-screenshot-config',
    'admin-apivoid-config',
    'ai-chat',
    'notify',
    'org-domain-verify',
  ];
  for (const fn of guardedFunctions) {
    const src = fs.readFileSync(path.join(repoRoot, 'supabase', 'functions', fn, 'index.ts'), 'utf8');
    assert.ok(
      src.includes('assertUserEmailVerified') || src.includes('requireVerifiedCaller'),
      `${fn}/index.ts must enforce backend email verification`,
    );
  }

  // App.tsx blocks Dashboard/Shell until profile.email_verified === true
  const appSrc = fs.readFileSync(path.join(repoRoot, 'src', 'App.tsx'), 'utf8');
  assert.match(appSrc, /if\s*\(\s*profile\?\.email_verified !== true\s*\)/);
});
