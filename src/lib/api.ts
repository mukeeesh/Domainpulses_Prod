import { supabase, type AdminAuditLog, type Domain, type DomainIntel, type DomainStatusTransition, type BrandAbuseAlert, type CveFinding, type CveScanRun, type BrandKeyword, type BrandWatchDomain, type BrandWatchRun, type SupportTicket, type TicketMessage, type TicketPriority, type TicketStatus, type EmailAlert, type EmailProviderConfig, type MonitoringIncident, type IncidentEvent, type FounderProfile, type Profile, type MembershipStatus, type ScreenshotProviderConfig, type ApiVoidProviderConfig } from '@/lib/supabase';
import { normalizeUrl, normalizeDomainName } from '@/lib/format';
import { validateSignupEmail } from '@/lib/emailValidation';
import { DomainLimitReachedError, getEffectiveDomainLimit, isDomainLimitError, MAX_GUEST_OR_UNVERIFIED_DOMAINS, MAX_MONITORED_DOMAINS_PER_USER, MAX_PAID_MONITORED_DOMAINS } from '@/lib/domainLimit';

export { DomainLimitReachedError, getEffectiveDomainLimit, isDomainLimitError, MAX_GUEST_OR_UNVERIFIED_DOMAINS, MAX_MONITORED_DOMAINS_PER_USER, MAX_PAID_MONITORED_DOMAINS };

async function getCallerDomainPermissions(userId: string): Promise<{
  effectiveLimit: number;
  canBulkImport: boolean;
}> {
  try {
    const { data, error } = await supabase
      .from('profiles')
      .select('role, membership_status, paid_until, verified_by_admin, email_verified, domain_limit_override, can_bulk_import')
      .eq('id', userId)
      .maybeSingle();
    if (error) {
      if (isMissingSchemaError(error)) {
        const { data: legacy } = await supabase
          .from('profiles')
          .select('role, membership_status, paid_until, verified_by_admin, email_verified')
          .eq('id', userId)
          .maybeSingle();
        if (legacy) {
          const legacyRow = legacy as {
            role?: string;
            membership_status?: 'FREE' | 'PAID' | 'EXPIRED';
            paid_until?: string | null;
            verified_by_admin?: boolean;
            email_verified?: boolean;
          };
          return {
            effectiveLimit: getEffectiveDomainLimit(legacyRow),
            canBulkImport: true,
          };
        }
      }
      return { effectiveLimit: MAX_GUEST_OR_UNVERIFIED_DOMAINS, canBulkImport: true };
    }
    if (!data) {
      return { effectiveLimit: MAX_GUEST_OR_UNVERIFIED_DOMAINS, canBulkImport: true };
    }
    const row = data as {
      role?: string;
      membership_status?: 'FREE' | 'PAID' | 'EXPIRED';
      paid_until?: string | null;
      verified_by_admin?: boolean;
      email_verified?: boolean;
      domain_limit_override?: number | null;
      can_bulk_import?: boolean;
    };
    return {
      effectiveLimit: getEffectiveDomainLimit(row),
      canBulkImport: row.role === 'admin' || row.can_bulk_import !== false,
    };
  } catch {
    return { effectiveLimit: MAX_GUEST_OR_UNVERIFIED_DOMAINS, canBulkImport: true };
  }
}

export function userFacingError(error: unknown, fallback = 'Something went wrong. Please try again.'): string {
  if (isDomainLimitError(error)) {
    const msg = typeof (error as { message?: unknown } | null)?.message === 'string'
      ? (error as { message: string }).message
      : '';
    if (/maximum of \d+ monitored domains/i.test(msg)) return msg;
    return `Monitoring Limit Reached: ${MAX_GUEST_OR_UNVERIFIED_DOMAINS} domains without account/unverified Free, ${MAX_MONITORED_DOMAINS_PER_USER} with verified Free account, up to ${MAX_PAID_MONITORED_DOMAINS} on Active Paid.`;
  }
  const value = error as { message?: unknown; code?: unknown } | null;
  const message = typeof value?.message === 'string' ? value.message : '';
  const code = typeof value?.code === 'string' ? value.code : '';
  const lower = message.toLowerCase();
  if (
    code === '23505' ||
    lower.includes('domains_user_name_ci_unique_idx') ||
    lower.includes('already monitoring this domain')
  ) {
    return 'You are already monitoring this domain in your account.';
  }
  if (lower.includes('duplicate') || lower.includes('unique')) return 'This record already exists.';
  if (lower.includes('row-level security') || lower.includes('permission denied')) return 'You can only manage domains in your own account. Please sign in again and retry.';
  if (lower.includes('valid email')) return 'Enter a valid email address.';
  return message || fallback;
}

export interface SignupOtpInitResponse {
  ok: boolean;
  verification_required: boolean;
  verification_token?: string;
  email: string;
  verification_status?: 'PENDING' | 'VERIFIED' | 'REVERIFICATION_REQUIRED';
  expires_at: string | null;
  resend_available_at: string | null;
  email_sent: boolean;
  delivery_status: string | null;
  delivery_error: string | null;
  rate_limited?: boolean;
  cooldown_active?: boolean;
  error?: string | null;
  rate_limit_error?: string | null;
}

export interface OtpActionResponse {
  ok: boolean;
  email?: string;
  email_verified?: boolean;
  verification_status?: 'PENDING' | 'VERIFIED' | 'REVERIFICATION_REQUIRED';
  verification_token?: string;
  expires_at?: string | null;
  resend_available_at?: string | null;
  attempts_remaining?: number | null;
  email_sent?: boolean;
  delivery_status?: string | null;
  delivery_error?: string | null;
  cooldown_active?: boolean;
  rate_limited?: boolean;
  retry_after_seconds?: number | null;
  code?: string;
  error?: string | null;
}

export interface OrgDomainChallenge {
  id: string;
  domain: string;
  txt_host: string;
  txt_record_value: string;
  status: 'PENDING' | 'VERIFIED' | 'FAILED' | 'EXPIRED';
  verified_at?: string | null;
  last_checked_at?: string | null;
  last_error?: string | null;
  expires_at: string;
}

export async function postVerificationEndpoint<T extends { ok?: boolean; error?: string | null }>(
  endpointName: 'auth-signup' | 'auth-otp',
  payload: Record<string, unknown>,
  headers: Record<string, string>,
  fetchImpl: typeof fetch = fetch,
): Promise<{ status: number; body: T; networkFailure: boolean }> {
  const baseUrl = (import.meta.env.VITE_SUPABASE_URL as string | undefined)?.trim();
  const anonKey = (import.meta.env.VITE_SUPABASE_ANON_KEY as string | undefined)?.trim();
  if (!baseUrl || !anonKey) {
    return {
      status: 0,
      networkFailure: true,
      body: {
        ok: false,
        error: 'Verification service URL is not configured (missing VITE_SUPABASE_URL or VITE_SUPABASE_ANON_KEY).',
      } as T,
    };
  }

  const url = `${baseUrl.replace(/\/+$/, '')}/functions/v1/${endpointName}`;
  let response: Response;
  try {
    response = await fetchImpl(url, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(15000),
    });
  } catch (err) {
    const isTimeout = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
    const currentOrigin = typeof window !== 'undefined' && window.location?.origin ? window.location.origin : '';
    const message = isTimeout
      ? 'Verification service timed out. Please check your connection and try again.'
      : currentOrigin
        ? `Verification service unavailable (${endpointName}). Ensure the backend Edge Function is deployed, reachable, and allows origin ${currentOrigin} (ALLOWED_ORIGINS).`
        : `Verification service unavailable (${endpointName}). Ensure the backend Edge Function is deployed and reachable.`;
    return {
      status: 0,
      networkFailure: true,
      body: { ok: false, error: message } as T,
    };
  }

  let parsed: Record<string, unknown> = {};
  try {
    parsed = (await response.json()) as Record<string, unknown>;
  } catch {
    parsed = {};
  }

  if (response.status === 404) {
    return {
      status: 404,
      networkFailure: false,
      body: {
        ok: false,
        error: `Verification endpoint "${endpointName}" was not found on the backend (HTTP 404). Deploy the Edge Function and try again.`,
      } as T,
    };
  }

  if (!response.ok && typeof parsed.error !== 'string') {
    parsed.error = response.status >= 500
      ? `Verification service returned a server error (HTTP ${response.status}). Please try again.`
      : `Verification request failed (HTTP ${response.status}).`;
  }

  return {
    status: response.status,
    networkFailure: false,
    body: parsed as T,
  };
}

export async function signUpWithPolicy(email: string, password: string, fullName: string): Promise<SignupOtpInitResponse> {
  const emailCheck = validateSignupEmail(email);
  if (!emailCheck.valid) {
    throw new Error(emailCheck.error ?? 'Enter a valid email address.');
  }
  const normalizedEmail = email.trim().toLowerCase();
  const { status, body } = await postVerificationEndpoint<Partial<SignupOtpInitResponse> & { ok?: boolean; error?: string | null }>(
    'auth-signup',
    { email: normalizedEmail, password, full_name: fullName.trim(), send_otp: false },
    {
      Authorization: `Bearer ${import.meta.env.VITE_SUPABASE_ANON_KEY}`,
      apikey: import.meta.env.VITE_SUPABASE_ANON_KEY,
      'Content-Type': 'application/json',
    },
  );
  if (status === 0 || status >= 400 || !body.ok) {
    throw new Error(typeof body.error === 'string' && body.error ? body.error : 'Unable to create the account. Please try again.');
  }

  const registeredEmail = typeof body.email === 'string' ? body.email : normalizedEmail;
  const verificationToken = body.verification_token;

  // Step 2: Account creation succeeded; now invoke deployed auth-otp (SEND_OTP)
  const otpRes = await callAuthOtp(
    { action: 'SEND_OTP', ...(verificationToken ? { verification_token: verificationToken } : {}) },
    !verificationToken,
  );

  return {
    ok: true,
    verification_required: true,
    verification_token: verificationToken,
    email: registeredEmail,
    expires_at: otpRes.expires_at ?? null,
    resend_available_at: otpRes.resend_available_at ?? null,
    email_sent: Boolean(otpRes.ok && otpRes.email_sent),
    delivery_status: otpRes.delivery_status ?? (otpRes.ok ? 'pending' : 'failed'),
    delivery_error: otpRes.ok ? (otpRes.delivery_error ?? null) : (otpRes.error ?? 'OTP dispatch failed. Please retry.'),
    rate_limited: Boolean(otpRes.rate_limited),
    rate_limit_error: !otpRes.ok && otpRes.rate_limited ? (otpRes.error ?? null) : null,
  };
}

async function callAuthOtp(payload: Record<string, unknown>, useSessionAuth = false): Promise<OtpActionResponse> {
  let headers: Record<string, string>;
  try {
    headers = useSessionAuth
      ? await getEdgeFunctionHeaders(false)
      : {
          Authorization: `Bearer ${import.meta.env.VITE_SUPABASE_ANON_KEY}`,
          apikey: import.meta.env.VITE_SUPABASE_ANON_KEY,
          'Content-Type': 'application/json',
        };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Unable to prepare verification request.',
    };
  }
  const { status, body } = await postVerificationEndpoint<OtpActionResponse>('auth-otp', payload, headers);
  if (status === 0 || status >= 400) {
    return {
      ...body,
      ok: false,
      error: body.error || 'Unable to connect to verification service.',
    };
  }
  return body;
}

export async function checkUnverifiedLogin(email: string, password: string): Promise<SignupOtpInitResponse> {
  const res = await callAuthOtp({ action: 'login_check', email, password }, false);
  if (!res.ok) {
    throw new Error(res.error || 'Incorrect email or password.');
  }
  return {
    ok: true,
    verification_required: true,
    verification_token: res.verification_token,
    email: res.email ?? email.trim().toLowerCase(),
    verification_status: res.verification_status ?? 'PENDING',
    expires_at: res.expires_at ?? null,
    resend_available_at: res.resend_available_at ?? null,
    email_sent: Boolean(res.email_sent),
    delivery_status: res.delivery_status ?? null,
    delivery_error: res.delivery_error ?? null,
    rate_limited: Boolean(res.rate_limited),
    cooldown_active: Boolean(res.cooldown_active),
    error: res.error ?? null,
  };
}

export async function getOtpVerificationStatus(verificationToken?: string): Promise<OtpActionResponse> {
  return await callAuthOtp(
    { action: 'status', ...(verificationToken ? { verification_token: verificationToken } : {}) },
    !verificationToken,
  );
}

export async function verifyEmailOtp(otp: string, verificationToken?: string): Promise<OtpActionResponse> {
  return await callAuthOtp(
    { action: 'VERIFY_OTP', otp, ...(verificationToken ? { verification_token: verificationToken } : {}) },
    !verificationToken,
  );
}

export async function resendEmailOtp(verificationToken?: string): Promise<OtpActionResponse> {
  return await callAuthOtp(
    { action: 'SEND_OTP', ...(verificationToken ? { verification_token: verificationToken } : {}) },
    !verificationToken,
  );
}

export async function changeVerificationEmail(newEmail: string, verificationToken?: string): Promise<OtpActionResponse> {
  const emailCheck = validateSignupEmail(newEmail);
  if (!emailCheck.valid) {
    return { ok: false, error: emailCheck.error ?? 'Enter a valid email address.' };
  }
  return await callAuthOtp(
    { action: 'change_email', new_email: newEmail, ...(verificationToken ? { verification_token: verificationToken } : {}) },
    !verificationToken,
  );
}

export async function fetchOrgDomainVerificationStatus(): Promise<{
  profile: {
    email_verified?: boolean;
    org_domain?: string | null;
    org_domain_verified?: boolean;
    org_domain_verified_at?: string | null;
    org_verification_status?: string;
  } | null;
  challenges: OrgDomainChallenge[];
}> {
  const response = await fetchEdgeWithAuth(`${import.meta.env.VITE_SUPABASE_URL}/functions/v1/org-domain-verify`, {
    method: 'POST',
    body: JSON.stringify({ action: 'status' }),
    timeoutMs: 15000,
  });
  if (!response.ok) {
    throw new Error(await parseEdgeError(response, 'Failed to load organization verification status'));
  }
  const json = await response.json() as { profile?: null; challenges?: OrgDomainChallenge[] };
  return {
    profile: json.profile ?? null,
    challenges: json.challenges ?? [],
  };
}

export async function initiateOrgDomainVerification(domain: string): Promise<OrgDomainChallenge> {
  const response = await fetchEdgeWithAuth(`${import.meta.env.VITE_SUPABASE_URL}/functions/v1/org-domain-verify`, {
    method: 'POST',
    body: JSON.stringify({ action: 'initiate', domain }),
    timeoutMs: 15000,
  });
  if (!response.ok) {
    throw new Error(await parseEdgeError(response, 'Failed to create organization verification challenge'));
  }
  const json = await response.json() as { challenge?: OrgDomainChallenge };
  if (!json.challenge) throw new Error('No verification challenge returned.');
  return json.challenge;
}

export async function verifyOrgDomainTxt(domain: string): Promise<{ verified: boolean; error?: string; domain?: string; verified_at?: string }> {
  const response = await fetchEdgeWithAuth(`${import.meta.env.VITE_SUPABASE_URL}/functions/v1/org-domain-verify`, {
    method: 'POST',
    body: JSON.stringify({ action: 'verify', domain }),
    timeoutMs: 20000,
  });
  const json = await response.json().catch(() => ({})) as { verified?: boolean; error?: string; domain?: string; verified_at?: string };
  if (!response.ok) {
    return { verified: false, error: json.error ?? 'DNS TXT verification failed.' };
  }
  return { verified: Boolean(json.verified), domain: json.domain, verified_at: json.verified_at, error: json.error };
}

function normalizeOptionalEmail(rawEmail?: string | null): string | null {
  const trimmed = rawEmail?.trim().toLowerCase() ?? '';
  if (!trimmed) return null;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
    throw new Error('Enter a valid alert email address.');
  }
  return trimmed;
}

async function recordUserMonitoringActivity(params: {
  userId: string;
  domainId?: string | null;
  domainName: string;
  eventType: string;
  title: string;
  details?: Record<string, unknown>;
}): Promise<void> {
  try {
    await supabase.from('incident_events').insert({
      user_id: params.userId,
      domain_id: params.domainId ?? null,
      domain_name: params.domainName,
      event_type: params.eventType,
      title: params.title,
      details: params.details ?? null,
    });
  } catch {
    // Audit logging must never block core domain CRUD
  }
}

export class DuplicateDomainError extends Error {
  readonly domainName: string;
  constructor(domainName: string, email?: string | null) {
    super(`You are already monitoring ${domainName} in your account (${email ?? 'current user'}).`);
    this.name = 'DuplicateDomainError';
    this.domainName = domainName;
  }
}

export async function addDomain(rawUrl: string, alertEmail?: string | null): Promise<Domain> {
  const normalizedAlertEmail = normalizeOptionalEmail(alertEmail);
  const trimmed = rawUrl.trim();
  if (!trimmed || /\s/.test(trimmed)) {
    throw new Error('Enter a valid domain such as example.com.');
  }
  const url = normalizeUrl(trimmed);
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error('Enter a valid domain such as example.com.');
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) {
    throw new Error('Enter a valid HTTP or HTTPS domain URL.');
  }
  const name = parsed.hostname.trim().toLowerCase().replace(/^www\./, '');
  if (!name || !name.includes('.') || !/^[a-z0-9.-]+$/.test(name) || name.startsWith('.') || name.endsWith('.') || name.includes('..')) {
    throw new Error('Enter a valid domain such as example.com.');
  }

  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('Please sign in before adding a domain.');

  // User-scoped duplicate check (never relies on global domain existence)
  const { data: existing, error: existingErr } = await supabase
    .from('domains')
    .select('id')
    .eq('user_id', user.id)
    .eq('name', name)
    .limit(1)
    .maybeSingle();

  if (existingErr) throw existingErr;
  if (existing) {
    await recordUserMonitoringActivity({
      userId: user.id,
      domainId: existing.id,
      domainName: name,
      eventType: 'domain_duplicate',
      title: `Duplicate submission skipped — ${name} is already monitored`,
    });
    throw new DuplicateDomainError(name, user.email);
  }

  // Pre-check per-user monitored domain limit (default 5 or admin-granted override; enforced by DB trigger)
  const { effectiveLimit } = await getCallerDomainPermissions(user.id);
  const { count: currentCount, error: countErr } = await supabase
    .from('domains')
    .select('id', { count: 'exact', head: true })
    .eq('user_id', user.id);
  if (countErr) throw countErr;
  if ((currentCount ?? 0) >= effectiveLimit) {
    throw new DomainLimitReachedError(currentCount ?? effectiveLimit, name, effectiveLimit);
  }

  const insertPayload: { name: string; url: string; enabled: boolean; alert_email?: string | null } = {
    name,
    url: parsed.toString(),
    enabled: false,
  };
  if (normalizedAlertEmail !== null) {
    insertPayload.alert_email = normalizedAlertEmail;
  }

  const { data, error } = await supabase
    .from('domains')
    .insert(insertPayload)
    .select()
    .maybeSingle();

  if (error) {
    if (error.code === '23505') {
      await recordUserMonitoringActivity({
        userId: user.id,
        domainName: name,
        eventType: 'domain_duplicate',
        title: `Duplicate submission skipped — ${name} is already monitored`,
      });
      throw new DuplicateDomainError(name, user.email);
    }
    if (isDomainLimitError(error)) {
      throw new DomainLimitReachedError(effectiveLimit, name, effectiveLimit);
    }
    throw error;
  }
  if (!data) throw new Error('The domain could not be saved. Please try again.');
  if (data.user_id && data.user_id !== user.id) {
    throw new Error('Domain ownership verification failed.');
  }

  const saved = data as Domain;
  await recordUserMonitoringActivity({
    userId: user.id,
    domainId: saved.id,
    domainName: saved.name,
    eventType: 'domain_added',
    title: `Domain added to monitoring: ${saved.name}`,
    details: { url: saved.url },
  });
  return saved;
}

export interface BulkAddResult {
  totalSubmitted: number;
  added: string[];
  addedDomains: Domain[];
  alreadyMonitored: string[];
  batchDuplicates: string[];
  limitSkipped: string[];
  limitReached: boolean;
  failed: Array<{ name: string; error: string }>;
  totalMonitoredAfter: number;
}

export async function addDomainsBulk(rawUrls: string[]): Promise<BulkAddResult> {
  const entries = rawUrls.map((s) => s.trim()).filter(Boolean);
  const result: BulkAddResult = {
    totalSubmitted: entries.length,
    added: [],
    addedDomains: [],
    alreadyMonitored: [],
    batchDuplicates: [],
    limitSkipped: [],
    limitReached: false,
    failed: [],
    totalMonitoredAfter: 0,
  };
  const seen = new Set<string>();

  const { data: { user } } = await supabase.auth.getUser();
  if (!user) {
    throw new Error('Please sign in before adding domains.');
  }

  const { effectiveLimit, canBulkImport } = await getCallerDomainPermissions(user.id);
  if (!canBulkImport) {
    throw new Error('Bulk domain import is disabled for your account. Contact an administrator to request access.');
  }

  const { data: existingRows, error: existingErr } = await supabase
    .from('domains')
    .select('name')
    .eq('user_id', user.id);
  if (existingErr) throw existingErr;

  const existingNames = new Set(
    ((existingRows ?? []) as Array<{ name: string }>).map((r) => r.name.toLowerCase()),
  );
  let activeCount = existingNames.size;

  for (const trimmed of entries) {
    if (/\s/.test(trimmed)) {
      result.failed.push({ name: trimmed, error: 'Enter a valid domain such as example.com.' });
      continue;
    }
    const url = normalizeUrl(trimmed);
    const name = normalizeDomainName(url);
    if (!name || !name.includes('.') || !/^[a-z0-9.-]+$/.test(name)) {
      result.failed.push({ name: trimmed, error: 'Enter a valid domain such as example.com.' });
      continue;
    }
    if (seen.has(name)) {
      result.batchDuplicates.push(name);
      continue;
    }
    seen.add(name);

    if (existingNames.has(name)) {
      result.alreadyMonitored.push(name);
      continue;
    }

    if (activeCount >= effectiveLimit) {
      result.limitReached = true;
      result.limitSkipped.push(name);
      result.failed.push({
        name,
        error: `Skipped — maximum of ${effectiveLimit} monitored domains per user reached.`,
      });
      continue;
    }

    try {
      const inserted = await addDomain(url);
      result.added.push(name);
      result.addedDomains.push(inserted);
      existingNames.add(name);
      activeCount += 1;
    } catch (err) {
      if (err instanceof DuplicateDomainError) {
        existingNames.add(err.domainName);
        result.alreadyMonitored.push(err.domainName);
      } else if (isDomainLimitError(err)) {
        result.limitReached = true;
        result.limitSkipped.push(name);
        activeCount = Math.max(activeCount, effectiveLimit);
        result.failed.push({
          name,
          error: `Skipped — maximum of ${effectiveLimit} monitored domains per user reached.`,
        });
      } else {
        result.failed.push({ name, error: userFacingError(err, 'Could not add this domain.') });
      }
    }
  }

  try {
    const userDomains = await fetchDomains();
    result.totalMonitoredAfter = userDomains.length;
  } catch {
    result.totalMonitoredAfter = activeCount;
  }

  return result;
}

export async function deleteDomains(ids: string[]): Promise<void> {
  const uniqueIds = [...new Set(ids.filter(Boolean))];
  if (uniqueIds.length === 0) return;

  for (const id of uniqueIds) {
    removeCachedDomainIntel(id);
  }

  const { data: { session } } = await supabase.auth.getSession();
  const userId = session?.user?.id ?? null;

  // Delete all associated data for these domains first (handles ON DELETE SET NULL tables cleanly)
  const cleanupTables = [
    'monitoring_incidents',
    'incident_events',
    'email_alerts',
    'domain_intel',
    'checks',
    'cve_findings',
    'brand_abuse_alerts',
  ];
  await Promise.allSettled(
    cleanupTables.map((table) => {
      const q = supabase.from(table).delete().in('domain_id', uniqueIds);
      return userId ? q.eq('user_id', userId) : q;
    }),
  );

  const { error } = await supabase
    .from('domains')
    .delete()
    .in('id', uniqueIds);
  if (error) throw error;
}

export async function deleteDomain(id: string): Promise<void> {
  await deleteDomains([id]);
}

export async function updateDomainAlertEmail(domainId: string, alertEmail: string | null): Promise<Domain> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('Please sign in again to update alert settings.');
  const normalized = normalizeOptionalEmail(alertEmail);
  const { data, error } = await supabase
    .from('domains')
    .update({ alert_email: normalized })
    .eq('id', domainId)
    .eq('user_id', user.id)
    .select()
    .single();
  if (error) throw error;
  return data as Domain;
}

export async function updateDomainMonitorConfig(
  domainId: string,
  params: { health_check_url?: string | null; custom_headers?: Record<string, string> | null },
): Promise<Domain> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('Please sign in again to update monitoring configuration.');

  let normalizedUrl: string | null = params.health_check_url?.trim() || null;
  if (normalizedUrl) {
    if (!/^https?:\/\//i.test(normalizedUrl)) normalizedUrl = `https://${normalizedUrl}`;
    try {
      const parsed = new URL(normalizedUrl);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new Error('Custom health-check URL must use http:// or https://');
      }
      normalizedUrl = parsed.toString();
    } catch {
      throw new Error('Enter a valid custom health-check URL.');
    }
  }

  const sanitizedHeaders: Record<string, string> = {};
  if (params.custom_headers) {
    for (const [k, v] of Object.entries(params.custom_headers)) {
      const key = k.trim();
      const val = String(v ?? '').trim();
      if (key && val) sanitizedHeaders[key] = val;
    }
  }

  const { data, error } = await supabase
    .from('domains')
    .update({
      health_check_url: normalizedUrl,
      custom_headers: Object.keys(sanitizedHeaders).length > 0 ? sanitizedHeaders : null,
    })
    .eq('id', domainId)
    .eq('user_id', user.id)
    .select()
    .single();
  if (error) throw error;
  return data as Domain;
}

export async function toggleDomain(id: string, enabled: boolean): Promise<void> {
  const { data: { user } } = await supabase.auth.getUser();
  const { data: target } = await supabase.from('domains').select('name').eq('id', id).maybeSingle();
  const { error } = await supabase.from('domains').update({ enabled }).eq('id', id);
  if (error) throw error;
  if (user && target?.name) {
    await recordUserMonitoringActivity({
      userId: user.id,
      domainId: id,
      domainName: target.name,
      eventType: enabled ? 'monitoring_resumed' : 'monitoring_paused',
      title: `Monitoring ${enabled ? 'resumed' : 'paused'} for ${target.name}`,
    });
  }
}

export async function fetchDomains(explicitUserId?: string): Promise<Domain[]> {
  const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
  // Prefer explicit user ID from AuthContext/profile, then local session lookup,
  // and finally fall back to getUser() so a transiently unhydrated session never
  // silently returns an empty domain list for an authenticated user.
  let userId = explicitUserId?.trim() || '';
  if (!userId) {
    const { data: { session } } = await supabase.auth.getSession();
    userId = session?.user?.id ?? '';
  }
  if (!userId) {
    const { data: { user }, error: userError } = await supabase.auth.getUser();
    if (userError) throw userError;
    userId = user?.id ?? '';
  }
  if (!userId) return [];
  const { data, error } = await supabase
    .from('domains')
    .select('*')
    .eq('user_id', userId)
    .order('created_at', { ascending: false });
  if (error) throw error;
  if (typeof performance !== 'undefined') {
    const ms = Math.round(performance.now() - t0);
    console.debug(`[DP-035] fetchDomains: ${data?.length ?? 0} domains in ${ms}ms`);
  }
  return (data ?? []) as Domain[];
}

export async function fetchDomainChecks(domainId: string, limit = 50) {
  const { data, error } = await supabase
    .from('checks')
    .select('*')
    .eq('domain_id', domainId)
    .order('checked_at', { ascending: false })
    .limit(limit);
  if (error) throw error;
  return data ?? [];
}

let refreshInFlight: Promise<string | null> | null = null;

async function getValidAccessToken(forceRefresh = false): Promise<string | null> {
  const { data: { session }, error: sessionError } = await supabase.auth.getSession();
  if (sessionError || !session) {
    return null;
  }
  const token = session.access_token ?? null;
  const expiresAtMs = session.expires_at ? session.expires_at * 1000 : null;
  const isExpiringSoon = expiresAtMs !== null && expiresAtMs <= Date.now() + 60_000;

  if (token && !forceRefresh && !isExpiringSoon) {
    return token;
  }

  if (!refreshInFlight) {
    refreshInFlight = (async () => {
      try {
        const { data, error } = await supabase.auth.refreshSession();
        if (error || !data.session?.access_token) return null;
        return data.session.access_token;
      } catch {
        return null;
      } finally {
        refreshInFlight = null;
      }
    })();
  }
  return await refreshInFlight;
}

async function getEdgeFunctionHeaders(requireAuth = false, forceRefresh = false): Promise<Record<string, string>> {
  const token = await getValidAccessToken(forceRefresh);
  if (requireAuth && !token) {
    throw new Error('Please sign in again to perform this action.');
  }
  return {
    Authorization: `Bearer ${token ?? import.meta.env.VITE_SUPABASE_ANON_KEY}`,
    apikey: import.meta.env.VITE_SUPABASE_ANON_KEY,
    'Content-Type': 'application/json',
  };
}

const TRANSIENT_HTTP_STATUSES = new Set([429, 502, 503, 504]);

function isTransientNetworkError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  if (err.name === 'TimeoutError' || err.name === 'AbortError') return true;
  return /network|failed to fetch|load failed|timeout|econnreset/i.test(err.message);
}

async function fetchEdgeWithAuth(
  url: string,
  init: Omit<RequestInit, 'signal'> & { timeoutMs?: number },
  requireAuth = true,
  maxTransientRetries = 2,
): Promise<Response> {
  const { timeoutMs = 45000, ...restInit } = init;
  let forceAuthRefresh = false;

  for (let attempt = 0; attempt <= maxTransientRetries; attempt++) {
    const headers = await getEdgeFunctionHeaders(requireAuth, forceAuthRefresh);
    forceAuthRefresh = false;
    try {
      const response = await fetch(url, {
        ...restInit,
        headers,
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (response.status === 401 && requireAuth && attempt === 0) {
        forceAuthRefresh = true;
        // Force a fresh session and immediately retry once.
        const retryHeaders = await getEdgeFunctionHeaders(true, true);
        const retried = await fetch(url, {
          ...restInit,
          headers: retryHeaders,
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (!TRANSIENT_HTTP_STATUSES.has(retried.status) || attempt === maxTransientRetries) {
          return retried;
        }
        const backoffMs = 900 * Math.pow(2, attempt) + Math.floor(Math.random() * 250);
        await new Promise((r) => setTimeout(r, backoffMs));
        continue;
      }

      if (TRANSIENT_HTTP_STATUSES.has(response.status) && attempt < maxTransientRetries) {
        const retryAfter = response.headers.get('retry-after');
        const waitMs = retryAfter && /^\d+$/.test(retryAfter)
          ? Math.min(Number(retryAfter) * 1000, 4000)
          : 900 * Math.pow(2, attempt) + Math.floor(Math.random() * 250);
        await new Promise((r) => setTimeout(r, waitMs));
        continue;
      }

      return response;
    } catch (err) {
      if (!isTransientNetworkError(err) || attempt === maxTransientRetries) {
        throw err;
      }
      const waitMs = 900 * Math.pow(2, attempt) + Math.floor(Math.random() * 250);
      await new Promise((r) => setTimeout(r, waitMs));
    }
  }

  throw new Error('Request failed after retries.');
}

async function parseEdgeError(response: Response, fallbackPrefix: string): Promise<string> {
  let detail = '';
  try {
    const text = await response.text();
    try {
      const parsed = JSON.parse(text) as { error?: unknown; message?: unknown };
      if (typeof parsed.error === 'string' && parsed.error.trim()) detail = parsed.error.trim();
      else if (typeof parsed.message === 'string' && parsed.message.trim()) detail = parsed.message.trim();
      else detail = text.slice(0, 200);
    } catch {
      detail = text.slice(0, 200);
    }
  } catch {
    // ignore body read error
  }
  if (response.status === 401) return detail || 'Session expired or unauthorized. Please sign in again.';
  if (response.status === 400) return detail || 'Invalid domain name or lookup parameters.';
  if (response.status === 403) return detail || 'Permission denied for this domain.';
  if (response.status === 429) return detail || 'External API or lookup rate limit exceeded (HTTP 429). Click Retry in a moment.';
  if (response.status >= 502) return detail || `Lookup service temporarily unavailable (HTTP ${response.status}). Click Retry.`;
  return detail ? `${fallbackPrefix} (${response.status}): ${detail}` : `${fallbackPrefix} (${response.status})`;
}

export async function runChecks(domainId?: string): Promise<{ checked: number; up: number; down: number }> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/check-domains`;
  const response = await fetchEdgeWithAuth(url, {
    method: 'POST',
    body: JSON.stringify(domainId ? { domain_id: domainId } : {}),
    timeoutMs: 45000,
  }, true, 1);
  if (!response.ok) {
    throw new Error(await parseEdgeError(response, 'Check failed'));
  }
  const json = await response.json();
  if (json && typeof json.checked === 'number') {
    return { checked: json.checked, up: json.up, down: json.down };
  }
  throw new Error('Unexpected response from check function');
}

export interface GuestCheckResult {
  url: string;
  name: string;
  last_status: 'up' | 'down' | 'unknown';
  last_status_code: number | null;
  last_response_time_ms: number | null;
  last_checked_at: string;
  ssl_expires_at?: string | null;
  reputation_badge?: 'CLEAN' | 'MALICIOUS' | 'SUSPICIOUS' | 'UNKNOWN' | null;
  rep_harmless?: number | null;
  rep_malicious?: number | null;
  is_parked?: boolean | null;
  is_for_sale?: boolean | null;
  parked_reason?: string | null;
  parked_checked_at?: string | null;
  transport_availability?: 'REACHABLE' | 'UNREACHABLE' | 'UNKNOWN';
  http_classification?: 'SUCCESS' | 'REDIRECT' | 'CLIENT_ERROR' | 'RATE_LIMITED' | 'SERVER_ERROR' | 'NO_HTTP_RESPONSE';
  http_status_label?: 'UP' | 'REDIRECTED' | 'RESTRICTED' | 'DEGRADED' | 'RATE_LIMITED' | 'SERVER_ERROR' | 'DOWN' | 'SSL_ERROR' | 'UNKNOWN';
  network_status?: 'ONLINE' | 'OFFLINE' | 'UNKNOWN';
  last_error: string | null;
}

export async function runGuestChecks(
  domains: Domain[],
): Promise<{ checked: number; up: number; down: number; results: GuestCheckResult[] }> {
  const limited = domains.slice(0, MAX_GUEST_OR_UNVERIFIED_DOMAINS);
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/check-domains`;
  const response = await fetchEdgeWithAuth(url, {
    method: 'POST',
    body: JSON.stringify({
      guest: true,
      urls: limited.map((d) => d.url || `https://${d.name}`),
    }),
    timeoutMs: 30000,
  }, false, 1);
  if (!response.ok) {
    throw new Error(await parseEdgeError(response, 'Guest check failed'));
  }
  const json = await response.json();
  if (json && Array.isArray(json.results)) {
    return {
      checked: typeof json.checked === 'number' ? json.checked : json.results.length,
      up: typeof json.up === 'number' ? json.up : 0,
      down: typeof json.down === 'number' ? json.down : 0,
      results: json.results as GuestCheckResult[],
    };
  }
  throw new Error('Unexpected response from guest check function');
}

const INTEL_CACHE_TTL_MS = 2 * 60 * 1000;
const INTEL_MISS_CACHE_TTL_MS = 20 * 1000;
const SIGNED_URL_CACHE_TTL_MS = 45 * 60 * 1000;

interface CacheEntry<T> {
  value: T;
  expiresAt: number;
}

const intelMemoryCache = new Map<string, CacheEntry<DomainIntel | null>>();
const inflightIntelFetches = new Map<string, Promise<DomainIntel | null>>();
const signedUrlCache = new Map<string, CacheEntry<string>>();
const inflightSignedUrlFetches = new Map<string, Promise<string | null>>();
const inflightPreviewShots = new Map<string, Promise<DomainIntel['site_preview'] | null>>();
let cachedAuthUserId: string | null = null;
let cacheEpoch = 0;

export function clearDomainIntelCache(): void {
  cacheEpoch++;
  intelMemoryCache.clear();
  inflightIntelFetches.clear();
  signedUrlCache.clear();
  inflightSignedUrlFetches.clear();
  inflightPreviewShots.clear();
}

if (typeof window !== 'undefined') {
  try {
    supabase.auth.onAuthStateChange((event, session) => {
      const nextUserId = session?.user?.id ?? null;
      if (event === 'SIGNED_OUT' || (cachedAuthUserId !== null && cachedAuthUserId !== nextUserId)) {
        clearDomainIntelCache();
      }
      cachedAuthUserId = nextUserId;
    });
  } catch {
    // Ignore listener registration errors in restricted environments
  }
}

export function getCachedDomainIntel(domainId: string): DomainIntel | null | undefined {
  const entry = intelMemoryCache.get(domainId);
  if (!entry) return undefined;
  if (Date.now() > entry.expiresAt) {
    intelMemoryCache.delete(domainId);
    return undefined;
  }
  return entry.value;
}

export function setCachedDomainIntel(domainId: string, intel: DomainIntel | null): void {
  intelMemoryCache.set(domainId, {
    value: intel,
    expiresAt: Date.now() + (intel ? INTEL_CACHE_TTL_MS : INTEL_MISS_CACHE_TTL_MS),
  });
}

export function removeCachedDomainIntel(domainId: string): void {
  intelMemoryCache.delete(domainId);
  inflightIntelFetches.delete(domainId);
}

export function getCachedSignedUrl(path: string): string | null {
  const trimmed = path.trim();
  if (!trimmed) return null;
  const entry = signedUrlCache.get(trimmed);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    signedUrlCache.delete(trimmed);
    return null;
  }
  return entry.value;
}

export async function fetchDomainIntel(
  domainId: string,
  options: { skipCache?: boolean } = {},
): Promise<DomainIntel | null> {
  if (!options.skipCache) {
    const cached = getCachedDomainIntel(domainId);
    if (cached !== undefined) return cached;
  }

  const inflight = inflightIntelFetches.get(domainId);
  if (inflight) return inflight;

  const epoch = cacheEpoch;
  const task = (async () => {
    const { data, error } = await supabase
      .from('domain_intel')
      .select('*')
      .eq('domain_id', domainId)
      .maybeSingle();
    if (error) throw error;
    const result = (data as DomainIntel | null) ?? null;
    if (epoch === cacheEpoch) setCachedDomainIntel(domainId, result);
    return result;
  })();

  inflightIntelFetches.set(domainId, task);
  try {
    return await task;
  } finally {
    if (inflightIntelFetches.get(domainId) === task) {
      inflightIntelFetches.delete(domainId);
    }
  }
}

export async function fetchDomainIntelBatch(
  domainIds: string[],
  options: { skipCache?: boolean } = {},
): Promise<Map<string, DomainIntel | null>> {
  const uniqueIds = [...new Set(domainIds.filter(Boolean))];
  const result = new Map<string, DomainIntel | null>();
  if (uniqueIds.length === 0) return result;

  const idsToFetch: string[] = [];
  const waitingPromises: Array<Promise<void>> = [];

  for (const id of uniqueIds) {
    if (!options.skipCache) {
      const cached = getCachedDomainIntel(id);
      if (cached !== undefined) {
        result.set(id, cached);
        continue;
      }
    }
    const inflight = inflightIntelFetches.get(id);
    if (inflight) {
      waitingPromises.push(
        inflight.then((row) => {
          result.set(id, row);
        }),
      );
      continue;
    }
    idsToFetch.push(id);
  }

  if (idsToFetch.length > 0) {
    const epoch = cacheEpoch;
    const batchPromise = (async () => {
      const { data, error } = await supabase
        .from('domain_intel')
        .select('*')
        .in('domain_id', idsToFetch);
      if (error) throw error;
      const byDomain = new Map<string, DomainIntel>();
      for (const row of (data ?? []) as DomainIntel[]) {
        byDomain.set(row.domain_id, row);
      }
      if (epoch === cacheEpoch) {
        for (const id of idsToFetch) {
          const intel = byDomain.get(id) ?? null;
          setCachedDomainIntel(id, intel);
        }
      }
      return byDomain;
    })();

    for (const id of idsToFetch) {
      const perIdPromise = batchPromise.then((map) => map.get(id) ?? null);
      inflightIntelFetches.set(id, perIdPromise);
      perIdPromise
        .finally(() => {
          if (inflightIntelFetches.get(id) === perIdPromise) {
            inflightIntelFetches.delete(id);
          }
        })
        .catch(() => { /* surfaced via batchPromise */ });
    }

    const fetchedMap = await batchPromise;
    for (const id of idsToFetch) {
      result.set(id, fetchedMap.get(id) ?? null);
    }
  }

  if (waitingPromises.length > 0) {
    await Promise.allSettled(waitingPromises);
  }

  return result;
}

const inflightIntelLookups = new Map<string, Promise<DomainIntel>>();
const MAX_CONCURRENT_LOOKUPS = 5;
let activeLookups = 0;
const pendingLookupQueue: Array<() => void> = [];

function scheduleQueuedLookup<T>(fn: () => Promise<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const start = () => {
      activeLookups++;
      fn()
        .then(resolve, reject)
        .finally(() => {
          activeLookups--;
          const next = pendingLookupQueue.shift();
          if (next) next();
        });
    };
    if (activeLookups < MAX_CONCURRENT_LOOKUPS) {
      start();
    } else {
      pendingLookupQueue.push(start);
    }
  });
}

export async function lookupDomainIntel(
  domain: Domain,
  options: { force?: boolean; includeScreenshot?: boolean } = {},
): Promise<DomainIntel> {
  const key = `${domain.id}:${options.force ? 'force' : 'normal'}:${options.includeScreenshot ? 'shot' : 'fast'}`;
  const existing = inflightIntelLookups.get(key);
  if (existing) return existing;

  const epoch = cacheEpoch;
  const task = scheduleQueuedLookup(async () => {
    const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/domain-lookup`;
    let response: Response;
    try {
      response = await fetchEdgeWithAuth(url, {
        method: 'POST',
        body: JSON.stringify({
          domain_id: domain.id,
          domain_name: domain.name,
          domain_url: domain.url,
          force: options.force === true,
          include_screenshot: options.includeScreenshot === true,
        }),
        timeoutMs: 30000,
      }, true, 1);
    } catch (err) {
      if (err instanceof Error && err.name === 'TimeoutError') {
        throw new Error('External intelligence lookup timed out. Click Retry.');
      }
      throw new Error(err instanceof Error ? err.message : 'Network error during intelligence lookup.');
    }

    if (!response.ok) {
      throw new Error(await parseEdgeError(response, 'Lookup failed'));
    }
    const json = await response.json();
    if (json?.error && !json?.whois && !json?.reputation) {
      throw new Error(String(json.error));
    }
    const intel = {
      ...json,
      id: json.id ?? domain.id,
      domain_id: json.domain_id ?? domain.id,
      domain_name: json.domain_name ?? domain.name,
      updated_at: json.updated_at ?? new Date().toISOString(),
    } as DomainIntel;
    if (epoch === cacheEpoch) setCachedDomainIntel(domain.id, intel);
    return intel;
  });

  inflightIntelLookups.set(key, task);
  try {
    return await task;
  } finally {
    inflightIntelLookups.delete(key);
  }
}

export async function captureSitePreviewScreenshot(
  domain: Domain,
): Promise<DomainIntel['site_preview'] | null> {
  const existing = inflightPreviewShots.get(domain.id);
  if (existing) return existing;

  const epoch = cacheEpoch;
  const task = (async () => {
    const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/domain-lookup`;
    const response = await fetchEdgeWithAuth(url, {
      method: 'POST',
      body: JSON.stringify({
        domain_id: domain.id,
        domain_name: domain.name,
        domain_url: domain.url,
        screenshot_only: true,
      }),
      timeoutMs: 45000,
    }, true, 0);

    if (!response.ok) {
      throw new Error(await parseEdgeError(response, 'Screenshot capture failed'));
    }
    const json = await response.json() as { site_preview?: DomainIntel['site_preview'] };
    const updatedPreview = json.site_preview ?? null;
    if (updatedPreview && epoch === cacheEpoch) {
      const cached = getCachedDomainIntel(domain.id);
      if (cached) {
        setCachedDomainIntel(domain.id, { ...cached, site_preview: updatedPreview });
      }
    }
    return updatedPreview;
  })();

  inflightPreviewShots.set(domain.id, task);
  try {
    return await task;
  } finally {
    inflightPreviewShots.delete(domain.id);
  }
}

export interface BulkLookupCallbacks {
  onSuccess?: (domain: Domain, intel: DomainIntel) => void;
  onError?: (domain: Domain, error: string) => void;
}

export async function runBulkDomainLookups(
  domains: Domain[],
  callbacks?: BulkLookupCallbacks,
): Promise<{ completed: number; failed: number }> {
  let completed = 0;
  let failed = 0;

  await Promise.allSettled(
    domains.map(async (domain) => {
      try {
        const intel = await lookupDomainIntel(domain);
        completed++;
        callbacks?.onSuccess?.(domain, intel);
      } catch (err) {
        failed++;
        const message = err instanceof Error ? err.message : 'Intelligence scan failed';
        callbacks?.onError?.(domain, message);
      }
    }),
  );

  return { completed, failed };
}

// ---------- Support tickets ----------

export interface NewTicketInput {
  subject: string;
  category: string;
  priority: TicketPriority;
  description: string;
  attachment_url?: string | null;
}

export async function fetchTickets(): Promise<SupportTicket[]> {
  const { data, error } = await supabase
    .from('support_tickets')
    .select('*')
    .order('created_at', { ascending: false });
  if (error) throw error;
  return (data ?? []) as SupportTicket[];
}

export async function createTicket(input: NewTicketInput): Promise<SupportTicket> {
  const { data, error } = await supabase
    .from('support_tickets')
    .insert({
      subject: input.subject.trim(),
      category: input.category,
      priority: input.priority,
      description: input.description.trim(),
      attachment_url: input.attachment_url?.trim() || null,
    })
    .select()
    .single();
  if (error) throw error;
  const ticket = data as SupportTicket;
  // Best-effort email notification — ticket creation must not fail on mail error
  try {
    await fetch(`${import.meta.env.VITE_SUPABASE_URL}/functions/v1/notify`, {
      method: 'POST',
      headers: await getEdgeFunctionHeaders(false),
      body: JSON.stringify({ kind: 'ticket_created', ticket_id: ticket.id }),
    });
  } catch { /* notification is best-effort */ }
  return ticket;
}

export async function fetchTicketMessages(ticketId: string): Promise<TicketMessage[]> {
  const { data, error } = await supabase
    .from('ticket_messages')
    .select('*')
    .eq('ticket_id', ticketId)
    .order('created_at', { ascending: true });
  if (error) throw error;
  return (data ?? []) as TicketMessage[];
}

export async function addTicketMessage(ticketId: string, body: string, isAdmin = false): Promise<TicketMessage> {
  const { data, error } = await supabase
    .from('ticket_messages')
    .insert({ ticket_id: ticketId, body, is_admin: isAdmin })
    .select()
    .single();
  if (error) throw error;
  return data as TicketMessage;
}

export async function updateTicketStatus(ticketId: string, status: TicketStatus, adminResponse?: string): Promise<void> {
  const { error } = await supabase
    .from('support_tickets')
    .update({ status, admin_response: adminResponse ?? null, updated_at: new Date().toISOString() })
    .eq('id', ticketId);
  if (error) throw error;
}

// ---------- Email alerts, monitoring incidents & screenshot evidence ----------

export async function fetchEmailAlerts(allUsers = false): Promise<EmailAlert[]> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return [];
  let q = supabase
    .from('email_alerts')
    .select('*')
    .order('created_at', { ascending: false })
    .limit(300);
  if (!allUsers) {
    q = q.eq('user_id', user.id);
  }
  const { data, error } = await q;
  if (error) throw error;
  return (data ?? []) as EmailAlert[];
}

function isMissingSchemaError(err: unknown): boolean {
  const value = err as { code?: unknown; message?: unknown } | null;
  const code = typeof value?.code === 'string' ? value.code : '';
  const msg = typeof value?.message === 'string' ? value.message.toLowerCase() : '';
  return code === '42703' || code === '42P01' || code === 'PGRST204' || code === 'PGRST205' || msg.includes('does not exist') || msg.includes('schema cache');
}

export async function fetchMonitoringIncidents(allUsers = false): Promise<MonitoringIncident[]> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return [];
  const incidents: MonitoringIncident[] = [];
  for (let page = 0; ; page++) {
    let q = supabase
      .from('monitoring_incidents')
      .select('*')
      .order('detected_at', { ascending: false })
      .range(page * 1000, page * 1000 + 999);
    if (!allUsers) q = q.eq('user_id', user.id);
    const { data, error } = await q;
    if (error) {
      if (isMissingSchemaError(error)) return [];
      throw error;
    }
    incidents.push(...((data ?? []) as MonitoringIncident[]));
    if (!data || data.length < 1000) break;
  }
  return incidents;
}

export async function fetchIncidentEvents(incidentId?: string, allUsers = false): Promise<IncidentEvent[]> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return [];
  let q = supabase
    .from('incident_events')
    .select('*')
    .order('created_at', { ascending: incidentId ? true : false })
    .limit(incidentId ? 100 : 300);
  if (!allUsers) {
    q = q.eq('user_id', user.id);
  }
  if (incidentId) {
    q = q.eq('incident_id', incidentId);
  }
  const { data, error } = await q;
  if (error) {
    if (isMissingSchemaError(error)) return [];
    throw error;
  }
  return (data ?? []) as IncidentEvent[];
}

export async function getIncidentScreenshotSignedUrl(path: string): Promise<string | null> {
  const trimmed = path.trim();
  if (!trimmed) return null;
  const cached = getCachedSignedUrl(trimmed);
  if (cached) return cached;

  const inflight = inflightSignedUrlFetches.get(trimmed);
  if (inflight) return inflight;

  const epoch = cacheEpoch;
  const task = (async () => {
    const { data, error } = await supabase.storage
      .from('incident-screenshots')
      .createSignedUrl(trimmed, 3600);
    if (error || !data?.signedUrl) return null;
    if (epoch === cacheEpoch) {
      signedUrlCache.set(trimmed, {
        value: data.signedUrl,
        expiresAt: Date.now() + SIGNED_URL_CACHE_TTL_MS,
      });
    }
    return data.signedUrl;
  })();

  inflightSignedUrlFetches.set(trimmed, task);
  try {
    return await task;
  } finally {
    if (inflightSignedUrlFetches.get(trimmed) === task) {
      inflightSignedUrlFetches.delete(trimmed);
    }
  }
}

export async function getIncidentScreenshotSignedUrlsBatch(
  paths: string[],
): Promise<Map<string, string | null>> {
  const uniquePaths = [...new Set(paths.map((p) => p.trim()).filter(Boolean))];
  const result = new Map<string, string | null>();
  if (uniquePaths.length === 0) return result;

  const toFetch: string[] = [];
  const waiting: Array<Promise<void>> = [];

  for (const p of uniquePaths) {
    const cached = getCachedSignedUrl(p);
    if (cached) {
      result.set(p, cached);
      continue;
    }
    const inflight = inflightSignedUrlFetches.get(p);
    if (inflight) {
      waiting.push(inflight.then((u) => { result.set(p, u); }));
      continue;
    }
    toFetch.push(p);
  }

  if (toFetch.length > 0) {
    const epoch = cacheEpoch;
    const batchPromise = (async () => {
      const { data, error } = await supabase.storage
        .from('incident-screenshots')
        .createSignedUrls(toFetch, 3600);
      const urlMap = new Map<string, string | null>();
      if (error || !Array.isArray(data)) return urlMap;
      const expiresAt = Date.now() + SIGNED_URL_CACHE_TTL_MS;
      for (const item of data) {
        const key = typeof item.path === 'string' ? item.path.trim() : '';
        const signed = typeof item.signedUrl === 'string' ? item.signedUrl : null;
        if (key && signed) {
          if (epoch === cacheEpoch) {
            signedUrlCache.set(key, { value: signed, expiresAt });
          }
          urlMap.set(key, signed);
        }
      }
      return urlMap;
    })();

    for (const p of toFetch) {
      const perPath = batchPromise.then((map) => map.get(p) ?? null);
      inflightSignedUrlFetches.set(p, perPath);
      perPath
        .finally(() => {
          if (inflightSignedUrlFetches.get(p) === perPath) {
            inflightSignedUrlFetches.delete(p);
          }
        })
        .catch(() => { /* ignore */ });
    }

    const fetched = await batchPromise;
    for (const p of toFetch) {
      result.set(p, fetched.get(p) ?? null);
    }
  }

  if (waiting.length > 0) {
    await Promise.allSettled(waiting);
  }

  return result;
}

// ---------- Profiles / membership (admin) ----------

export async function fetchProfiles(): Promise<Profile[]> {
  const { data, error } = await supabase
    .from('profiles')
    .select('*')
    .order('created_at', { ascending: true });
  if (error) throw error;
  return (data ?? []) as Profile[];
}

export async function setMembership(profileId: string, status: MembershipStatus, paidUntil: string | null): Promise<void> {
  // Admin-only privileged mutation via security-definer RPC
  const { error } = await supabase.rpc('set_membership', {
    p_profile_id: profileId,
    p_status: status,
    p_paid_until: paidUntil,
  });
  if (error) throw error;
}

export interface DeleteUserResult {
  deleted: boolean;
  user_id: string;
  email: string;
  deleted_domains_count?: number;
  screenshots_removed?: number;
}

export async function adminDeleteUser(targetUserId: string): Promise<DeleteUserResult> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/admin-delete-user`;
  const response = await fetchEdgeWithAuth(
    url,
    {
      method: 'POST',
      body: JSON.stringify({ target_user_id: targetUserId }),
      timeoutMs: 30000,
    },
    true,
    0,
  );
  const json = await response.json().catch(() => ({})) as { error?: string } & Partial<DeleteUserResult>;
  if (!response.ok || !json.deleted) {
    throw new Error(json.error || `Failed to delete user (HTTP ${response.status})`);
  }
  return json as DeleteUserResult;
}

export interface SendVerificationLinksResult {
  ok: boolean;
  sent_count: number;
  skipped_count: number;
  failed_count: number;
  results: Array<{
    user_id: string;
    email: string | null;
    status: 'sent' | 'skipped' | 'failed';
    message: string;
  }>;
  error?: string;
}

export async function adminSendVerificationLinks(
  targetUserIds: string[],
  options?: { requireReverifyFree?: boolean },
): Promise<SendVerificationLinksResult> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/admin-send-verification`;
  const response = await fetchEdgeWithAuth(
    url,
    {
      method: 'POST',
      body: JSON.stringify({
        target_user_ids: targetUserIds,
        require_reverify_free: options?.requireReverifyFree !== false,
      }),
      timeoutMs: 30000,
    },
    true,
    0,
  );
  const json = await response.json().catch(() => ({})) as Partial<SendVerificationLinksResult>;
  if (!response.ok || !json.ok) {
    throw new Error(json.error || `Failed to send verification link(s) (HTTP ${response.status})`);
  }
  return {
    ok: true,
    sent_count: json.sent_count ?? 0,
    skipped_count: json.skipped_count ?? 0,
    failed_count: json.failed_count ?? 0,
    results: Array.isArray(json.results) ? json.results : [],
  };
}

export async function verifyEmailLink(token: string): Promise<{
  ok: boolean;
  email?: string;
  email_verified?: boolean;
  message?: string;
  error?: string;
}> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/auth-otp`;
  const apikey = import.meta.env.VITE_SUPABASE_ANON_KEY as string;
  const response = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      apikey,
    },
    body: JSON.stringify({ action: 'VERIFY_LINK', token }),
  });
  const json = await response.json().catch(() => ({})) as {
    ok?: boolean;
    email?: string;
    email_verified?: boolean;
    message?: string;
    error?: string;
  };
  if (!response.ok || !json.ok) {
    return {
      ok: false,
      error: json.error || `Verification link failed (HTTP ${response.status}).`,
    };
  }
  return {
    ok: true,
    email: json.email,
    email_verified: json.email_verified,
    message: json.message,
  };
}

export async function fetchAdminAuditLogs(limit = 50): Promise<AdminAuditLog[]> {
  const { data, error } = await supabase
    .from('admin_audit_logs')
    .select('*')
    .order('created_at', { ascending: false })
    .limit(limit);
  if (error) {
    if (isMissingSchemaError(error)) return [];
    throw error;
  }
  return (data ?? []) as AdminAuditLog[];
}

export async function fetchDomainTransitions(allUsers = false): Promise<DomainStatusTransition[]> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return [];
  let q = supabase
    .from('domain_status_transitions')
    .select('*')
    .order('transitioned_at', { ascending: false })
    .limit(200);
  if (!allUsers) {
    q = q.eq('user_id', user.id);
  }
  const { data, error } = await q;
  if (error) {
    if (isMissingSchemaError(error)) return [];
    throw error;
  }
  return (data ?? []) as DomainStatusTransition[];
}

export interface ScreenshotTestCaptureResult {
  captured: boolean;
  provider: 'playwright' | 'screenshotone' | 'none';
  status: string;
  format: 'png' | 'jpeg';
  full_page: boolean;
  url: string;
  duration_ms: number;
  size_bytes: number | null;
  image_data_url: string | null;
  error: string | null;
}

export interface ScreenshotConfigStatusResponse {
  ok: boolean;
  provider: string;
  provider_website: string;
  docs_url: string;
  env_var_name: string;
  is_configured: boolean;
  browser_available?: boolean | null;
  fallback_provider: string;
  fallback_env_var: string;
  fallback_configured: boolean;
  fallback_has_secret_key?: boolean;
  fallback_enabled?: boolean;
  fallback_healthy?: boolean | null;
  fallback_error?: string | null;
  test_status?: 'valid' | 'invalid' | 'missing' | 'error';
  test_error?: string | null;
  config: ScreenshotProviderConfig | null;
  capture_stats: {
    total_incidents: number;
    captured_count: number;
    failed_count: number;
    last_30d_captured: number;
    playwright_captured_count?: number;
    screenshotone_captured_count?: number;
    avg_capture_duration_ms?: number | null;
    storage_bytes_used?: number | null;
  };
  test_capture?: ScreenshotTestCaptureResult;
}

async function callAdminScreenshotConfig(payload: Record<string, unknown>): Promise<ScreenshotConfigStatusResponse> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/admin-screenshot-config`;
  const response = await fetchEdgeWithAuth(
    url,
    {
      method: 'POST',
      body: JSON.stringify(payload),
      timeoutMs: 35000,
    },
    true,
    0,
  );
  const json = await response.json().catch(() => ({})) as { error?: string } & Partial<ScreenshotConfigStatusResponse>;
  if (!response.ok) {
    throw new Error(json.error || `Request failed (HTTP ${response.status})`);
  }
  return json as ScreenshotConfigStatusResponse;
}

export function fetchScreenshotConfigStatus(): Promise<ScreenshotConfigStatusResponse> {
  return callAdminScreenshotConfig({ mode: 'status' });
}

export function testScreenshotProviderConnection(): Promise<ScreenshotConfigStatusResponse> {
  return callAdminScreenshotConfig({ mode: 'test_connection' });
}

export function captureTestScreenshot(params: {
  url: string;
  format: 'png' | 'jpeg';
  fullPage: boolean;
}): Promise<ScreenshotConfigStatusResponse> {
  return callAdminScreenshotConfig({
    mode: 'capture_test',
    url: params.url,
    format: params.format,
    full_page: params.fullPage,
  });
}

export function setScreenshotFallbackEnabled(enabled: boolean): Promise<ScreenshotConfigStatusResponse> {
  return callAdminScreenshotConfig({
    mode: 'set_fallback_enabled',
    fallback_enabled: enabled,
  });
}

export interface ApiVoidConfigStatusResponse {
  ok: boolean;
  provider: string;
  provider_website: string;
  docs_url: string;
  env_var_name: string;
  is_configured: boolean;
  connection_status?: 'connected' | 'failed' | 'untested' | 'missing';
  account_auth_status?: 'valid' | 'invalid' | 'unknown' | 'missing';
  parked_api_status?:
    | 'available'
    | 'permission_denied'
    | 'insufficient_credits'
    | 'ip_restricted'
    | 'error'
    | 'unknown'
    | 'missing';
  plan_name?: string | null;
  available_credits?: number | null;
  credits_used?: number | null;
  last_http_status?: number | null;
  last_tested_at?: string | null;
  last_success_at?: string | null;
  last_error?: string | null;
  last_error_details?: Record<string, unknown> | null;
  parked_sample?: {
    host?: string | null;
    parked_domain?: boolean | null;
    a_records_found?: boolean | null;
    ns_records_found?: boolean | null;
    mx_records_found?: boolean | null;
    txt_records_found?: boolean | null;
    elapsed_ms?: number | null;
  } | null;
  config: ApiVoidProviderConfig | null;
}

async function callAdminApiVoidConfig(
  mode: 'status' | 'test_auth' | 'test_parked' | 'test_connection',
  testHost?: string,
): Promise<ApiVoidConfigStatusResponse> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/admin-apivoid-config`;
  const response = await fetchEdgeWithAuth(
    url,
    {
      method: 'POST',
      body: JSON.stringify({ mode, ...(testHost ? { test_host: testHost } : {}) }),
      timeoutMs: 25000,
    },
    true,
    0,
  );
  const json = await response.json().catch(() => ({})) as { error?: string } & Partial<ApiVoidConfigStatusResponse>;
  if (!response.ok) {
    throw new Error(json.error || `Request failed (HTTP ${response.status})`);
  }
  return json as ApiVoidConfigStatusResponse;
}

export function fetchApiVoidConfigStatus(): Promise<ApiVoidConfigStatusResponse> {
  return callAdminApiVoidConfig('status');
}

export function testApiVoidAuth(): Promise<ApiVoidConfigStatusResponse> {
  return callAdminApiVoidConfig('test_auth');
}

export function testApiVoidParkedDomain(testHost?: string): Promise<ApiVoidConfigStatusResponse> {
  return callAdminApiVoidConfig('test_parked', testHost);
}

export function testApiVoidProviderConnection(testHost?: string): Promise<ApiVoidConfigStatusResponse> {
  return callAdminApiVoidConfig('test_connection', testHost);
}

// ---------- Founder profile (About page) ----------

export async function fetchFounderProfile(): Promise<FounderProfile | null> {
  const { data, error } = await supabase
    .from('founder_profile')
    .select('*')
    .eq('id', 1)
    .maybeSingle();
  if (error) throw error;
  return (data as FounderProfile | null) ?? null;
}

export async function updateFounderProfile(patch: Partial<Pick<FounderProfile, 'full_name' | 'title' | 'bio' | 'photo_url' | 'skills' | 'focus_areas' | 'email'>>): Promise<void> {
  const { error } = await supabase
    .from('founder_profile')
    .update({ ...patch, updated_at: new Date().toISOString() })
    .eq('id', 1);
  if (error) throw error;
}

// ---------- AI support chatbot ----------

export async function sendChatMessage(messages: Array<{ role: 'user' | 'assistant'; content: string }>): Promise<{ reply: string; source: 'ai' | 'rules' }> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/ai-chat`;
  const response = await fetch(url, {
    method: 'POST',
    headers: await getEdgeFunctionHeaders(false),
    body: JSON.stringify({ messages }),
    signal: AbortSignal.timeout(30000),
  });
  if (!response.ok) {
    throw new Error(await parseEdgeError(response, 'Chat failed'));
  }
  const json = await response.json();
  if (!json?.reply) throw new Error('Chat returned no reply');
  return { reply: json.reply, source: json.source === 'ai' ? 'ai' : 'rules' };
}

export async function fetchBrandAbuseAlerts(domainId: string): Promise<BrandAbuseAlert[]> {
  const { data, error } = await supabase
    .from('brand_abuse_alerts')
    .select('*')
    .eq('domain_id', domainId)
    .order('detected_at', { ascending: false });
  if (error) throw error;
  return (data ?? []) as BrandAbuseAlert[];
}

export interface AlertSettings {
  alertEmail: string | null;
  accountEmail: string | null;
  enabled: boolean;
}

export async function getAlertSettings(): Promise<AlertSettings> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return { alertEmail: null, accountEmail: null, enabled: true };
  const { data, error } = await supabase
    .from('profiles')
    .select('alert_email, email, email_alerts_enabled')
    .eq('id', user.id)
    .maybeSingle();
  if (error) {
    if (isMissingSchemaError(error)) {
      const { data: legacyData, error: legacyErr } = await supabase
        .from('profiles')
        .select('alert_email, email')
        .eq('id', user.id)
        .maybeSingle();
      if (legacyErr) throw legacyErr;
      const legacy = legacyData as { alert_email?: string | null; email?: string | null } | null;
      return {
        alertEmail: legacy?.alert_email ?? null,
        accountEmail: legacy?.email ?? user.email ?? null,
        enabled: true,
      };
    }
    throw error;
  }
  const row = data as { alert_email?: string | null; email?: string | null; email_alerts_enabled?: boolean | null } | null;
  return {
    alertEmail: row?.alert_email ?? null,
    accountEmail: row?.email ?? user.email ?? null,
    enabled: row?.email_alerts_enabled !== false,
  };
}

export async function saveAlertSettings(params: { alertEmail: string | null; enabled: boolean }): Promise<void> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('Please sign in again to save alert settings.');
  const normalized = normalizeOptionalEmail(params.alertEmail);
  const { error } = await supabase
    .from('profiles')
    .update({
      alert_email: normalized,
      email_alerts_enabled: params.enabled,
      updated_at: new Date().toISOString(),
    })
    .eq('id', user.id);
  if (error) {
    if (isMissingSchemaError(error)) {
      const { error: legacyErr } = await supabase
        .from('profiles')
        .update({
          alert_email: normalized,
          updated_at: new Date().toISOString(),
        })
        .eq('id', user.id);
      if (legacyErr) throw legacyErr;
      if (!params.enabled) {
        throw new Error('Recipient saved, but toggling email notifications requires pushing the latest database migration.');
      }
      return;
    }
    throw error;
  }
}

export async function getAlertEmail(): Promise<string | null> {
  const settings = await getAlertSettings();
  return settings.alertEmail;
}

export async function setAlertEmail(email: string | null): Promise<void> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('Please sign in again to save alert settings.');
  const normalized = normalizeOptionalEmail(email);
  const { error } = await supabase
    .from('profiles')
    .update({ alert_email: normalized, updated_at: new Date().toISOString() })
    .eq('id', user.id);
  if (error) throw error;
}

export interface ResendConfigDiagnostic {
  provider: 'resend';
  fully_configured?: boolean;
  configuration_status?: 'ready' | 'domain_unverified' | 'missing_sender_config' | 'missing_api_key' | 'webhook_missing';
  api_key_configured: boolean;
  webhook_secret_configured: boolean;
  from_email: string | null;
  sender_email?: string | null;
  using_default_onboarding: boolean;
  sender_domain: string | null;
  domain_verified: boolean;
  domain_status: string;
  domains: Array<{ name: string; status: string; region?: string }>;
  diagnostic_error: string | null;
  webhook_url: string;
  last_accepted_at?: string | null;
  last_delivered_at?: string | null;
  last_failed_at?: string | null;
  last_error?: string | null;
  db_config?: EmailProviderConfig | null;
}

export async function fetchResendConfigStatus(): Promise<ResendConfigDiagnostic> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/email-test`;
  const [edgeRes, dbRes] = await Promise.all([
    fetchEdgeWithAuth(url, {
      method: 'POST',
      body: JSON.stringify({ mode: 'config_status' }),
      timeoutMs: 15000,
    }, true, 0),
    supabase.from('email_provider_config').select('*').eq('id', 1).maybeSingle(),
  ]);
  if (!edgeRes.ok) {
    throw new Error(await parseEdgeError(edgeRes, 'Failed to inspect email provider configuration'));
  }
  const json = await edgeRes.json() as ResendConfigDiagnostic;
  const dbCfg = (dbRes.data as EmailProviderConfig | null) ?? null;
  return {
    ...json,
    from_email: json.from_email ?? json.sender_email ?? dbCfg?.from_email ?? null,
    last_accepted_at: json.last_accepted_at ?? dbCfg?.last_accepted_at ?? null,
    last_delivered_at: json.last_delivered_at ?? dbCfg?.last_delivered_at ?? null,
    last_failed_at: json.last_failed_at ?? dbCfg?.last_failed_at ?? null,
    last_error: json.last_error ?? dbCfg?.last_error ?? null,
    db_config: dbCfg,
  };
}

export interface EmailTestResult {
  sent: boolean;
  delivery_status?: string;
  provider_message_id?: string | null;
  sender_email?: string | null;
  recipient?: string;
  domain_verified?: boolean;
  domain_status?: string;
  provider_response?: Record<string, unknown> | null;
  error: string | null;
}

export async function sendTestAlertEmail(options?: { email?: string | null; domainId?: string }): Promise<EmailTestResult> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/email-test`;
  const response = await fetchEdgeWithAuth(url, {
    method: 'POST',
    body: JSON.stringify({
      ...(options?.email ? { email: options.email } : {}),
      ...(options?.domainId ? { domain_id: options.domainId } : {}),
    }),
    timeoutMs: 20000,
  }, true, 1);
  if (!response.ok) {
    throw new Error(await parseEdgeError(response, 'Email test failed'));
  }
  const json = await response.json();
  return {
    sent: !!json.sent,
    delivery_status: json.delivery_status,
    provider_message_id: json.provider_message_id ?? null,
    sender_email: json.sender_email ?? null,
    recipient: json.recipient,
    domain_verified: json.domain_verified,
    domain_status: json.domain_status,
    provider_response: json.provider_response ?? null,
    error: json.error ?? null,
  };
}

export interface RetryEmailResult {
  ok: boolean;
  delivery_status: string;
  provider_message_id?: string | null;
  recipient?: string | null;
  error: string | null;
}

export async function retryEmailAlert(alertId: string, mode: 'retry' | 'sync_status' = 'retry'): Promise<RetryEmailResult> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/retry-email-alert`;
  const response = await fetchEdgeWithAuth(url, {
    method: 'POST',
    body: JSON.stringify({ alert_id: alertId, mode }),
    timeoutMs: 20000,
  }, true, 0);
  const json = await response.json().catch(() => ({})) as Partial<RetryEmailResult>;
  if (!response.ok && !json.delivery_status) {
    throw new Error(json.error || `Request failed (HTTP ${response.status})`);
  }
  return {
    ok: !!json.ok,
    delivery_status: json.delivery_status ?? 'failed',
    provider_message_id: json.provider_message_id ?? null,
    recipient: json.recipient ?? null,
    error: json.error ?? null,
  };
}

export interface CaptureIncidentScreenshotResult {
  ok: boolean;
  screenshot_status: MonitoringIncident['screenshot_status'];
  screenshot_provider: string | null;
  screenshot_path: string | null;
  signed_url: string | null;
  incident: MonitoringIncident | null;
  error: string | null;
}

export async function captureIncidentScreenshotNow(
  incidentIdOrOpts: string | { incidentId?: string; domainId?: string; target?: 'outage' | 'recovery' },
): Promise<CaptureIncidentScreenshotResult> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/retry-email-alert`;
  const payload =
    typeof incidentIdOrOpts === 'string'
      ? { incident_id: incidentIdOrOpts, mode: 'capture_screenshot' }
      : {
          ...(incidentIdOrOpts.incidentId ? { incident_id: incidentIdOrOpts.incidentId } : {}),
          ...(incidentIdOrOpts.domainId ? { domain_id: incidentIdOrOpts.domainId } : {}),
          ...(incidentIdOrOpts.target ? { target: incidentIdOrOpts.target } : {}),
          mode: 'capture_screenshot',
        };
  const response = await fetchEdgeWithAuth(url, {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: 30000,
  }, true, 0);
  const json = await response.json().catch(() => ({})) as Partial<CaptureIncidentScreenshotResult>;
  if (!response.ok && !json.screenshot_status) {
    throw new Error(json.error || `Screenshot capture failed (HTTP ${response.status})`);
  }
  return {
    ok: !!json.ok,
    screenshot_status: json.screenshot_status ?? 'failed',
    screenshot_provider: json.screenshot_provider ?? null,
    screenshot_path: json.screenshot_path ?? null,
    signed_url: json.signed_url ?? null,
    incident: json.incident ?? null,
    error: json.error ?? null,
  };
}

export interface CveScanResult {
  ok: boolean;
  run_id?: string | null;
  found: number;
  retrieved: number;
  new_count: number;
  updated_count: number;
  unchanged_count: number;
  searched: string[];
  detected_technologies?: Array<{ name: string; version: string | null; query: string; source: string; tier: string }>;
  sources_queried?: Array<{ name: string; status: string; queries?: string[]; error?: string | null }>;
  api_errors?: string[];
  scanned_at?: string;
  duration_ms?: number;
}

export async function scanCves(domain: Domain): Promise<CveScanResult> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/cve-scan`;
  const response = await fetchEdgeWithAuth(url, {
    method: 'POST',
    body: JSON.stringify({ domain_id: domain.id, domain_name: domain.name }),
    timeoutMs: 45000,
  }, true, 1);
  const json = await response.json().catch(() => ({})) as Partial<CveScanResult> & { error?: string };
  if (!response.ok || json.ok === false) {
    throw new Error(json.error || `CVE scan failed (HTTP ${response.status})`);
  }
  if (json.error) throw new Error(json.error);
  return {
    ok: true,
    run_id: json.run_id ?? null,
    found: typeof json.found === 'number' ? json.found : 0,
    retrieved: typeof json.retrieved === 'number' ? json.retrieved : (typeof json.found === 'number' ? json.found : 0),
    new_count: typeof json.new_count === 'number' ? json.new_count : 0,
    updated_count: typeof json.updated_count === 'number' ? json.updated_count : 0,
    unchanged_count: typeof json.unchanged_count === 'number' ? json.unchanged_count : 0,
    searched: Array.isArray(json.searched) ? json.searched : [],
    detected_technologies: Array.isArray(json.detected_technologies) ? json.detected_technologies : [],
    sources_queried: Array.isArray(json.sources_queried) ? json.sources_queried : [],
    api_errors: Array.isArray(json.api_errors) ? json.api_errors : [],
    scanned_at: json.scanned_at,
    duration_ms: json.duration_ms,
  };
}

export async function fetchCveFindings(domainIds: string[]): Promise<CveFinding[]> {
  if (domainIds.length === 0) return [];
  const { data, error } = await supabase
    .from('cve_findings')
    .select('*')
    .in('domain_id', domainIds)
    .order('cvss_score', { ascending: false, nullsFirst: false });
  if (error) throw error;
  return (data ?? []) as CveFinding[];
}

export async function fetchCveScanRuns(domainId: string, limit = 5): Promise<CveScanRun[]> {
  const { data, error } = await supabase
    .from('cve_scan_runs')
    .select('*')
    .eq('domain_id', domainId)
    .order('started_at', { ascending: false })
    .limit(limit);
  if (error) {
    if (isMissingSchemaError(error)) return [];
    throw error;
  }
  return (data ?? []) as CveScanRun[];
}

export function normalizeAndValidateBrandKeyword(raw: string): string {
  const cleaned = raw.trim().toLowerCase().replace(/\s+/g, ' ');
  if (!cleaned) {
    throw new Error('Enter a brand keyword or domain name.');
  }
  if (cleaned.length < 2 || cleaned.length > 100) {
    throw new Error('Keyword must be between 2 and 100 characters.');
  }
  if (/^https?:\/\//i.test(cleaned) || cleaned.includes('/')) {
    throw new Error('Enter a domain name (e.g. example.com) or brand term without http:// or paths.');
  }
  // If it looks like a domain entry (contains a dot), validate domain syntax strictly
  if (cleaned.includes('.')) {
    if (cleaned.includes(' ')) {
      throw new Error('Domain entries cannot contain spaces.');
    }
    if (
      cleaned.startsWith('.') ||
      cleaned.endsWith('.') ||
      cleaned.includes('..') ||
      !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(cleaned)
    ) {
      throw new Error('Enter a valid domain name (e.g. example.com).');
    }
    const tld = cleaned.split('.').pop() ?? '';
    if (tld.length < 2 || /^\d+$/.test(tld)) {
      throw new Error('Enter a valid domain extension (e.g. .com, .org).');
    }
  } else if (!/^[a-z0-9][a-z0-9\s._-]*[a-z0-9]$/i.test(cleaned)) {
    throw new Error('Brand keywords may contain letters, numbers, spaces, hyphens, or dots.');
  }
  return cleaned;
}

export async function fetchBrandKeywords(): Promise<BrandKeyword[]> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return [];
  const { data, error } = await supabase
    .from('brand_keywords')
    .select('*')
    .eq('user_id', user.id)
    .order('created_at', { ascending: true });
  if (error) throw error;
  return (data ?? []) as BrandKeyword[];
}

export async function addBrandKeyword(keyword: string): Promise<BrandKeyword> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('Please sign in again to manage watched keywords.');
  const normalized = normalizeAndValidateBrandKeyword(keyword);

  const { data: existing } = await supabase
    .from('brand_keywords')
    .select('id')
    .eq('user_id', user.id)
    .ilike('keyword', normalized)
    .limit(1)
    .maybeSingle();
  if (existing) {
    throw new Error(`"${normalized}" is already in your watched keywords.`);
  }

  const { data, error } = await supabase
    .from('brand_keywords')
    .insert({ user_id: user.id, keyword: normalized })
    .select()
    .single();
  if (error) {
    if (error.code === '23505' || /duplicate|unique/i.test(error.message)) {
      throw new Error(`"${normalized}" is already in your watched keywords.`);
    }
    throw error;
  }
  return data as BrandKeyword;
}

export async function deleteBrandKeyword(id: string): Promise<void> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('Please sign in again to remove keywords.');
  const { error } = await supabase.from('brand_keywords').delete().eq('id', id).eq('user_id', user.id);
  if (error) throw error;
}

export async function fetchBrandWatchDomains(): Promise<BrandWatchDomain[]> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return [];
  const { data, error } = await supabase
    .from('brand_watch_domains')
    .select('*')
    .eq('user_id', user.id)
    .order('last_seen', { ascending: false })
    .limit(200);
  if (error) throw error;
  return (data ?? []) as BrandWatchDomain[];
}

export async function updateInvestigationStatus(id: string, status: BrandWatchDomain['investigation_status']): Promise<void> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('Please sign in again.');
  const { error } = await supabase
    .from('brand_watch_domains')
    .update({ investigation_status: status })
    .eq('id', id)
    .eq('user_id', user.id);
  if (error) throw error;
}

export async function fetchLatestWatchRun(): Promise<BrandWatchRun | null> {
  const runs = await fetchBrandWatchRuns(1);
  return runs[0] ?? null;
}

export async function fetchBrandWatchRuns(limit = 5): Promise<BrandWatchRun[]> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return [];
  const { data, error } = await supabase
    .from('brand_watch_runs')
    .select('*')
    .eq('user_id', user.id)
    .order('started_at', { ascending: false })
    .limit(limit);
  if (error) {
    if (isMissingSchemaError(error)) return [];
    throw error;
  }
  return (data ?? []) as BrandWatchRun[];
}

export interface BrandWatchScanResult {
  run_id: string | null;
  status: string;
  keywords_scanned: number;
  results_retrieved: number;
  scanned: number;
  newFindings: number;
  highRisk: number;
  api_errors: Array<{ keyword: string; source: string; error: string }>;
  sources_used: string[];
  duration_ms: number | null;
  email: { sent: boolean; error: string | null };
}

export async function runBrandWatch(keyword?: string): Promise<BrandWatchScanResult> {
  const url = `${import.meta.env.VITE_SUPABASE_URL}/functions/v1/brand-watch`;
  const response = await fetchEdgeWithAuth(url, {
    method: 'POST',
    body: JSON.stringify(keyword ? { keyword } : {}),
    timeoutMs: 55000,
  }, true, 0);
  const json = await response.json().catch(() => ({})) as Record<string, unknown>;
  if (!response.ok || json.ok === false) {
    throw new Error(typeof json.error === 'string' && json.error ? json.error : `Brand watch scan failed (HTTP ${response.status})`);
  }
  if (typeof json.error === 'string' && json.error) {
    throw new Error(json.error);
  }
  return {
    run_id: (json.run_id as string | null) ?? null,
    status: String(json.status ?? 'completed'),
    keywords_scanned: Number(json.keywords_scanned ?? 0),
    results_retrieved: Number(json.results_retrieved ?? 0),
    scanned: Number(json.domains_scanned ?? 0),
    newFindings: Number(json.new_findings ?? 0),
    highRisk: Number(json.high_risk ?? 0),
    api_errors: Array.isArray(json.api_errors) ? (json.api_errors as Array<{ keyword: string; source: string; error: string }>) : [],
    sources_used: Array.isArray(json.sources_used) ? (json.sources_used as string[]) : [],
    duration_ms: typeof json.duration_ms === 'number' ? json.duration_ms : null,
    email: (json.email as { sent: boolean; error: string | null } | undefined) ?? { sent: false, error: null },
  };
}
