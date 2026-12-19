import { getEffectiveMembershipState, type MembershipLike } from '@/lib/membership';

export const MAX_GUEST_OR_UNVERIFIED_DOMAINS = 5;
export const MAX_MONITORED_DOMAINS_PER_USER = 10;
export const MAX_PAID_MONITORED_DOMAINS = 50;

export type DomainLimitProfile = Partial<MembershipLike> & {
  email_verified?: boolean | null;
  domain_limit_override?: number | null;
};

/**
 * Computes the effective monitored domain limit:
 * - No account (`profile == null`): **5 domains** (preview / pre-signup cap).
 * - Expired accounts (`EXPIRED` or `PAID` past/missing `paid_until`):
 *   ALWAYS reset to **5 domains**, ignoring stale overrides.
 * - Unverified FREE accounts (`email_verified !== true`): **5 domains**
 *   (or explicit admin `domain_limit_override`).
 * - Verified FREE accounts (`email_verified === true`): **10 domains**
 *   (or explicit admin `domain_limit_override`).
 * - Confirmed active PAID members (`membership_status === 'PAID'`,
 *   `verified_by_admin === true`, future `paid_until`): **50 domains**
 *   (or explicit admin `domain_limit_override`).
 */
export function getEffectiveDomainLimit(
  profile: DomainLimitProfile | null | undefined,
  nowMs = Date.now(),
): number {
  if (!profile) return MAX_GUEST_OR_UNVERIFIED_DOMAINS;

  const membershipState = getEffectiveMembershipState(
    {
      membership_status: profile.membership_status ?? 'FREE',
      paid_until: profile.paid_until ?? null,
      verified_by_admin: profile.verified_by_admin === true,
      is_active_paid: profile.is_active_paid,
    },
    nowMs,
  );

  // After expiry, domain limit always resets to 5 (ignore stale overrides)
  if (membershipState === 'EXPIRED') {
    return MAX_GUEST_OR_UNVERIFIED_DOMAINS;
  }

  const override = profile.domain_limit_override;
  if (typeof override === 'number' && Number.isInteger(override) && override >= 1 && override <= 500) {
    return override;
  }

  if (membershipState === 'PAID') {
    return MAX_PAID_MONITORED_DOMAINS;
  }

  if (profile.email_verified === true) {
    return MAX_MONITORED_DOMAINS_PER_USER;
  }

  return MAX_GUEST_OR_UNVERIFIED_DOMAINS;
}

/**
 * Email alerts remain active while a user is strictly below their monitoring
 * limit; once they reach or exceed their limit (5 unverified/expired, 10 verified
 * free, 50 active paid), email alerts grey out and prompt them to verify/upgrade.
 */
export function isEmailAlertsLockedByDomainLimit(
  domainCount: number,
  effectiveLimit = MAX_GUEST_OR_UNVERIFIED_DOMAINS,
): boolean {
  if (effectiveLimit <= 0) return true;
  if (!Number.isFinite(domainCount)) return false;
  return domainCount >= effectiveLimit;
}

export class DomainLimitReachedError extends Error {
  readonly code = 'DOMAIN_LIMIT_REACHED';
  readonly limit: number;
  readonly currentCount: number | null;
  readonly attemptedDomain: string | null;

  constructor(
    currentCount?: number | null,
    attemptedDomain?: string | null,
    limit = MAX_GUEST_OR_UNVERIFIED_DOMAINS,
  ) {
    super(
      `Monitoring Limit Reached: You can monitor a maximum of ${limit} domains on your current tier.`,
    );
    this.name = 'DomainLimitReachedError';
    this.limit = limit;
    this.currentCount = typeof currentCount === 'number' ? currentCount : null;
    this.attemptedDomain = attemptedDomain ?? null;
  }
}

export function isDomainLimitError(err: unknown): boolean {
  if (err instanceof DomainLimitReachedError) return true;
  const value = err as { code?: unknown; details?: unknown; message?: unknown } | null;
  const code = typeof value?.code === 'string' ? value.code : '';
  const details = typeof value?.details === 'string' ? value.details : '';
  const message = typeof value?.message === 'string' ? value.message : '';
  if (code === 'DOMAIN_LIMIT_REACHED' || details === 'DOMAIN_LIMIT_REACHED') return true;
  return /domain_limit_reached|monitoring limit reached|maximum of \d+ monitored domains/i.test(
    message,
  );
}
