import type { Profile } from '@/lib/supabase';

export type MembershipLike = Pick<
  Profile,
  'membership_status' | 'paid_until' | 'verified_by_admin'
> & {
  is_active_paid?: boolean | null;
};

/**
 * Returns true ONLY when backend profile data confirms an active paid subscription:
 * - membership_status === 'PAID'
 * - verified_by_admin === true (set exclusively by verified admin RPC `set_membership`)
 * - paid_until is a valid future timestamp (> nowMs)
 * - if a server-computed `is_active_paid` boolean is provided, it must also be true
 */
export function isActivePaidProfile(
  profile: MembershipLike | null | undefined,
  nowMs = Date.now(),
): boolean {
  if (!profile) return false;
  if (typeof profile.is_active_paid === 'boolean' && !profile.is_active_paid) {
    return false;
  }
  if (profile.membership_status !== 'PAID') return false;
  if (profile.verified_by_admin !== true) return false;
  if (!profile.paid_until) return false;
  const paidUntilMs = new Date(profile.paid_until).getTime();
  return Number.isFinite(paidUntilMs) && paidUntilMs > nowMs;
}

export type EffectiveMembershipState = 'PAID' | 'EXPIRED' | 'FREE' | 'UNVERIFIED_PAID';

export function getEffectiveMembershipState(
  profile: MembershipLike | null | undefined,
  nowMs = Date.now(),
): EffectiveMembershipState {
  if (!profile) return 'FREE';
  if (profile.membership_status === 'EXPIRED') return 'EXPIRED';
  if (profile.membership_status === 'PAID') {
    if (profile.verified_by_admin !== true) return 'UNVERIFIED_PAID';
    if (!profile.paid_until) return 'EXPIRED';
    const paidUntilMs = new Date(profile.paid_until).getTime();
    if (!Number.isFinite(paidUntilMs) || paidUntilMs <= nowMs) return 'EXPIRED';
    if (typeof profile.is_active_paid === 'boolean' && !profile.is_active_paid) return 'EXPIRED';
    return 'PAID';
  }
  return 'FREE';
}

export function getMembershipBadgeLabel(
  profile: MembershipLike | null | undefined,
  nowMs = Date.now(),
): 'PAID' | 'EXPIRED' | 'FREE' {
  const state = getEffectiveMembershipState(profile, nowMs);
  if (state === 'PAID') return 'PAID';
  if (state === 'EXPIRED') return 'EXPIRED';
  return 'FREE';
}
