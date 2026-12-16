/*
# Restore Confirmed Pre-Existing Accounts

Earlier backfill required `auth.users.confirmation_sent_at IS NOT NULL`, which excluded
existing accounts created before OTP enforcement whose emails were already confirmed in
Supabase Auth (`email_confirmed_at IS NOT NULL`, `confirmation_sent_at IS NULL`).
Because RLS policies gate access via `is_email_verified()` and `is_admin()`, those
existing confirmed users temporarily lost visibility of their monitored domains and
could not add new domains.

This migration inspects `auth.users` and restores `email_verified = true` ONLY for
accounts whose authentication-provider record already has `email_confirmed_at IS NOT NULL`
and were placed in `REVERIFICATION_REQUIRED`, leaving all unconfirmed `PENDING` accounts
strictly gated on email OTP verification.
*/

UPDATE public.profiles p
SET
  email_verified = true,
  email_verified_at = COALESCE(p.email_verified_at, u.email_confirmed_at, u.confirmed_at, now()),
  verification_status = 'VERIFIED',
  updated_at = now()
FROM auth.users u
WHERE u.id = p.id
  AND u.email_confirmed_at IS NOT NULL
  AND (
    p.verification_status = 'REVERIFICATION_REQUIRED'
    OR (p.email_verified = false AND u.created_at < '2026-12-16T07:50:00Z')
  );
