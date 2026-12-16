/*
# Per-user console alert email and per-domain alert email

1. Schema changes
- `profiles.alert_email` (text, nullable): stores each user's default console alert email.
- `domains.alert_email` (text, nullable): stores an optional alert email override per custom domain.

2. Security / RLS
- Keep existing `profiles_update_own` policy (`auth.uid() = id`) and grant column-level
  UPDATE for `alert_email` alongside `full_name` and `updated_at` so authenticated users
  still cannot modify `role`, `membership_status`, or `paid_until`.
- Keep existing owner-scoped RLS policies on `domains` untouched.
*/

ALTER TABLE profiles
  ADD COLUMN IF NOT EXISTS alert_email text;

GRANT UPDATE (full_name, alert_email, updated_at) ON profiles TO authenticated;

ALTER TABLE domains
  ADD COLUMN IF NOT EXISTS alert_email text;
