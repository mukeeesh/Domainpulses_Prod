/*
# Enforce authenticated ownership for new domains

1. Modified table
- `domains.user_id` now defaults to the currently authenticated user.
- Existing orphan rows remain available to the existing admin backfill flow; new customer rows cannot be orphaned.

2. Security
- Authenticated customers can insert only domain-owned fields; they cannot forge `user_id` or reputation fields.
- Authenticated customers can update only editable monitoring fields; ownership and server intelligence fields are protected.
- Existing row-level policies continue to enforce per-customer visibility and admin access.

3. Compatibility
- The existing frontend inserts only `name` and `url`, so the database supplies the owner automatically.
- No existing customer data is removed or rewritten.
*/

ALTER TABLE public.domains
  ALTER COLUMN user_id SET DEFAULT auth.uid();

REVOKE INSERT ON TABLE public.domains FROM authenticated;
GRANT INSERT (name, url, enabled, check_interval_seconds) ON TABLE public.domains TO authenticated;

REVOKE UPDATE ON TABLE public.domains FROM authenticated;
GRANT UPDATE (name, url, enabled, check_interval_seconds) ON TABLE public.domains TO authenticated;
