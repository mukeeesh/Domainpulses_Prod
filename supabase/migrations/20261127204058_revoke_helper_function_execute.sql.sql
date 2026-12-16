/*
# Lock down SECURITY DEFINER helper functions

1. Purpose
- `handle_new_user()`, `backfill_orphan_domains()` are trigger-only functions and must never
  be callable through the Data API.
- `is_admin()` and `set_membership()` are callable only by authenticated users
  (set_membership verifies the caller is an admin internally).
2. Security changes
- REVOKE EXECUTE from PUBLIC, anon (and authenticated for the two trigger-only helpers).
- GRANT EXECUTE to authenticated for is_admin() and set_membership().
*/

REVOKE EXECUTE ON FUNCTION public.handle_new_user() FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.backfill_orphan_domains() FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.is_admin() FROM PUBLIC, anon;
REVOKE EXECUTE ON FUNCTION public.set_membership(uuid, text, timestamptz) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.is_admin() TO authenticated;
GRANT EXECUTE ON FUNCTION public.set_membership(uuid, text, timestamptz) TO authenticated;
