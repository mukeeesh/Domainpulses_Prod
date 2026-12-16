/*
# Grant authenticated column-level INSERT and UPDATE on domains.alert_email

1. Reason
- `20261127225048_set_domain_owner_default_and_write_grants.sql` restricts
  authenticated writes on `public.domains` to an explicit column allowlist.
- Adding `alert_email` to both INSERT and UPDATE column grants allows users
  to set and update per-domain alert emails on their own domains while keeping
  `user_id` and intelligence columns protected.
*/

GRANT INSERT (alert_email) ON TABLE public.domains TO authenticated;
GRANT UPDATE (alert_email) ON TABLE public.domains TO authenticated;
