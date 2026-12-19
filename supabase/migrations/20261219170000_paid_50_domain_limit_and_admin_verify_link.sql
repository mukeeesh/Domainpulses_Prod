/*
# Tiered Domain Limits (5 Free / 50 Active Paid) & Admin Verification Links

1. Updated `public.enforce_max_domains_per_user()` trigger
- FREE, EXPIRED, unverified PAID, and unauthenticated defaults: **5 monitored domains max**.
- Confirmed active PAID (`membership_status = 'PAID' AND verified_by_admin = true AND paid_until > now()`): **50 monitored domains max**.
- Explicit admin `profiles.domain_limit_override` (1..500) continues to take precedence when set.
- Preserves atomic per-user `pg_advisory_xact_lock`, duplicate-domain semantics, and `DETAIL = 'DOMAIN_LIMIT_REACHED'`.

2. `public.email_verification_links` table
- Service-role-only storage for admin-issued single-use 24-hour email verification links.
- Stores ONLY SHA-256 `token_hash` (never plaintext tokens).
- RLS enabled with zero policies for `anon` / `authenticated` and `REVOKE ALL` from client roles.
*/

-- ============================================================
-- 1. Tiered domain limit trigger: 5 Free / 50 Active Paid
-- ============================================================
CREATE OR REPLACE FUNCTION public.enforce_max_domains_per_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_free_limit constant integer := 5;
  v_paid_limit constant integer := 50;
  v_limit integer;
  v_override integer;
  v_membership text;
  v_verified_by_admin boolean;
  v_paid_until timestamptz;
  v_is_active_paid boolean;
  v_owner_id uuid;
  v_current_count integer;
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.user_id IS NOT DISTINCT FROM OLD.user_id THEN
    RETURN NEW;
  END IF;

  v_owner_id := COALESCE(NEW.user_id, auth.uid());
  IF v_owner_id IS NULL THEN
    RETURN NEW;
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended(v_owner_id::text, 0));

  -- Preserve duplicate-domain error semantics (23505) when re-submitting an existing domain.
  IF TG_OP = 'INSERT' AND EXISTS (
    SELECT 1
    FROM public.domains d
    WHERE d.user_id = v_owner_id
      AND lower(d.name) = lower(NEW.name)
  ) THEN
    RETURN NEW;
  END IF;

  SELECT p.domain_limit_override,
         p.membership_status::text,
         p.verified_by_admin,
         p.paid_until
    INTO v_override,
         v_membership,
         v_verified_by_admin,
         v_paid_until
  FROM public.profiles p
  WHERE p.id = v_owner_id;

  v_is_active_paid := (
    v_membership = 'PAID'
    AND COALESCE(v_verified_by_admin, false) = true
    AND v_paid_until IS NOT NULL
    AND v_paid_until > now()
  );

  v_limit := COALESCE(
    v_override,
    CASE WHEN v_is_active_paid THEN v_paid_limit ELSE v_free_limit END
  );

  SELECT count(*)::int
    INTO v_current_count
  FROM public.domains d
  WHERE d.user_id = v_owner_id;

  IF v_current_count >= v_limit THEN
    RAISE EXCEPTION 'Monitoring Limit Reached: maximum of % monitored domains per user.', v_limit
      USING ERRCODE = 'P0001',
            DETAIL = 'DOMAIN_LIMIT_REACHED',
            HINT = 'Remove an existing monitored domain or upgrade to an active Paid plan (up to 50 domains).';
  END IF;

  RETURN NEW;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.enforce_max_domains_per_user() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_enforce_max_domains_per_user ON public.domains;
CREATE TRIGGER trg_enforce_max_domains_per_user
  BEFORE INSERT OR UPDATE OF user_id ON public.domains
  FOR EACH ROW
  EXECUTE FUNCTION public.enforce_max_domains_per_user();

-- ============================================================
-- 2. Hashed single-use email verification links (admin-issued)
-- ============================================================
CREATE TABLE IF NOT EXISTS public.email_verification_links (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  email text NOT NULL,
  token_hash text NOT NULL UNIQUE,
  sent_by_admin_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  invalidated_at timestamptz,
  delivery_status text NOT NULL DEFAULT 'pending',
  delivery_error text,
  provider_message_id text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS email_verification_links_user_created_idx
  ON public.email_verification_links (user_id, created_at DESC);

ALTER TABLE public.email_verification_links ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.email_verification_links FROM PUBLIC, anon, authenticated;
GRANT ALL ON TABLE public.email_verification_links TO service_role;
