/*
# DP-024: Enforce a maximum of 5 monitored domains per user

1. Purpose
- Prevents any user (regardless of plan tier; no paid-plan exceptions) from
  registering more than 5 monitored domains.
- Enforces the limit atomically inside PostgreSQL so direct API calls and
  simultaneous/concurrent requests cannot bypass the limit.
- Preserves all existing domain records, monitoring history, incidents, and
  user ownership without deleting or modifying existing rows.

2. Concurrency safety
- Uses a per-user transaction-scoped advisory lock:
  `pg_advisory_xact_lock(hashtextextended(v_owner_id::text, 0))`
  so concurrent inserts for the same user are serialized while inserts for
  different users run fully in parallel.

3. Duplicate compatibility
- If the target user already monitors a domain with the same lowercase name,
  allows PostgreSQL's unique index to raise the normal `23505` duplicate error
  instead of misreporting a limit error.

4. Existing rows / monitoring safety
- Trigger runs ONLY on `INSERT` or when `user_id` is actually changed via
  `UPDATE`. Normal monitoring updates (status, response time, screenshots,
  pause/resume, alert email) are completely unaffected.
*/

CREATE OR REPLACE FUNCTION public.enforce_max_domains_per_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_limit constant integer := 5;
  v_owner_id uuid;
  v_current_count integer;
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.user_id IS NOT DISTINCT FROM OLD.user_id THEN
    RETURN NEW;
  END IF;

  v_owner_id := COALESCE(NEW.user_id, auth.uid());
  IF v_owner_id IS NULL THEN
    -- Non-admin NULL user_id inserts are already rejected by RLS `domains_insert_own`.
    RETURN NEW;
  END IF;

  -- Serialize concurrent domain registrations per user within the transaction.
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

  SELECT count(*)::int
    INTO v_current_count
  FROM public.domains d
  WHERE d.user_id = v_owner_id;

  IF v_current_count >= v_limit THEN
    RAISE EXCEPTION 'Monitoring Limit Reached: maximum of % monitored domains per user.', v_limit
      USING ERRCODE = 'P0001',
            DETAIL = 'DOMAIN_LIMIT_REACHED',
            HINT = 'Remove an existing monitored domain before adding another.';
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
