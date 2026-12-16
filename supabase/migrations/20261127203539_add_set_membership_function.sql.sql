/*
# Admin membership verification function

1. Purpose
- Membership status (FREE/PAID/EXPIRED) and role are admin-controlled fields
  that end users must never be able to write through the data API. Column-level
  grants already block client updates; this SECURITY DEFINER function is the
  one privileged path an admin uses to verify a paid membership or expire one.

2. Function
- `set_membership(p_profile_id uuid, p_status text, p_paid_until timestamptz)`
  - Verifies the CALLER is an admin via profiles.role (never trusts a
    parameter).
  - Validates the status value and that paid membership carries a paid_until
    date.
  - Updates membership_status, paid_until, verified_by_admin, verified_at.

3. Security
- SECURITY DEFINER with fixed search_path.
- EXECUTE revoked from PUBLIC and anon; granted to authenticated only. The
  admin check happens inside the function body.
- No columns are otherwise writable (profiles UPDATE grant is limited to
  full_name).
*/

CREATE OR REPLACE FUNCTION set_membership(
  p_profile_id uuid,
  p_status text,
  p_paid_until timestamptz
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  -- authorize the CALLER, never a parameter
  IF NOT EXISTS (
    SELECT 1 FROM profiles
    WHERE id = auth.uid() AND role = 'admin'
  ) THEN
    RAISE EXCEPTION 'Not authorized: admin role required';
  END IF;

  IF p_status NOT IN ('FREE', 'PAID', 'EXPIRED') THEN
    RAISE EXCEPTION 'Invalid membership status';
  END IF;

  IF p_status = 'PAID' AND p_paid_until IS NULL THEN
    RAISE EXCEPTION 'PAID membership requires a paid_until date';
  END IF;

  UPDATE profiles
  SET membership_status = p_status,
      paid_until = p_paid_until,
      verified_by_admin = (p_status = 'PAID'),
      verified_at = CASE WHEN p_status = 'PAID' THEN now() ELSE NULL END,
      updated_at = now()
  WHERE id = p_profile_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Profile not found';
  END IF;
END;
$$;

REVOKE EXECUTE ON FUNCTION set_membership(uuid, text, timestamptz) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION set_membership(uuid, text, timestamptz) TO authenticated;
