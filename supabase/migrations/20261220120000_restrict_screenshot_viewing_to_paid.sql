-- ============================================================
-- Restrict screenshot viewing to authenticated accounts & admins
-- ============================================================
-- Unauthenticated / guest lookup visitors cannot access private screenshots.

CREATE OR REPLACE FUNCTION public.has_screenshot_entitlement()
RETURNS boolean
LANGUAGE sql
SECURITY DEFINER
STABLE
SET search_path = public
AS $$
  SELECT
    public.is_admin()
    OR EXISTS (
      SELECT 1
      FROM public.profiles p
      WHERE p.id = auth.uid()
        AND p.email_verified = true
    );
$$;

REVOKE ALL ON FUNCTION public.has_screenshot_entitlement() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.has_screenshot_entitlement() TO authenticated;

-- Tighten storage RLS on the private `incident-screenshots` bucket.
-- Free, expired, unverified, and unauthenticated users cannot generate
-- signed URLs or read current or historical screenshots.
DROP POLICY IF EXISTS "incident_screenshots_select_own" ON storage.objects;
CREATE POLICY "incident_screenshots_select_own" ON storage.objects FOR SELECT
TO authenticated USING (
  bucket_id = 'incident-screenshots'
  AND (
    public.is_admin()
    OR (
      (storage.foldername(name))[1] = auth.uid()::text
      AND public.has_screenshot_entitlement()
    )
  )
);
