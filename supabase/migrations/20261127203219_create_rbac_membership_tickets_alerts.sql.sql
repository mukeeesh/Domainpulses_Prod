/*
# DomainPulses multi-user upgrade: RBAC, membership, tickets, alerts, site content

1. New Tables
- `profiles` — one row per user, keyed to auth.users. Role
  ('admin'|'customer'), membership ('FREE'|'PAID'|'EXPIRED'), paid_until,
  verified_by_admin, verified_at. Role written by trigger at signup:
  first user = admin, rest = customers.
- `founder_profile` — single-row editable About-page bio (admin-editable,
  publicly readable). Seeded with placeholder text; no invented credentials.
- `support_tickets` — customer tickets: unique DP-XXXXXX ticket_id, subject,
  category, priority, description, attachment_url, status, admin_response.
- `ticket_messages` — threaded replies with is_admin flag.
- `email_alerts` — log of alert emails (written only by server code).

2. Modified Tables
- `domains`: + user_id (FK auth.users, owner), + reputation_badge.
  Orphan (pre-auth) rows are reassigned to the first admin automatically.
- `domain_intel`, `brand_keywords`, `brand_abuse_alerts`, `cve_findings`: + user_id.
- checks: policies now enforce ownership through the parent domain.

3. Security
- RLS on every table; owner-scoped policies; admins via is_admin() helper.
- Users cannot change their own role or membership (column-level UPDATE grant
  on profiles allows only full_name).
- app_settings and brand-watch tables restricted to admins.
- email_alerts has no client INSERT; edge functions use service_role.

4. Grants
- Included in this migration for each table, only the verbs the app uses.
*/

-- ============================================================
-- 1. TABLES FIRST (functions/policies reference them)
-- ============================================================
CREATE TABLE IF NOT EXISTS profiles (
  id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  email text NOT NULL,
  full_name text,
  role text NOT NULL DEFAULT 'customer' CHECK (role IN ('admin','customer')),
  membership_status text NOT NULL DEFAULT 'FREE' CHECK (membership_status IN ('FREE','PAID','EXPIRED')),
  paid_until timestamptz,
  verified_by_admin boolean NOT NULL DEFAULT false,
  verified_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS founder_profile (
  id integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  full_name text NOT NULL DEFAULT '',
  title text NOT NULL DEFAULT '',
  bio text NOT NULL DEFAULT '',
  photo_url text,
  skills text[] NOT NULL DEFAULT '{}',
  focus_areas text[] NOT NULL DEFAULT '{}',
  email text,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS support_tickets (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  ticket_id text UNIQUE NOT NULL DEFAULT ('DP-' || upper(substr(md5(random()::text || clock_timestamp()::text), 1, 6))),
  user_id uuid NOT NULL DEFAULT auth.uid() REFERENCES auth.users(id) ON DELETE CASCADE,
  subject text NOT NULL,
  category text NOT NULL DEFAULT 'general',
  priority text NOT NULL DEFAULT 'medium' CHECK (priority IN ('low','medium','high','urgent')),
  description text NOT NULL,
  attachment_url text,
  status text NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN','IN PROGRESS','RESOLVED','CLOSED')),
  admin_response text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ticket_messages (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  ticket_id uuid NOT NULL REFERENCES support_tickets(id) ON DELETE CASCADE,
  user_id uuid NOT NULL DEFAULT auth.uid() REFERENCES auth.users(id) ON DELETE CASCADE,
  is_admin boolean NOT NULL DEFAULT false,
  body text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS email_alerts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid REFERENCES auth.users(id) ON DELETE CASCADE,
  domain_id uuid,
  domain_name text,
  alert_type text NOT NULL DEFAULT 'status_change',
  previous_status text,
  new_status text,
  sent_ok boolean NOT NULL DEFAULT false,
  error text,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- ============================================================
-- 2. ADMIN HELPER (before any policy uses it)
-- ============================================================
CREATE OR REPLACE FUNCTION is_admin()
RETURNS boolean
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
STABLE
AS $$
  SELECT EXISTS (
    SELECT 1 FROM profiles
    WHERE id = auth.uid() AND role = 'admin'
  );
$$;

REVOKE EXECUTE ON FUNCTION is_admin() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION is_admin() TO authenticated;

-- ============================================================
-- 3. GRANTS (tables now all exist)
-- ============================================================
GRANT SELECT, INSERT ON profiles TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON profiles TO service_role;
-- Users may not update role/membership columns themselves
GRANT UPDATE (full_name, updated_at) ON profiles TO authenticated;

GRANT SELECT ON founder_profile TO anon, authenticated;
GRANT UPDATE ON founder_profile TO authenticated;
GRANT SELECT, UPDATE ON founder_profile TO service_role;

GRANT SELECT, INSERT, UPDATE ON support_tickets TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON support_tickets TO service_role;

GRANT SELECT, INSERT ON ticket_messages TO authenticated;
GRANT SELECT, INSERT, DELETE ON ticket_messages TO service_role;

GRANT SELECT ON email_alerts TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON email_alerts TO service_role;

-- ============================================================
-- 4. SIGNUP TRIGGER: auto-create profile, first user = admin
-- ============================================================
CREATE OR REPLACE FUNCTION handle_new_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  user_count bigint;
BEGIN
  SELECT count(*) INTO user_count FROM profiles;
  INSERT INTO profiles (id, email, full_name, role, membership_status)
  VALUES (
    NEW.id,
    COALESCE(NEW.email, ''),
    COALESCE(NEW.raw_user_meta_data->>'full_name', ''),
    CASE WHEN user_count = 0 THEN 'admin' ELSE 'customer' END,
    'FREE'
  )
  ON CONFLICT (id) DO NOTHING;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
AFTER INSERT ON auth.users
FOR EACH ROW EXECUTE FUNCTION handle_new_user();

-- ============================================================
-- 5. PROFILES POLICIES
-- ============================================================
ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "profiles_select_own" ON profiles;
CREATE POLICY "profiles_select_own" ON profiles FOR SELECT
TO authenticated USING (auth.uid() = id);

DROP POLICY IF EXISTS "profiles_insert_own" ON profiles;
CREATE POLICY "profiles_insert_self" ON profiles FOR INSERT
TO authenticated WITH CHECK (auth.uid() = id);

DROP POLICY IF EXISTS "profiles_update_own" ON profiles;
CREATE POLICY "profiles_update_own" ON profiles FOR UPDATE
TO authenticated USING (auth.uid() = id) WITH CHECK (auth.uid() = id);

DROP POLICY IF EXISTS "profiles_admin_select_all" ON profiles;
CREATE POLICY "profiles_admin_select_all" ON profiles FOR SELECT
TO authenticated USING (is_admin());

-- ============================================================
-- 6. DOMAIN OWNERSHIP (strict customer isolation)
-- ============================================================
ALTER TABLE domains ADD COLUMN IF NOT EXISTS user_id uuid REFERENCES auth.users(id) ON DELETE CASCADE;
ALTER TABLE domains ADD COLUMN IF NOT EXISTS reputation_badge text;

CREATE INDEX IF NOT EXISTS domains_user_id_idx ON domains(user_id);

-- Assign pre-existing (pre-auth) domains to the first admin once one exists.
CREATE OR REPLACE FUNCTION backfill_orphan_domains()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  UPDATE domains SET user_id = NEW.id WHERE user_id IS NULL;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS backfill_domains_on_first_admin ON profiles;
CREATE TRIGGER backfill_domains_on_first_admin
AFTER INSERT ON profiles
FOR EACH ROW
WHEN (NEW.role = 'admin')
EXECUTE FUNCTION backfill_orphan_domains();

DROP POLICY IF EXISTS "Anyone can view domains" ON domains;
DROP POLICY IF EXISTS "Anyone can insert domains" ON domains;
DROP POLICY IF EXISTS "Anyone can update domains" ON domains;
DROP POLICY IF EXISTS "Anyone can delete domains" ON domains;
DROP POLICY IF EXISTS "anon_select_domains" ON domains;
DROP POLICY IF EXISTS "anon_insert_domains" ON domains;
DROP POLICY IF EXISTS "anon_update_domains" ON domains;
DROP POLICY IF EXISTS "anon_delete_domains" ON domains;
DROP POLICY IF EXISTS "domains_select_all" ON domains;
DROP POLICY IF EXISTS "domains_insert_all" ON domains;
DROP POLICY IF EXISTS "domains_update_all" ON domains;
DROP POLICY IF EXISTS "domains_delete_all" ON domains;

DROP POLICY IF EXISTS "domains_select_own" ON domains;
CREATE POLICY "domains_select_own" ON domains FOR SELECT
TO authenticated USING (auth.uid() = user_id OR is_admin());

DROP POLICY IF EXISTS "domains_insert_own" ON domains;
CREATE POLICY "domains_insert_own" ON domains FOR INSERT
TO authenticated WITH CHECK (user_id = auth.uid() OR (user_id IS NULL AND is_admin()));

DROP POLICY IF EXISTS "domains_update_own" ON domains;
CREATE POLICY "domains_update_own" ON domains FOR UPDATE
TO authenticated USING (auth.uid() = user_id OR is_admin())
WITH CHECK (auth.uid() = user_id OR is_admin());

DROP POLICY IF EXISTS "domains_delete_own" ON domains;
CREATE POLICY "domains_delete_own" ON domains FOR DELETE
TO authenticated USING (auth.uid() = user_id OR is_admin());

-- ============================================================
-- 7. Attach user_id to per-domain child tables
-- ============================================================
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                 WHERE table_name = 'domain_intel' AND column_name = 'user_id') THEN
    ALTER TABLE domain_intel ADD COLUMN user_id uuid REFERENCES auth.users(id) ON DELETE CASCADE;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                 WHERE table_name = 'brand_keywords' AND column_name = 'user_id') THEN
    ALTER TABLE brand_keywords ADD COLUMN user_id uuid REFERENCES auth.users(id) ON DELETE CASCADE;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                 WHERE table_name = 'brand_abuse_alerts' AND column_name = 'user_id') THEN
    ALTER TABLE brand_abuse_alerts ADD COLUMN user_id uuid REFERENCES auth.users(id) ON DELETE CASCADE;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                 WHERE table_name = 'cve_findings' AND column_name = 'user_id') THEN
    ALTER TABLE cve_findings ADD COLUMN user_id uuid REFERENCES auth.users(id) ON DELETE CASCADE;
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS domain_intel_user_id_idx ON domain_intel(user_id);
CREATE INDEX IF NOT EXISTS brand_keywords_user_id_idx ON brand_keywords(user_id);
CREATE INDEX IF NOT EXISTS brand_abuse_alerts_user_id_idx ON brand_abuse_alerts(user_id);
CREATE INDEX IF NOT EXISTS cve_findings_user_id_idx ON cve_findings(user_id);

-- checks: owner-scoped via domain ownership
DROP POLICY IF EXISTS "anon_select_checks" ON checks;
DROP POLICY IF EXISTS "anon_insert_checks" ON checks;
DROP POLICY IF EXISTS "anon_update_checks" ON checks;
DROP POLICY IF EXISTS "anon_delete_checks" ON checks;
DROP POLICY IF EXISTS "checks_select_all" ON checks;
DROP POLICY IF EXISTS "checks_insert_all" ON checks;
DROP POLICY IF EXISTS "checks_update_all" ON checks;
DROP POLICY IF EXISTS "checks_delete_all" ON checks;

DROP POLICY IF EXISTS "checks_select_own" ON checks;
CREATE POLICY "checks_select_own" ON checks FOR SELECT
TO authenticated USING (
  EXISTS (SELECT 1 FROM domains WHERE domains.id = checks.domain_id AND (domains.user_id = auth.uid() OR is_admin()))
);

DROP POLICY IF EXISTS "checks_insert_own" ON checks;
CREATE POLICY "checks_insert_own" ON checks FOR INSERT
TO authenticated WITH CHECK (
  EXISTS (SELECT 1 FROM domains WHERE domains.id = checks.domain_id AND (domains.user_id = auth.uid() OR is_admin()))
);

DROP POLICY IF EXISTS "checks_update_own" ON checks;
CREATE POLICY "checks_update_own" ON checks FOR UPDATE
TO authenticated USING (
  EXISTS (SELECT 1 FROM domains WHERE domains.id = checks.domain_id AND (domains.user_id = auth.uid() OR is_admin()))
) WITH CHECK (
  EXISTS (SELECT 1 FROM domains WHERE domains.id = checks.domain_id AND (domains.user_id = auth.uid() OR is_admin()))
);

DROP POLICY IF EXISTS "checks_delete_own" ON checks;
CREATE POLICY "checks_delete_own" ON checks FOR DELETE
TO authenticated USING (
  EXISTS (SELECT 1 FROM domains WHERE domains.id = checks.domain_id AND (domains.user_id = auth.uid() OR is_admin()))
);

-- domain_intel ownership policies
DROP POLICY IF EXISTS "domain_intel_select_all" ON domain_intel;
DROP POLICY IF EXISTS "domain_intel_write_all" ON domain_intel;

DROP POLICY IF EXISTS "domain_intel_select_own" ON domain_intel;
CREATE POLICY "domain_intel_select_own" ON domain_intel FOR SELECT
TO authenticated USING (auth.uid() = user_id OR is_admin() OR user_id IS NULL);

DROP POLICY IF EXISTS "domain_intel_insert_own" ON domain_intel;
CREATE POLICY "domain_intel_insert_own" ON domain_intel FOR INSERT
TO authenticated WITH CHECK (auth.uid() = user_id OR is_admin() OR user_id IS NULL);

DROP POLICY IF EXISTS "domain_intel_update_own" ON domain_intel;
CREATE POLICY "domain_intel_update_own" ON domain_intel FOR UPDATE
TO authenticated USING (auth.uid() = user_id OR is_admin() OR user_id IS NULL)
WITH CHECK (auth.uid() = user_id OR is_admin() OR user_id IS NULL);

DROP POLICY IF EXISTS "domain_intel_delete_own" ON domain_intel;
CREATE POLICY "domain_intel_delete_own" ON domain_intel FOR DELETE
TO authenticated USING (auth.uid() = user_id OR is_admin() OR user_id IS NULL);

-- brand_keywords: owner-scoped
DROP POLICY IF EXISTS "brand_keywords_select_all" ON brand_keywords;
DROP POLICY IF EXISTS "brand_keywords_write_all" ON brand_keywords;
DROP POLICY IF EXISTS "brand_keywords_any" ON brand_keywords;

DROP POLICY IF EXISTS "brand_keywords_select_own" ON brand_keywords;
CREATE POLICY "brand_keywords_select_own" ON brand_keywords FOR SELECT
TO authenticated USING (auth.uid() = user_id OR is_admin() OR user_id IS NULL);

DROP POLICY IF EXISTS "brand_keywords_insert_own" ON brand_keywords;
CREATE POLICY "brand_keywords_insert_own" ON brand_keywords FOR INSERT
TO authenticated WITH CHECK (auth.uid() = user_id OR is_admin() OR user_id IS NULL);

DROP POLICY IF EXISTS "brand_keywords_update_own" ON brand_keywords;
CREATE POLICY "brand_keywords_update_own" ON brand_keywords FOR UPDATE
TO authenticated USING (auth.uid() = user_id OR is_admin() OR user_id IS NULL)
WITH CHECK (auth.uid() = user_id OR is_admin() OR user_id IS NULL);

DROP POLICY IF EXISTS "brand_keywords_delete_own" ON brand_keywords;
CREATE POLICY "brand_keywords_delete_own" ON brand_keywords FOR DELETE
TO authenticated USING (auth.uid() = user_id OR is_admin() OR user_id IS NULL);

-- brand_abuse_alerts: read-only to owners (edge functions write)
DROP POLICY IF EXISTS "brand_abuse_alerts_select_all" ON brand_abuse_alerts;
DROP POLICY IF EXISTS "brand_abuse_alerts_any" ON brand_abuse_alerts;

DROP POLICY IF EXISTS "brand_abuse_alerts_select_own" ON brand_abuse_alerts;
CREATE POLICY "brand_abuse_alerts_select_own" ON brand_abuse_alerts FOR SELECT
TO authenticated USING (auth.uid() = user_id OR is_admin() OR user_id IS NULL);

-- cve_findings: read-only to owners
DROP POLICY IF EXISTS "cve_findings_select_all" ON cve_findings;
DROP POLICY IF EXISTS "cve_findings_any" ON cve_findings;

DROP POLICY IF EXISTS "cve_findings_select_own" ON cve_findings;
CREATE POLICY "cve_findings_select_own" ON cve_findings FOR SELECT
TO authenticated USING (auth.uid() = user_id OR is_admin() OR user_id IS NULL);

-- app_settings: admin-only
DROP POLICY IF EXISTS "app_settings_select" ON app_settings;
DROP POLICY IF EXISTS "app_settings_insert" ON app_settings;
DROP POLICY IF EXISTS "app_settings_update" ON app_settings;
DROP POLICY IF EXISTS "app_settings_any" ON app_settings;
DROP POLICY IF EXISTS "app_settings_select_all" ON app_settings;
DROP POLICY IF EXISTS "app_settings_write_all" ON app_settings;

DROP POLICY IF EXISTS "app_settings_admin_select" ON app_settings;
CREATE POLICY "app_settings_admin_select" ON app_settings FOR SELECT
TO authenticated USING (is_admin());

DROP POLICY IF EXISTS "app_settings_admin_insert" ON app_settings;
CREATE POLICY "app_settings_admin_insert" ON app_settings FOR INSERT
TO authenticated WITH CHECK (is_admin());

DROP POLICY IF EXISTS "app_settings_admin_update" ON app_settings;
CREATE POLICY "app_settings_admin_update" ON app_settings FOR UPDATE
TO authenticated USING (is_admin()) WITH CHECK (is_admin());

-- brand_watch tables: admin-managed
DROP POLICY IF EXISTS "brand_watch_any" ON brand_watch_domains;
DROP POLICY IF EXISTS "brand_watch_select_all" ON brand_watch_domains;
DROP POLICY IF EXISTS "brand_watch_write_all" ON brand_watch_domains;
DROP POLICY IF EXISTS "brand_watch_domains_any" ON brand_watch_domains;

DROP POLICY IF EXISTS "brand_watch_domains_admin" ON brand_watch_domains;
CREATE POLICY "brand_watch_domains_admin" ON brand_watch_domains FOR SELECT
TO authenticated USING (is_admin());

DROP POLICY IF EXISTS "brand_watch_domains_admin_update" ON brand_watch_domains;
CREATE POLICY "brand_watch_domains_admin_update" ON brand_watch_domains FOR UPDATE
TO authenticated USING (is_admin()) WITH CHECK (is_admin());

DROP POLICY IF EXISTS "brand_watch_domains_admin_insert" ON brand_watch_domains;
CREATE POLICY "brand_watch_domains_admin_insert" ON brand_watch_domains FOR INSERT
TO authenticated WITH CHECK (is_admin());

DROP POLICY IF EXISTS "brand_watch_domains_admin_delete" ON brand_watch_domains;
CREATE POLICY "brand_watch_domains_admin_delete" ON brand_watch_domains FOR DELETE
TO authenticated USING (is_admin());

DROP POLICY IF EXISTS "brand_keywords_watch_any" ON brand_keywords;

DROP POLICY IF EXISTS "brand_watch_runs_select" ON brand_watch_runs;
CREATE POLICY "brand_watch_runs_select" ON brand_watch_runs FOR SELECT
TO authenticated USING (is_admin());

-- ============================================================
-- 8. FOUNDER PROFILE: seed + policies
-- ============================================================
INSERT INTO founder_profile (id, full_name, title, bio, photo_url, skills, focus_areas, email)
VALUES (1, 'DomainPulses Founder', 'Founder & Developer',
        'Add your biography here — your background in cybersecurity, SOC operations, threat intelligence, SSL/TLS security and application development. Edit this text from the Admin panel.',
        NULL,
        ARRAY['Cybersecurity','SOC Operations','Threat Intelligence','SSL/TLS Security','Application Development']::text[],
        ARRAY['Domain monitoring','Brand impersonation detection','Certificate transparency','Security automation']::text[],
        'info@domainpulses.com')
ON CONFLICT (id) DO NOTHING;

ALTER TABLE founder_profile ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "founder_profile_public_read" ON founder_profile;
CREATE POLICY "founder_profile_public_read" ON founder_profile FOR SELECT
TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "founder_profile_admin_update" ON founder_profile;
CREATE POLICY "founder_profile_admin_update" ON founder_profile FOR UPDATE
TO authenticated USING (is_admin()) WITH CHECK (is_admin());

-- ============================================================
-- 9. SUPPORT TICKETS: policies
-- ============================================================
ALTER TABLE support_tickets ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "tickets_select_own" ON support_tickets;
CREATE POLICY "tickets_select_own" ON support_tickets FOR SELECT
TO authenticated USING (auth.uid() = user_id OR is_admin());

DROP POLICY IF EXISTS "tickets_insert_own" ON support_tickets;
CREATE POLICY "tickets_insert_own" ON support_tickets FOR INSERT
TO authenticated WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "tickets_update_own" ON support_tickets;
CREATE POLICY "tickets_update_own" ON support_tickets FOR UPDATE
TO authenticated USING (auth.uid() = user_id OR is_admin())
WITH CHECK (auth.uid() = user_id OR is_admin());

ALTER TABLE ticket_messages ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "ticket_messages_select" ON ticket_messages;
CREATE POLICY "ticket_messages_select" ON ticket_messages FOR SELECT
TO authenticated USING (
  is_admin() OR EXISTS (
    SELECT 1 FROM support_tickets t
    WHERE t.id = ticket_messages.ticket_id AND t.user_id = auth.uid()
  )
);

DROP POLICY IF EXISTS "ticket_messages_insert" ON ticket_messages;
CREATE POLICY "ticket_messages_insert" ON ticket_messages FOR INSERT
TO authenticated WITH CHECK (
  (auth.uid() = user_id) AND (
    is_admin() OR EXISTS (
      SELECT 1 FROM support_tickets t
      WHERE t.id = ticket_messages.ticket_id AND t.user_id = auth.uid()
    )
  )
);

-- ============================================================
-- 10. EMAIL ALERTS: policies
-- ============================================================
ALTER TABLE email_alerts ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "email_alerts_select_own" ON email_alerts;
CREATE POLICY "email_alerts_select_own" ON email_alerts FOR SELECT
TO authenticated USING (auth.uid() = user_id OR is_admin());

CREATE INDEX IF NOT EXISTS email_alerts_user_created_idx ON email_alerts(user_id, created_at DESC);
