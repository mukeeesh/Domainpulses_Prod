/*
# APIVoid v2 Provider Configuration & Diagnostics Status

1. New Table
- `apivoid_provider_config`: single-row non-secret metadata & connection test status table
  (`provider`, `env_var_name`, `is_configured`, `connection_status`, `account_auth_status`,
  `parked_api_status`, `plan_name`, `available_credits`, `credits_used`, `quota_summary`,
  `last_tested_at`, `last_success_at`, `last_error`, `last_error_details`).
  Never stores raw API keys.

2. Security
- Enable Row Level Security.
- Selectable only by admins (`is_admin()`).
- Writable only by `service_role`.
*/

CREATE TABLE IF NOT EXISTS public.apivoid_provider_config (
  id integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  provider text NOT NULL DEFAULT 'apivoid',
  env_var_name text NOT NULL DEFAULT 'APIVOID_API_KEY',
  is_configured boolean NOT NULL DEFAULT false,
  connection_status text NOT NULL DEFAULT 'missing' CHECK (connection_status IN ('connected', 'failed', 'untested', 'missing')),
  account_auth_status text NOT NULL DEFAULT 'unknown' CHECK (account_auth_status IN ('valid', 'invalid', 'unknown', 'missing')),
  parked_api_status text NOT NULL DEFAULT 'unknown' CHECK (parked_api_status IN ('available', 'permission_denied', 'insufficient_credits', 'ip_restricted', 'error', 'unknown', 'missing')),
  plan_name text,
  available_credits numeric,
  credits_used numeric,
  quota_summary jsonb,
  last_tested_at timestamptz,
  last_success_at timestamptz,
  last_error text,
  last_error_details jsonb,
  updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO public.apivoid_provider_config (
  id,
  provider,
  env_var_name,
  is_configured,
  connection_status,
  account_auth_status,
  parked_api_status
)
VALUES (
  1,
  'apivoid',
  'APIVOID_API_KEY',
  false,
  'missing',
  'missing',
  'missing'
)
ON CONFLICT (id) DO NOTHING;

ALTER TABLE public.apivoid_provider_config ENABLE ROW LEVEL SECURITY;

GRANT SELECT ON public.apivoid_provider_config TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.apivoid_provider_config TO service_role;

DROP POLICY IF EXISTS "apivoid_provider_config_admin_select" ON public.apivoid_provider_config;
CREATE POLICY "apivoid_provider_config_admin_select" ON public.apivoid_provider_config
  FOR SELECT TO authenticated
  USING (is_admin());
