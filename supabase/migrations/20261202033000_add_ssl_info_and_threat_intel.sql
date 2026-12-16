/*
# Add ssl_info and threat_intel columns to domain_intel

1. Modified Tables
- `domain_intel`
  - `ssl_info` (jsonb, nullable) — structured SSL/TLS certificate inspection results
  - `threat_intel` (jsonb, nullable) — structured threat intelligence summary
    (domain reputation, IP reputation, malware/phishing indicators, sources,
    risk classification, last updated timestamp)

2. Security
- No policy changes; columns inherit existing RLS policies and grants on `domain_intel`.
- Nullable columns keep existing cached rows valid.
*/

ALTER TABLE public.domain_intel
  ADD COLUMN IF NOT EXISTS ssl_info jsonb,
  ADD COLUMN IF NOT EXISTS threat_intel jsonb;
