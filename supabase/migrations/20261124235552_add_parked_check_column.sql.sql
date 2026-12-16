/*
# Add parked_check column to domain_intel

1. Modified Tables
- `domain_intel`: adds `parked_check` (jsonb, nullable) storing the full
  parked-domain check result — source (apivoid or builtin), is_parked,
  is_inactive, is_for_sale, DNS indicators (A/NS/MX/TXT), evidence reason,
  error, and checked_at timestamp.

2. Security
- No policy changes; column inherits existing table grants.
- Column is nullable so existing rows remain valid.
*/

ALTER TABLE domain_intel ADD COLUMN IF NOT EXISTS parked_check jsonb;
