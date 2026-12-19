import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

import {
  MAX_GUEST_OR_UNVERIFIED_DOMAINS,
  MAX_MONITORED_DOMAINS_PER_USER,
  MAX_PAID_MONITORED_DOMAINS,
  getEffectiveDomainLimit,
  DomainLimitReachedError,
  isDomainLimitError,
  isEmailAlertsLockedByDomainLimit,
} from '../src/lib/domainLimit.ts';
import { MonitoringLimitModal } from '../src/components/MonitoringLimitModal.tsx';
import { BulkAddSummaryModal } from '../src/components/BulkAddSummaryModal.tsx';
import { ExpiredAccountModal } from '../src/components/ExpiredAccountModal.tsx';
import { VerifyFreeAccountModal } from '../src/components/VerifyFreeAccountModal.tsx';

const repoRoot = process.cwd();

test('Tiered domain limit constants are 5 (no account / unverified / expired) / 10 (verified Free) / 50 (Paid) and error classifier distinguishes limit vs duplicates', () => {
  assert.equal(MAX_GUEST_OR_UNVERIFIED_DOMAINS, 5);
  assert.equal(MAX_MONITORED_DOMAINS_PER_USER, 10);
  assert.equal(MAX_PAID_MONITORED_DOMAINS, 50);

  const errObj = new DomainLimitReachedError(10, 'eleventh.example', 10);
  assert.equal(isDomainLimitError(errObj), true);
  assert.equal(errObj.limit, 10);
  assert.equal(errObj.code, 'DOMAIN_LIMIT_REACHED');

  // PostgREST trigger error payload
  assert.equal(
    isDomainLimitError({
      code: 'P0001',
      details: 'DOMAIN_LIMIT_REACHED',
      message: 'Monitoring Limit Reached: maximum of 10 monitored domains per user.',
    }),
    true,
  );
  assert.equal(
    isDomainLimitError({ message: 'maximum of 50 monitored domains per user' }),
    true,
  );

  // Non-limit errors must NOT match
  assert.equal(isDomainLimitError({ code: '23505', message: 'duplicate key value' }), false);
  assert.equal(isDomainLimitError(new Error('Network timeout')), false);
  assert.equal(isDomainLimitError(null), false);
});

test('MonitoringLimitModal renders Without Account (5) vs With Account (10 / 50) for unauthenticated users', () => {
  const html = renderToStaticMarkup(
    React.createElement(MonitoringLimitModal, {
      isAuthenticated: false,
      onClose: () => {},
      onSignIn: () => {},
      onSignUp: () => {},
    }),
  );

  assert.match(html, /Monitoring Limit Reached/);
  assert.match(html, /Unlock Up to 50 Domains/);
  assert.match(html, /Without Account/);
  assert.match(html, /5\/5/);
  assert.match(html, /With Account/);
  assert.match(html, /10 \/ 50/);
  assert.match(html, /Account: 10 · Paid: 50/);
  assert.match(html, /animate-modal-pop/);
  assert.match(html, /animate-shimmer-x/);
  assert.match(html, /Sign In/);
  assert.match(html, /Sign Up/);
  assert.match(html, /Close/);
});

test('MonitoringLimitModal invites authenticated users at limit to verify or upgrade for up to 50 domains with safe confirmation flow', () => {
  const html = renderToStaticMarkup(
    React.createElement(MonitoringLimitModal, {
      isAuthenticated: true,
      currentEmail: 'alice@company.com',
      currentCount: 10,
      currentLimit: 10,
      skippedDomains: ['eleventh.com'],
      onClose: () => {},
      onSwitchToSignUp: async () => {},
    }),
  );

  assert.match(html, /Monitoring Limit Reached/);
  assert.match(html, /Current Tier/);
  assert.match(html, /10\/10/);
  assert.match(html, /Account \/ Paid/);
  assert.match(html, /5x/);
  assert.match(html, /Up to 50 domains/);
  assert.match(html, /eleventh\.com/);
  assert.match(html, /Create Account \(Up to 50\)/);
  assert.match(html, /Close/);
  assert.match(html, /animate-modal-pop/);
});

test('BulkAddSummaryModal clearly shows accepted domains, limit-skipped domains, and X / 10 total', () => {
  const html = renderToStaticMarkup(
    React.createElement(BulkAddSummaryModal, {
      result: {
        totalSubmitted: 4,
        added: ['nine.example', 'ten.example'],
        addedDomains: [],
        alreadyMonitored: [],
        batchDuplicates: [],
        limitSkipped: ['eleven.example', 'twelve.example'],
        limitReached: true,
        failed: [
          { name: 'eleven.example', error: 'Skipped — maximum of 10 monitored domains per user reached.' },
          { name: 'twelve.example', error: 'Skipped — maximum of 10 monitored domains per user reached.' },
        ],
        totalMonitoredAfter: 10,
      },
      lookupStats: null,
      onClose: () => {},
      onViewMonitored: () => {},
    }),
  );

  assert.match(html, /Monitoring Limit Reached — 2 domains skipped/);
  assert.match(html, /nine\.example/);
  assert.match(html, /ten\.example/);
  assert.match(html, /eleven\.example/);
  assert.match(html, /twelve\.example/);
  assert.match(html, /10 \/ 10/);
});

test('DP-024: SQL migration enforces atomic, race-safe 5-domain cap with no paid-plan exception', () => {
  const sql = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'migrations', '20261219140000_enforce_max_5_domains_per_user.sql'),
    'utf8',
  );

  assert.match(sql, /v_limit constant integer := 5;/);
  assert.match(sql, /pg_advisory_xact_lock\(hashtextextended\(v_owner_id::text, 0\)\)/);
  assert.match(sql, /BEFORE INSERT OR UPDATE OF user_id ON public\.domains/);
  assert.match(sql, /DETAIL = 'DOMAIN_LIMIT_REACHED'/);
  assert.match(sql, /REVOKE EXECUTE ON FUNCTION public\.enforce_max_domains_per_user\(\) FROM PUBLIC, anon, authenticated/);
  // Must NOT bypass limit for PAID users or delete existing records
  assert.equal(/membership_status|is_profile_active_paid|DELETE FROM public\.domains/i.test(sql), false);
  // Preserves duplicate detection semantics before raising limit error
  assert.match(sql, /lower\(d\.name\) = lower\(NEW\.name\)/);
  // Normal UPDATEs that do not change user_id bypass the count check
  assert.match(sql, /NEW\.user_id IS NOT DISTINCT FROM OLD\.user_id/);
});

test('DP-024: api.ts and App.tsx enforce limit across single/bulk flows and reuse header AuthScreen', () => {
  const apiSrc = fs.readFileSync(path.join(repoRoot, 'src', 'lib', 'api.ts'), 'utf8');
  const appSrc = fs.readFileSync(path.join(repoRoot, 'src', 'App.tsx'), 'utf8');

  assert.match(apiSrc, /currentCount \?\? 0\) >= effectiveLimit/);
  assert.match(apiSrc, /if \(isDomainLimitError\(error\)\) \{\s*throw new DomainLimitReachedError/);
  assert.match(apiSrc, /if \(activeCount >= effectiveLimit\)/);

  // Header auth modal reused for Sign In and Sign Up (no duplicate auth component)
  assert.match(appSrc, /onSignIn=\{\(\) => \{\s*setLimitModalState[\s\S]*?onOpenAuth\('login'\)/);
  assert.match(appSrc, /onSignUp=\{\(\) => \{\s*setLimitModalState[\s\S]*?onOpenAuth\('signup'\)/);
  assert.match(appSrc, /initialMode=\{authModalMode\}/);
  assert.match(appSrc, /Monitored Domains \(\{domains\.length\}\/\{effectiveDomainLimit\}\)/);
});

test('Admin user management & multi-select permissions modal enforce backend security invariants', () => {
  const sql = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'migrations', '20261219150000_admin_user_permissions_and_bulk_management.sql'),
    'utf8',
  );
  assert.match(sql, /CREATE OR REPLACE FUNCTION public\.admin_bulk_update_user_permissions\(/i);
  assert.match(sql, /IF NOT public\.is_admin\(\) THEN/i);
  assert.match(sql, /USING ERRCODE = '42501'/i);
  assert.match(sql, /REVOKE EXECUTE ON FUNCTION public\.admin_bulk_update_user_permissions\([\s\S]*?FROM PUBLIC, anon/i);
  assert.match(sql, /GRANT UPDATE \(full_name, alert_email, email_alerts_enabled, updated_at\)\s+ON public\.profiles TO authenticated/i);
  assert.match(sql, /Cannot demote your own active administrator account/i);
  assert.match(sql, /Cannot demote the last active administrator/i);
  assert.match(sql, /Cannot activate PAID subscription before email verification/i);
  assert.match(sql, /'admin_permissions_updated'/);
  assert.match(sql, /v_limit := COALESCE\(v_override, v_default_limit\);/);

  const treeSrc = fs.readFileSync(path.join(repoRoot, 'src', 'components', 'AdminMonitoringTree.tsx'), 'utf8');
  const adminPageSrc = fs.readFileSync(path.join(repoRoot, 'src', 'pages', 'AdminPage.tsx'), 'utf8');
  const modalSrc = fs.readFileSync(path.join(repoRoot, 'src', 'components', 'AdminPermissionsModal.tsx'), 'utf8');

  assert.match(treeSrc, /Select all on page/);
  assert.match(treeSrc, /Manage Permissions/);
  assert.match(treeSrc, /<AdminPermissionsModal/);
  assert.match(adminPageSrc, /Grant \/ Manage Permissions/);
  assert.match(adminPageSrc, /<AdminPermissionsModal/);
  assert.match(modalSrc, /bulkUpdateUserPermissions/);
  assert.match(modalSrc, /Bulk Domain Import/);
  assert.match(modalSrc, /CVE Vulnerability Scanning/);
  assert.match(modalSrc, /Report Exports \(CSV \/ XLSX\)/);
  assert.match(modalSrc, /Brand Watch Monitoring/);
});

test('Expired account 24h OTP re-verification, auto-cleanup, and Email Alert gating invariants', () => {
  // Email alerts stay active below limit, lock at/above limit, honor granted override (e.g., 20)
  assert.equal(isEmailAlertsLockedByDomainLimit(0, 5), false);
  assert.equal(isEmailAlertsLockedByDomainLimit(4, 5), false);
  assert.equal(isEmailAlertsLockedByDomainLimit(5, 5), true);
  assert.equal(isEmailAlertsLockedByDomainLimit(7, 5), true);
  assert.equal(isEmailAlertsLockedByDomainLimit(5, 20), false);
  assert.equal(isEmailAlertsLockedByDomainLimit(20, 20), true);

  // ExpiredAccountModal renders countdown, warning, and OTP action
  const futureDeadline = new Date(Date.now() + 12 * 3600 * 1000).toISOString();
  const expiredHtml = renderToStaticMarkup(
    React.createElement(ExpiredAccountModal, {
      email: 'expired@company.com',
      initialDeadlineIso: futureDeadline,
      onProceedToOtp: () => {},
      onSignOut: () => {},
    }),
  );
  assert.match(expiredHtml, /Account Expired/);
  assert.match(expiredHtml, /Verify Your Email Within 24 Hours/);
  assert.match(expiredHtml, /expired@company\.com/);
  assert.match(expiredHtml, /permanently deleted/);
  assert.match(expiredHtml, /Verify Email with OTP/);
  assert.match(expiredHtml, /Sign Out/);

  // SQL migration safety invariants
  const sql = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'migrations', '20261219160000_expired_account_reverification_and_cleanup.sql'),
    'utf8',
  );
  assert.match(sql, /trg_clear_expired_deadline_on_verify/);
  assert.match(sql, /v_role <> 'admin'/);
  assert.match(sql, /v_effective_role <> 'admin'/);
  assert.match(sql, /p\.role <> 'admin'/);
  assert.match(sql, /REVOKE EXECUTE ON FUNCTION public\.list_expired_unverified_users_due\(\) FROM PUBLIC, anon, authenticated/i);
  assert.match(sql, /GRANT EXECUTE ON FUNCTION public\.list_expired_unverified_users_due\(\) TO service_role/i);
  assert.match(sql, /interval '24 hours'/);

  // Edge Function safety invariants
  const cleanupSrc = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'functions', 'cleanup-expired-users', 'index.ts'),
    'utf8',
  );
  assert.match(cleanupSrc, /timingSafeEqual/);
  assert.match(cleanupSrc, /CLEANUP_CRON_SECRET/);
  assert.match(cleanupSrc, /target\.role === "admin"/);
  assert.match(cleanupSrc, /expired_account_auto_deleted/);

  // auth-otp clears expired deadline upon OTP verification
  const otpSrc = fs.readFileSync(path.join(repoRoot, 'supabase', 'functions', 'auth-otp', 'index.ts'), 'utf8');
  assert.match(otpSrc, /expired_reverify_deadline_at: null/);

  // App.tsx shows greyed-out Email Alerts for unauthenticated visitors and free/non-admin users at/over limit, and shows ExpiredAccountModal
  const appSrc = fs.readFileSync(path.join(repoRoot, 'src', 'App.tsx'), 'utf8');
  assert.match(appSrc, /<ExpiredAccountModal/);
  assert.match(appSrc, /alertsLockedByLimit/);
  assert.match(appSrc, /Email Alerts \(upgrade required\)/);
  assert.match(appSrc, /\{!isAuthenticated \|\| alertsLockedByLimit \?/);
});

test('Tiered domain limits (5 No Account / Unverified / Expired · 10 Verified Free · 50 Active Paid), admin verification links, and FREE next-login verification prompt', () => {
  const futureIso = new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString();
  const pastIso = new Date(Date.now() - 24 * 3600 * 1000).toISOString();

  assert.equal(MAX_GUEST_OR_UNVERIFIED_DOMAINS, 5);
  assert.equal(MAX_MONITORED_DOMAINS_PER_USER, 10);
  assert.equal(MAX_PAID_MONITORED_DOMAINS, 50);

  // Tiered defaults
  assert.equal(getEffectiveDomainLimit(null), 5);
  assert.equal(getEffectiveDomainLimit(undefined), 5);
  assert.equal(getEffectiveDomainLimit({ membership_status: 'FREE', verified_by_admin: false, email_verified: false, paid_until: null }), 5);
  assert.equal(getEffectiveDomainLimit({ membership_status: 'FREE', verified_by_admin: false, paid_until: null }), 5);
  assert.equal(getEffectiveDomainLimit({ membership_status: 'FREE', verified_by_admin: false, email_verified: true, paid_until: null }), 10);
  assert.equal(getEffectiveDomainLimit({ membership_status: 'EXPIRED', verified_by_admin: true, email_verified: true, paid_until: pastIso }), 5);
  assert.equal(getEffectiveDomainLimit({ membership_status: 'PAID', verified_by_admin: false, email_verified: false, paid_until: futureIso }), 5);
  assert.equal(getEffectiveDomainLimit({ membership_status: 'PAID', verified_by_admin: false, email_verified: true, paid_until: futureIso }), 10);
  assert.equal(getEffectiveDomainLimit({ membership_status: 'PAID', verified_by_admin: true, email_verified: true, paid_until: pastIso }), 5);
  assert.equal(getEffectiveDomainLimit({ membership_status: 'PAID', verified_by_admin: true, email_verified: true, paid_until: futureIso }), 50);

  // Alerts lock at limit (including 5/5 for unverified/guest)
  assert.equal(isEmailAlertsLockedByDomainLimit(4, 5), false);
  assert.equal(isEmailAlertsLockedByDomainLimit(5, 5), true);

  // Explicit admin override always wins on non-expired profiles
  assert.equal(
    getEffectiveDomainLimit({ membership_status: 'FREE', verified_by_admin: false, email_verified: true, paid_until: null, domain_limit_override: 20 }),
    20,
  );
  assert.equal(
    getEffectiveDomainLimit({ membership_status: 'PAID', verified_by_admin: true, email_verified: true, paid_until: futureIso, domain_limit_override: 100 }),
    100,
  );

  // VerifyFreeAccountModal renders clear verification messaging & limits
  const verifyHtml = renderToStaticMarkup(
    React.createElement(VerifyFreeAccountModal, {
      email: 'freeuser@example.com',
      onProceedToOtp: () => {},
      onSignOut: () => {},
    }),
  );
  assert.match(verifyHtml, /Verify Your Account to Continue/);
  assert.match(verifyHtml, /freeuser@example\.com/);
  assert.match(verifyHtml, /5 domains/);
  assert.match(verifyHtml, /10 domains/);
  assert.match(verifyHtml, /50 monitored domains/);
  assert.match(verifyHtml, /Verify Email with OTP/);

  // SQL migration enforces 5 Free / 50 Active Paid and service-role-only token hash table
  const sql = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'migrations', '20261219170000_paid_50_domain_limit_and_admin_verify_link.sql'),
    'utf8',
  );
  assert.match(sql, /v_free_limit constant integer := 5;/);
  assert.match(sql, /v_paid_limit constant integer := 50;/);
  assert.match(sql, /v_membership = 'PAID'/);
  assert.match(sql, /COALESCE\(v_verified_by_admin, false\) = true/);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS public\.email_verification_links/);
  assert.match(sql, /REVOKE ALL ON TABLE public\.email_verification_links FROM PUBLIC, anon, authenticated/);

  // Edge Function enforces verified admin, hashes token, logs audit, resets free only after delivery accepted
  const sendFn = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'functions', 'admin-send-verification', 'index.ts'),
    'utf8',
  );
  assert.match(sendFn, /callerRow\?\.role !== "admin"/);
  assert.match(sendFn, /sha256Hex\(rawToken\)/);
  assert.match(sendFn, /verification_link_sent/);
  assert.match(sendFn, /if \(emailAccepted && shouldResetFreeVerification\)/);

  // auth-otp consumes hashed link atomically
  const otpFn = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'functions', 'auth-otp', 'index.ts'),
    'utf8',
  );
  assert.match(otpFn, /if \(action === "VERIFY_LINK"\)/);
  assert.match(otpFn, /sha256Hex\(rawToken\)/);
  assert.match(otpFn, /\.is\("consumed_at", null\)/);

  // AdminPage shows Send Verify controls and Email Verified badge
  const adminSrc = fs.readFileSync(path.join(repoRoot, 'src', 'pages', 'AdminPage.tsx'), 'utf8');
  assert.match(adminSrc, /Send Verify Link/);
  assert.match(adminSrc, /Send Verify/);
  assert.match(adminSrc, /Email Verified/);
  assert.match(adminSrc, /Needs Verify/);
  assert.match(adminSrc, /adminSendVerificationLinks/);

  // App.tsx routes #verify-email and prompts FREE unverified members on next login
  const appSrc = fs.readFileSync(path.join(repoRoot, 'src', 'App.tsx'), 'utf8');
  assert.match(appSrc, /route\.page === 'verify-email'/);
  assert.match(appSrc, /<EmailLinkVerifyView/);
  assert.match(appSrc, /<VerifyFreeAccountModal/);
});

test('Expiry resets domain limit to 5 (ignoring stale overrides), SQL enforces 5/10/50, info@ is replaced with support@domainpulses.com, and ScreenshotConfigTab handles outdated Edge Functions', () => {
  const pastIso = new Date(Date.now() - 24 * 3600 * 1000).toISOString();

  // Expired accounts strictly reset to 5 even when a stale override was set previously
  assert.equal(
    getEffectiveDomainLimit({
      membership_status: 'EXPIRED',
      verified_by_admin: false,
      email_verified: true,
      paid_until: pastIso,
      domain_limit_override: 50,
    }),
    5,
  );
  assert.equal(
    getEffectiveDomainLimit({
      membership_status: 'PAID',
      verified_by_admin: true,
      email_verified: true,
      paid_until: pastIso,
      domain_limit_override: 50,
    }),
    5,
  );

  // SQL migration enforces 5 (no account / unverified / expired) / 10 (verified Free) / 50 (Active Paid)
  const sql = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'migrations', '20261219210000_domain_limits_5_10_50.sql'),
    'utf8',
  );
  assert.match(sql, /v_unverified_or_expired_limit constant integer := 5;/);
  assert.match(sql, /v_verified_free_limit constant integer := 10;/);
  assert.match(sql, /v_paid_limit constant integer := 50;/);
  assert.match(sql, /COALESCE\(v_email_verified, false\) = true/);
  assert.match(sql, /IF v_owner_id IS NULL THEN/);

  // Earlier migration updates founder email to support@domainpulses.com
  const sqlEmail = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'migrations', '20261219200000_free_10_paid_50_domain_limit_and_support_email.sql'),
    'utf8',
  );
  assert.match(sqlEmail, /support@domainpulses\.com/);

  // Footer, AboutPage, and LegalPages no longer contain info@domainpulses.com
  for (const rel of ['src/components/Footer.tsx', 'src/pages/AboutPage.tsx', 'src/pages/LegalPages.tsx']) {
    const content = fs.readFileSync(path.join(repoRoot, rel), 'utf8');
    assert.equal(content.includes('info@domainpulses.com'), false, `${rel} still contains info@domainpulses.com`);
    assert.equal(content.includes('support@domainpulses.com'), true, `${rel} missing support@domainpulses.com`);
  }

  // AdminPage renders verified filters, search, and bulk operations with confirmation
  const adminSrc = fs.readFileSync(path.join(repoRoot, 'src', 'pages', 'AdminPage.tsx'), 'utf8');
  assert.match(adminSrc, /Filter users by verification status/);
  assert.match(adminSrc, /Admins \(/);
  assert.match(adminSrc, /Email Verified \(/);
  assert.match(adminSrc, /Needs Verification \(/);
  assert.match(adminSrc, /Paid Verified \(/);
  assert.match(adminSrc, /setVerifyFilter\(\(prev\) => \(prev === 'admins' \? 'all' : 'admins'\)\)/);
  assert.match(adminSrc, /aria-pressed=\{active\}/);
  assert.match(adminSrc, /Set FREE/);
  assert.match(adminSrc, /Set PAID/);
  assert.match(adminSrc, /Set EXPIRED/);
  assert.match(adminSrc, /Reset Limit \(5\/10\)/);
  assert.match(adminSrc, /Confirm bulk action:/);
  assert.match(adminSrc, /does not support capture_test yet/);
  assert.match(adminSrc, /\/\^https\?:\\\/\\\/\/i\.test\(rawInput\)/);
});
