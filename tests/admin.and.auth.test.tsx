import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

import {
  isActivePaidProfile,
  getEffectiveMembershipState,
  getMembershipBadgeLabel,
} from '../src/lib/membership.ts';
import { getFounderRoleTags, getFounderBioParagraphs } from '../src/lib/founderFormat.ts';
import { adminTreeUsersToCsv, adminTreeUsersToXlsx } from '../src/lib/adminTreeExport.ts';
import { AuthScreen } from '../src/components/AuthScreen.tsx';
import { CyberEmptyDashboard } from '../src/components/CyberEmptyDashboard.tsx';

const repoRoot = process.cwd();

test('Gold paid indicator strictly requires confirmed active paid backend state', () => {
  const futureIso = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
  const pastIso = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();

  // Confirmed active paid
  assert.equal(
    isActivePaidProfile({ membership_status: 'PAID', verified_by_admin: true, paid_until: futureIso }),
    true,
  );
  assert.equal(
    getMembershipBadgeLabel({ membership_status: 'PAID', verified_by_admin: true, paid_until: futureIso }),
    'PAID',
  );

  // Backend explicitly says not active paid -> deny gold styling
  assert.equal(
    isActivePaidProfile({
      membership_status: 'PAID',
      verified_by_admin: true,
      paid_until: futureIso,
      is_active_paid: false,
    }),
    false,
  );

  // Expired paid_until -> NOT active paid
  assert.equal(
    isActivePaidProfile({ membership_status: 'PAID', verified_by_admin: true, paid_until: pastIso }),
    false,
  );
  assert.equal(
    getEffectiveMembershipState({ membership_status: 'PAID', verified_by_admin: true, paid_until: pastIso }),
    'EXPIRED',
  );
  assert.equal(
    getMembershipBadgeLabel({ membership_status: 'PAID', verified_by_admin: true, paid_until: pastIso }),
    'EXPIRED',
  );

  // Unverified paid -> NOT active paid
  assert.equal(
    isActivePaidProfile({ membership_status: 'PAID', verified_by_admin: false, paid_until: futureIso }),
    false,
  );
  assert.equal(
    getEffectiveMembershipState({ membership_status: 'PAID', verified_by_admin: false, paid_until: futureIso }),
    'UNVERIFIED_PAID',
  );

  // Missing paid_until -> NOT active paid
  assert.equal(
    isActivePaidProfile({ membership_status: 'PAID', verified_by_admin: true, paid_until: null }),
    false,
  );

  // FREE, EXPIRED, null -> NOT active paid
  assert.equal(isActivePaidProfile({ membership_status: 'FREE', verified_by_admin: false, paid_until: null }), false);
  assert.equal(isActivePaidProfile({ membership_status: 'EXPIRED', verified_by_admin: false, paid_until: pastIso }), false);
  assert.equal(isActivePaidProfile(null), false);
  assert.equal(isActivePaidProfile(undefined), false);
});

test('App.tsx defaults to Dashboard, places single Sign In / Sign Up button beside profile, and guards admin routes', () => {
  const appSrc = fs.readFileSync(path.join(repoRoot, 'src', 'App.tsx'), 'utf8');

  // Unauthenticated visitors must NOT be redirected to a standalone full-page AuthScreen
  assert.equal(
    /if\s*\(\s*!session\s*\)\s*\{\s*return\s*<AuthScreen/.test(appSrc),
    false,
    'App.tsx must not replace the entire app with standalone AuthScreen when unauthenticated',
  );

  // Exactly one compact Sign In / Sign Up button in the header cluster, gated by !isAuthenticated (no Guest Mode button)
  const headerMatches = appSrc.match(/aria-label="Sign In \/ Sign Up"/g) ?? [];
  assert.equal(headerMatches.length, 1, 'Header must render exactly one Sign In / Sign Up button');
  assert.match(appSrc, /\{!isAuthenticated \? \(\s*<button[\s\S]*?aria-label="Sign In \/ Sign Up"/);
  assert.equal(appSrc.includes('Guest Mode'), false, 'Guest Mode dropdown must be removed');
  assert.equal(appSrc.includes("'Guest'"), false, 'Guest profile button label must be removed');

  // Export CSV and Export XLSX merged into a single Export dropdown menu
  assert.match(appSrc, /aria-haspopup="menu"[\s\S]*?<span>\{exporting \? 'Exporting\.\.\.' : 'Export'\}<\/span>/);
  assert.match(appSrc, /aria-label="Export options"[\s\S]*?Export CSV[\s\S]*?Export XLSX/);
  // Selection toolbar stays visible even when domain count is 0 (free/unauthenticated users)
  assert.equal(/\{\/\* Selection toolbar \*\/\}\s*\{domains\.length > 0 &&/.test(appSrc), false);

  // Reuses existing AuthScreen in modal mode (no duplicate auth system)
  assert.match(appSrc, /<AuthScreen[\s\S]*?\basModal\b/);

  // Gold profile styling only applied when isActivePaid (confirmed via isActivePaidProfile)
  assert.match(appSrc, /const isActivePaid = isAuthenticated && isActivePaidProfile\(profile\);/);
  assert.match(appSrc, /isActivePaid\s*\?\s*'border-gold-500/);

  // Email verification OTP gate remains enforced for authenticated sessions
  assert.match(appSrc, /if\s*\(\s*profile\?\.email_verified !== true\s*\)/);

  // Left sidebar auto-closes after 3s of inactivity (paused on hover, textarea focus, or bulk import)
  assert.match(appSrc, /if \(!sidebarOpen \|\| sidebarHovered \|\| sidebarInputFocused \|\| bulkLoading\) return;/);
  assert.match(appSrc, /setSidebarOpen\(false\);\s*\}, 3000\);/);

  // Admin route guarded strictly to authenticated verified admins
  assert.match(appSrc, /route\.page === 'admin' && \(!session \|\| !isAdmin\)/);
  assert.match(appSrc, /\{route\.page === 'admin' && isAdmin && \(/);

  // Hash route parsing supports admin user and domain detail paths
  assert.match(appSrc, /segments\[1\] === 'users'/);
  assert.match(appSrc, /segments\[3\] === 'domains'/);

  // Unauthenticated dashboard skips private domain & alert email fetches
  assert.match(appSrc, /if\s*\(\s*!isAuthenticated\s*\)\s*\{\s*setDomains\(\[\]\)/);
});

test('AuthScreen renders cleanly in modal mode with Sign in, Create account, and Close button', () => {
  const modalHtml = renderToStaticMarkup(
    React.createElement(AuthScreen, {
      asModal: true,
      onSuccess: () => { },
      onClose: () => { },
    }),
  );

  assert.match(modalHtml, /role="dialog"/);
  assert.match(modalHtml, /aria-modal="true"/);
  assert.match(modalHtml, /aria-label="Close authentication modal"/);
  assert.match(modalHtml, /Sign in/);
  assert.match(modalHtml, /Create account/);
  assert.match(modalHtml, /Forgot password\?/);
});

test('Admin monitoring SQL migration enforces verified is_admin(), revokes PUBLIC/anon, audits access, and hides header secrets', () => {
  const sql = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'migrations', '20261219120000_admin_monitoring_tree_and_audit.sql'),
    'utf8',
  );

  const rpcs = [
    'admin_log_access',
    'admin_list_monitoring_users',
    'admin_list_user_domains',
    'admin_get_user_monitoring_overview',
  ];

  for (const fn of rpcs) {
    assert.match(sql, new RegExp(`CREATE OR REPLACE FUNCTION public\\.${fn}\\(`, 'i'));
    assert.match(
      sql,
      new RegExp(`REVOKE EXECUTE ON FUNCTION public\\.${fn}\\([\\s\\S]*?FROM PUBLIC, anon`, 'i'),
      `${fn} must revoke execute from PUBLIC and anon`,
    );
    assert.match(
      sql,
      new RegExp(`GRANT EXECUTE ON FUNCTION public\\.${fn}\\([\\s\\S]*?TO authenticated`, 'i'),
      `${fn} must grant execute only to authenticated`,
    );
  }

  // Every admin RPC must check public.is_admin() and raise 42501
  const adminChecks = sql.match(/IF NOT public\.is_admin\(\) THEN/g) ?? [];
  assert.equal(adminChecks.length, 4, 'All 4 admin RPCs must verify public.is_admin()');
  const errCodes = sql.match(/USING ERRCODE = '42501'/g) ?? [];
  assert.equal(errCodes.length, 4, 'All 4 admin RPCs must fail closed with SQLSTATE 42501');

  // Active paid check enforces PAID + verified_by_admin + future paid_until
  assert.match(sql, /p_status = 'PAID'/);
  assert.match(sql, /COALESCE\(p_verified_by_admin, false\) = true/);
  assert.match(sql, /p_paid_until > now\(\)/);

  // Sensitive access logged to admin_audit_logs
  assert.match(sql, /INSERT INTO public\.admin_audit_logs/);
  assert.match(sql, /'admin_viewed_user_detail'/);

  // Never exposes OTP table, encrypted passwords, or raw custom_headers values
  assert.equal(/email_verification_otps|encrypted_password/i.test(sql), false);
  assert.match(sql, /jsonb_object_keys\(d\.custom_headers\)/);

  // Frontend never exposes service role key or bypasses RLS on permission errors
  const adminApiSrc = fs.readFileSync(path.join(repoRoot, 'src', 'lib', 'adminMonitoringApi.ts'), 'utf8');
  assert.equal(/service_role|SUPABASE_SERVICE_ROLE_KEY/i.test(adminApiSrc), false);
  assert.match(adminApiSrc, /if \(code === '42501' \|\| msg\.includes\('not authorized'\)/);
  assert.match(adminApiSrc, /custom_headers: null/);
});

test('AdminPage, AdminMonitoringTree, and AdminUserDetailPage enforce admin guard and never contain mock data', () => {
  const adminPageSrc = fs.readFileSync(path.join(repoRoot, 'src', 'pages', 'AdminPage.tsx'), 'utf8');
  const treeSrc = fs.readFileSync(path.join(repoRoot, 'src', 'components', 'AdminMonitoringTree.tsx'), 'utf8');
  const userDetailSrc = fs.readFileSync(path.join(repoRoot, 'src', 'components', 'AdminUserDetailPage.tsx'), 'utf8');
  const domainPanelSrc = fs.readFileSync(path.join(repoRoot, 'src', 'components', 'AdminDomainDetailPanel.tsx'), 'utf8');

  // Defence-in-depth guard inside AdminPage
  assert.match(adminPageSrc, /if \(!isAdmin\)/);

  // Tree hierarchy nodes present
  for (const label of [
    'DomainPulses',
    'Users',
    'Account information',
    'Subscription information',
    'Monitored domains',
    'Network monitoring status',
    'HTTP monitoring status',
    'SSL certificate status',
    'Website availability',
    'Uptime information',
    'Downtime and recovery history',
    'Incident history',
    'Screenshot evidence',
    'Email alert history',
    'Domain intelligence information',
    'Last monitoring check',
    'Monitoring configuration',
  ]) {
    assert.ok(treeSrc.includes(label), `Tree must contain hierarchy label: ${label}`);
  }

  // Admin domain panel must not embed DomainIntelPanel (which reads caller's own alert email/keywords)
  assert.equal(domainPanelSrc.includes('DomainIntelPanel'), false);
  assert.equal(userDetailSrc.includes('DomainIntelPanel'), false);

  // Honest disclosure about absence of separate invoice ledger table
  assert.match(userDetailSrc, /No separate payment\/invoice ledger table exists/);

  // Zero hardcoded mock users/domains/passwords
  assert.equal(/mockUser|fakeDomain|dummyData|john\.doe@example\.com/i.test(treeSrc + userDetailSrc + domainPanelSrc), false);
});

test('EmailAlertsPage and TicketsPage gate unauthenticated visitors cleanly without firing queries', () => {
  const alertsSrc = fs.readFileSync(path.join(repoRoot, 'src', 'pages', 'EmailAlertsPage.tsx'), 'utf8');
  const ticketsSrc = fs.readFileSync(path.join(repoRoot, 'src', 'pages', 'TicketsPage.tsx'), 'utf8');
  assert.match(alertsSrc, /if \(!session\)/);
  assert.match(ticketsSrc, /if \(!session\)/);
});

test('User profile dropdown integrates Settings button & UserSettingsModal without duplicating Dashboard popover', () => {
  const appSrc = fs.readFileSync(path.join(repoRoot, 'src', 'App.tsx'), 'utf8');
  const settingsSrc = fs.readFileSync(path.join(repoRoot, 'src', 'components', 'UserSettingsModal.tsx'), 'utf8');

  // Shell profile dropdown includes domain quota badge, dedicated Settings button, and mounts UserSettingsModal
  assert.match(appSrc, /Domains: \{domainCount\}\/\{effectiveDomainLimit\}/);
  assert.match(appSrc, /setSettingsModalOpen\(true\)/);
  assert.match(appSrc, /<UserSettingsModal[\s\S]*?onProfileUpdated=\{refreshProfile\}/);

  // Duplicate Dashboard sub-bar Console alert email popover removed
  assert.equal(appSrc.includes('Console alert email'), false);
  assert.equal(appSrc.includes('settingsEmailDraft'), false);

  // UserSettingsModal respects column-level UPDATE grant, alert settings reuse, paid gold rule, and lock state
  assert.match(settingsSrc, /\.update\(\{\s*full_name: trimmed \|\| null,\s*updated_at:/);
  assert.match(settingsSrc, /getAlertSettings\(\)/);
  assert.match(settingsSrc, /saveAlertSettings\(/);
  assert.match(settingsSrc, /sendTestAlertEmail\(/);
  assert.match(settingsSrc, /isActivePaidProfile\(profile\)/);
  assert.match(settingsSrc, /alertsLocked/);
});

test('Founder formatter strips duplicate name segment and repeated bio headline line', () => {
  const fullName = 'Mukesh Gupta';
  const title = 'Mukesh Gupta | Founder, DomainPulses | Cybersecurity Professional';
  const bio =
    'Mukesh Gupta | Founder, DomainPulses | Cybersecurity Professional\n\nFirst paragraph.\n\nSecond paragraph.';

  assert.deepEqual(getFounderRoleTags(title, fullName), [
    'Founder, DomainPulses',
    'Cybersecurity Professional',
  ]);
  assert.deepEqual(getFounderBioParagraphs(bio, title, fullName), [
    'First paragraph.',
    'Second paragraph.',
  ]);
  // Also strips if bio starts with just the role tags joined by |
  assert.deepEqual(
    getFounderBioParagraphs('Founder, DomainPulses | Cybersecurity Professional\n\nBody text.', title, fullName),
    ['Body text.'],
  );
  // Leaves unrelated first line untouched
  assert.deepEqual(
    getFounderBioParagraphs('Intro line.\n\nSecond line.', title, fullName),
    ['Intro line.', 'Second line.'],
  );
});

test('CyberEmptyDashboard renders futuristic SOC modules and radar HUD for guest and empty authenticated states', () => {
  const guestHtml = renderToStaticMarkup(
    React.createElement(CyberEmptyDashboard, {
      guest: true,
      domainLimit: 5,
      onPrimaryAction: () => { },
      onSecondaryAction: () => { },
    }),
  );
  assert.match(guestHtml, /Welcome to/);
  assert.match(guestHtml, /Radar Scope/);
  assert.match(guestHtml, /animate-radar-sweep/);
  assert.match(guestHtml, /MOD-01/);
  assert.match(guestHtml, /MOD-06/);
  assert.match(guestHtml, /Get Started/);
  assert.match(guestHtml, /Create Account/);
  assert.match(guestHtml, /Free: 5 · Account: 10/);
  assert.equal(/No Account/i.test(guestHtml), false);
  assert.equal(/PAID/i.test(guestHtml), false);

  const authHtml = renderToStaticMarkup(
    React.createElement(CyberEmptyDashboard, {
      guest: false,
      domainLimit: 5,
      onPrimaryAction: () => { },
    }),
  );
  assert.match(authHtml, /Monitoring Console/);
  assert.match(authHtml, /Add Your First Domain/);
  assert.match(authHtml, /0 \/ 5 Domains/);
});

test('AdminMonitoringTree summary tiles filter results and export CSV/XLSX safely', () => {
  const treeSrc = fs.readFileSync(path.join(repoRoot, 'src', 'components', 'AdminMonitoringTree.tsx'), 'utf8');
  assert.match(treeSrc, /aria-pressed=\{active\}/);
  assert.match(treeSrc, /aria-label="Export tree options"/);
  assert.match(treeSrc, /Export CSV/);
  assert.match(treeSrc, /Export XLSX/);
  assert.match(treeSrc, /domainStatus: f\.domainStatus === 'online' \? 'all' : 'online'/);
  assert.match(treeSrc, /domainStatus: f\.domainStatus === 'offline' \? 'all' : 'offline'/);
  assert.match(treeSrc, /monitoringStatus:/);
  assert.match(treeSrc, /matchesUserSearch\(targetUser, filters\.search\)/);
  assert.match(treeSrc, /Show all \{u\.total_domains\} domain/);

  const adminApiSrc = fs.readFileSync(path.join(repoRoot, 'src', 'lib', 'adminMonitoringApi.ts'), 'utf8');
  assert.match(adminApiSrc, /let userMatchesSearch = false;/);

  const searchFixSql = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'migrations', '20261219220000_fix_admin_user_domains_search.sql'),
    'utf8',
  );
  assert.match(searchFixSql, /v_user_matches_search boolean := false;/);
  assert.match(searchFixSql, /OR COALESCE\(v_user_matches_search, false\)/);

  const intelSrc = fs.readFileSync(path.join(repoRoot, 'src', 'components', 'DomainIntelPanel.tsx'), 'utf8');
  assert.match(intelSrc, /<BrandWatchTab domain=\{domain\} \/>/);
  assert.match(intelSrc, /Auto-scans &amp; alerts every 30 min/);
  assert.equal(intelSrc.includes('Auto-scans every 6 hours'), false);
  assert.match(intelSrc, /runBrandWatch\(targetKeyword\)/);

  const cronSql = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'migrations', '20261219230000_brand_watch_every_30_min.sql'),
    'utf8',
  );
  assert.match(cronSql, /cron\.unschedule\('brand-watch-every-6-hours'\)/);
  assert.match(cronSql, /'brand-watch-every-30-min'/);
  assert.match(cronSql, /'\*\/30 \* \* \* \*'/);

  const sortSql = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'migrations', '20261219240000_sort_paid_users_first.sql'),
    'utf8',
  );
  assert.match(sortSql, /ORDER BY is_active_paid DESC, created_at DESC, email ASC/);
  assert.match(adminApiSrc, /function sortActivePaidFirst/);
  assert.match(adminApiSrc, /function sortAdminUsers/);
  assert.match(treeSrc, /aria-label="Sort users"/);
  assert.match(treeSrc, /Created: \{formatTimestampShort\(u\.created_at, timeZone\)\}/);
  assert.match(treeSrc, /Verified: \$\{formatTimestampShort\(u\.email_verified_at, timeZone\)\}/);
  const adminPageSrc = fs.readFileSync(path.join(repoRoot, 'src', 'pages', 'AdminPage.tsx'), 'utf8');
  assert.match(adminPageSrc, /aria-label="Sort members"/);
  assert.match(adminPageSrc, /sortAdminUsers\(/);

  const sampleUser = {
    id: '00000000-0000-0000-0000-000000000001',
    email: 'alice@example.com',
    full_name: '=SUM(A1:A2)',
    role: 'customer' as const,
    membership_status: 'PAID' as const,
    paid_until: new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString(),
    verified_by_admin: true,
    verified_at: null,
    is_active_paid: true,
    email_verified: true,
    org_domain_verified: false,
    org_domain: null,
    total_domains: 12,
    online_domains: 10,
    offline_domains: 2,
    warning_domains: 1,
    pending_domains: 0,
    paused_domains: 0,
    active_monitoring_domains: 12,
    ssl_active_count: 10,
    ssl_expiring_count: 1,
    ssl_expired_count: 1,
    ssl_missing_or_failed_count: 0,
    open_incidents_count: 2,
    total_incidents_count: 4,
    last_checked_at: null,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  };

  const csv = adminTreeUsersToCsv([sampleUser]);
  assert.match(csv, /Account ID,Full Name,Email/);
  assert.match(csv, /'=SUM\(A1:A2\)/);
  assert.match(csv, /,50,/);
  assert.match(csv, /alice@example\.com/);

  const xlsxBuf = adminTreeUsersToXlsx([sampleUser]);
  const xlsxXml = new TextDecoder().decode(xlsxBuf);
  assert.match(xlsxXml, /<Worksheet ss:Name="Users Monitoring Tree">/);
  assert.match(xlsxXml, /'=SUM\(A1:A2\)/);
  assert.match(xlsxXml, /alice@example\.com/);
});
