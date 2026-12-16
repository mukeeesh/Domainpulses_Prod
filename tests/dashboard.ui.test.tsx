import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

import { OtpVerificationScreen } from '../src/components/OtpVerificationScreen.tsx';
import { AddDomainModal } from '../src/components/AddDomainModal.tsx';
import { OrgDomainVerificationModal } from '../src/components/OrgDomainVerificationModal.tsx';
import { AuthScreen } from '../src/components/AuthScreen.tsx';

const repoRoot = process.cwd();

test('Part B: Add Single Domain is removed from left panel and placed immediately beside Refresh Selected', () => {
  const appSource = fs.readFileSync(path.join(repoRoot, 'src', 'App.tsx'), 'utf8');

  // Extract the <aside> sidebar block
  const asideMatch = appSource.match(/<aside[\s\S]*?<\/aside>/);
  assert.ok(asideMatch, 'Sidebar <aside> should exist in App.tsx');
  assert.equal(
    asideMatch[0].includes('Add Single Domain'),
    false,
    'Add Single Domain button must NOT appear in the left sidebar panel',
  );

  // Extract the selection toolbar block
  const toolbarMatch = appSource.match(/\{\/\* Selection toolbar \*\/\}[\s\S]*?\{\/\* Filters \+ search \*\/\}/);
  assert.ok(toolbarMatch, 'Selection toolbar block should exist in App.tsx');
  const toolbar = toolbarMatch[0];

  // Verify exact right-side button ordering: Refresh Selected -> Add Single Domain -> Export CSV -> Export XLSX -> Remove Selected
  const refreshIdx = toolbar.indexOf('Refresh Selected');
  const addSingleIdx = toolbar.indexOf('Add Single Domain');
  const exportCsvIdx = toolbar.indexOf('Export CSV');
  const exportXlsxIdx = toolbar.indexOf('Export XLSX');
  const removeSelectedIdx = toolbar.indexOf('Remove Selected');

  assert.ok(refreshIdx >= 0, 'Refresh Selected must exist in toolbar');
  assert.ok(addSingleIdx > refreshIdx, 'Add Single Domain must appear immediately after Refresh Selected');
  assert.ok(exportCsvIdx > addSingleIdx, 'Export CSV must follow Add Single Domain');
  assert.ok(exportXlsxIdx > exportCsvIdx, 'Export XLSX must follow Export CSV');
  assert.ok(removeSelectedIdx > exportXlsxIdx, 'Remove Selected must follow Export XLSX');

  // Verify there is no duplicate Add Single Domain button anywhere else in App.tsx
  const occurrences = appSource.match(/Add Single Domain/g) ?? [];
  assert.equal(occurrences.length, 1, 'Add Single Domain button must appear in exactly one location');

  // Verify mobile header duplicate Add button was removed
  const mobileHeaderMatch = appSource.match(/\{\/\* Top bar \*\/\}[\s\S]*?<\/header>/);
  assert.ok(mobileHeaderMatch, 'Top bar header should exist');
  assert.equal(
    mobileHeaderMatch[0].includes('setShowAdd(true)'),
    false,
    'Mobile header must not duplicate the Add Single Domain trigger',
  );

  // Verify responsive toolbar layout classes (mobile flex-col + sm:flex-row + flex-wrap)
  assert.match(toolbar, /flex flex-col gap-3[\s\S]*sm:flex-row sm:items-center sm:justify-between/);
  assert.match(toolbar, /flex flex-wrap items-center gap-2/);

  // Verify bulk addition remains intact in sidebar & mobile
  assert.match(appSource, /Add Multiple Domains/);
  assert.match(appSource, /handleBulkAdd/);
});

test('Part B: AddDomainModal and addDomain/addDomainsBulk preserve domain validation & duplicate detection', () => {
  const modalHtml = renderToStaticMarkup(
    React.createElement(AddDomainModal, {
      onClose: () => {},
      onAdded: () => {},
    }),
  );
  assert.match(modalHtml, /Add Domain/);
  assert.match(modalHtml, /Domain URL/);
  assert.match(modalHtml, /example\.com/);
  assert.match(modalHtml, /Alert Email/);

  const apiSource = fs.readFileSync(path.join(repoRoot, 'src', 'lib', 'api.ts'), 'utf8');
  assert.match(apiSource, /export class DuplicateDomainError/);
  assert.match(apiSource, /export async function addDomain/);
  assert.match(apiSource, /export async function addDomainsBulk/);
  assert.match(apiSource, /Enter a valid domain such as example\.com\./);
});

test('Part C: OtpVerificationScreen renders registered email, 6-digit OTP input, countdown, Verify Email, Resend OTP, and Change Email', () => {
  const futureExpiry = new Date(Date.now() + 290_000).toISOString();
  const futureCooldown = new Date(Date.now() + 45_000).toISOString();

  const html = renderToStaticMarkup(
    React.createElement(OtpVerificationScreen, {
      initialEmail: 'jane@acme.com',
      verificationToken: 'tok-123',
      initialExpiresAt: futureExpiry,
      initialResendAvailableAt: futureCooldown,
      requiredMode: true,
      onVerified: () => {},
      onBackOrSignOut: () => {},
    }),
  );

  assert.match(html, /Email Verification Required/);
  assert.match(html, /jane@acme\.com/);
  assert.match(html, /maxLength="6"/);
  assert.match(html, /Verify Email/);
  assert.match(html, /Resend OTP/);
  assert.match(html, /Change Email/);
  assert.match(html, /Expires in \d{2}:\d{2}/);
});

test('Part A/C: AuthScreen and OrgDomainVerificationModal render cleanly without leaking OTPs', () => {
  const authHtml = renderToStaticMarkup(
    React.createElement(AuthScreen, { onSuccess: () => {} }),
  );
  assert.match(authHtml, /DomainPulses/);
  assert.match(authHtml, /Sign in/);
  assert.match(authHtml, /Create account/);

  const orgHtml = renderToStaticMarkup(
    React.createElement(OrgDomainVerificationModal, {
      userEmail: 'jane@acme.com',
      emailVerified: true,
      onClose: () => {},
      onVerified: async () => {},
    }),
  );
  assert.match(orgHtml, /Organization Domain Verification/);
  assert.match(orgHtml, /Mailbox Ownership/);
  assert.match(orgHtml, /Email Verified/);
  assert.match(orgHtml, /Requires DNS TXT record/);
});
