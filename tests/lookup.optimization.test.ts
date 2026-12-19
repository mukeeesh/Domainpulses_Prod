import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import {
  clearDomainIntelCache,
  getCachedDomainIntel,
  setCachedDomainIntel,
} from '../src/lib/api.ts';
import type { DomainIntel } from '../src/lib/supabase.ts';

const repoRoot = process.cwd();

test('lookup cache stores hits and misses and clears cleanly', () => {
  clearDomainIntelCache();
  assert.equal(getCachedDomainIntel('dom-1'), undefined);

  setCachedDomainIntel('dom-1', null);
  assert.equal(getCachedDomainIntel('dom-1'), null);

  const sample: DomainIntel = {
    id: 'intel-1',
    domain_id: 'dom-1',
    domain_name: 'example.com',
    user_id: 'user-1',
    whois: null,
    dns_records: null,
    network_whois: null,
    service_scan: null,
    traceroute: null,
    reputation: null,
    site_preview: null,
    parked_check: null,
    error: null,
    updated_at: new Date().toISOString(),
  };

  setCachedDomainIntel('dom-1', sample);
  assert.deepEqual(getCachedDomainIntel('dom-1'), sample);

  clearDomainIntelCache();
  assert.equal(getCachedDomainIntel('dom-1'), undefined);
});

test('domain-lookup edge function flattens waterfall and defers screenshots off critical path', () => {
  const fnSrc = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'functions', 'domain-lookup', 'index.ts'),
    'utf8',
  );

  assert.match(fnSrc, /const SITE_PREVIEW_MAX_BYTES = 200_000/);
  assert.match(fnSrc, /async function readTextPrefix/);
  assert.match(fnSrc, /if \(opts\?\.includeScreenshot && opts\.adminClient\)/);
  assert.match(fnSrc, /if \(screenshotOnly\)/);
  assert.match(fnSrc, /if \(!mentionsBrand && distToBrand > 5\)/);
  assert.match(fnSrc, /const networkWhoisPromise = dnsPromise\.then/);
  assert.match(fnSrc, /const ipRepPromise = dnsPromise\.then/);
  assert.match(fnSrc, /const apiVoidParkedPromise = apiVoidKey/);
  assert.match(fnSrc, /const apiVoidSslPromise = apiVoidKey/);
  assert.match(fnSrc, /\(!vtKey && cachedRep\?\.status === "unavailable"\)/);
  assert.equal(fnSrc.includes('const networkWhois = await fetchNetworkWhois(dns);'), false);
});

test('frontend uses parallel lookups, batch intel/signed-URL prefetches, and instant cache hydration', () => {
  const apiSrc = fs.readFileSync(path.join(repoRoot, 'src', 'lib', 'api.ts'), 'utf8');
  const appSrc = fs.readFileSync(path.join(repoRoot, 'src', 'App.tsx'), 'utf8');
  const cardSrc = fs.readFileSync(path.join(repoRoot, 'src', 'components', 'DomainCard.tsx'), 'utf8');
  const detailSrc = fs.readFileSync(path.join(repoRoot, 'src', 'components', 'DomainDetail.tsx'), 'utf8');
  const panelSrc = fs.readFileSync(path.join(repoRoot, 'src', 'components', 'DomainIntelPanel.tsx'), 'utf8');

  assert.match(apiSrc, /const MAX_CONCURRENT_LOOKUPS = 5/);
  assert.match(apiSrc, /export async function fetchDomainIntelBatch/);
  assert.match(apiSrc, /export async function getIncidentScreenshotSignedUrlsBatch/);
  assert.match(apiSrc, /export async function captureSitePreviewScreenshot/);
  assert.match(apiSrc, /include_screenshot: options\.includeScreenshot === true/);

  assert.match(appSrc, /fetchDomainIntelBatch\(data\.map/);
  assert.match(appSrc, /getIncidentScreenshotSignedUrlsBatch\(shotPaths\)/);
  assert.match(appSrc, /await Promise\.allSettled\(\[lookupsPromise, runChecks\(\)\]\)/);
  assert.match(appSrc, /const \[intelResult, checkResult\] = await Promise\.allSettled/);

  assert.match(cardSrc, /getCachedDomainIntel\(domain\.id\)/);
  assert.match(cardSrc, /getCachedSignedUrl\(domain\.recovery_screenshot_path\)/);
  assert.match(cardSrc, /executeIntelLookup\(Boolean\(intel \|\| intelError\)\)/);

  assert.match(detailSrc, /getCachedDomainIntel\(domain\.id\)/);
  assert.match(panelSrc, /getCachedDomainIntel\(domain\.id\)/);
  assert.match(panelSrc, /captureSitePreviewScreenshot\(domain\)/);
});

test('domain deletion batches deletes, handles guest domains locally, and updates UI optimistically', () => {
  const apiSrc = fs.readFileSync(path.join(repoRoot, 'src', 'lib', 'api.ts'), 'utf8');
  const appSrc = fs.readFileSync(path.join(repoRoot, 'src', 'App.tsx'), 'utf8');

  assert.match(apiSrc, /export async function deleteDomains/);
  assert.match(apiSrc, /export function removeCachedDomainIntel/);
  assert.match(apiSrc, /\.delete\(\)\s*\.in\('id', uniqueIds\)\s*\.select\('id, name'\)/);

  assert.match(appSrc, /id\.startsWith\('guest-'\)/);
  assert.match(appSrc, /await deleteDomains\(persistedIds\)/);
  assert.match(appSrc, /userFacingError\(err, 'Bulk removal failed'\)/);
  assert.equal(appSrc.includes('await deleteDomain(id);'), false);
});
