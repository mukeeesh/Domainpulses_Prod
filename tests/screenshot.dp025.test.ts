import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const repoRoot = process.cwd();

test('DP-025: Playwright service runs non-root with sandbox, cleanup, PNG/JPEG, full_page, and SSRF protection', () => {
  const dockerfile = fs.readFileSync(
    path.join(repoRoot, 'services', 'screenshot-service', 'Dockerfile'),
    'utf8',
  );
  const compose = fs.readFileSync(
    path.join(repoRoot, 'services', 'screenshot-service', 'docker-compose.yml'),
    'utf8',
  );
  const py = fs.readFileSync(
    path.join(repoRoot, 'services', 'screenshot-service', 'main.py'),
    'utf8',
  );

  // Non-root user, sandbox enabled by default, healthcheck present
  assert.match(dockerfile, /USER pwuser/);
  assert.match(dockerfile, /PLAYWRIGHT_NO_SANDBOX=0/);
  assert.match(dockerfile, /HEALTHCHECK/);

  // Container isolation & resource limits
  assert.match(compose, /shm_size:/);
  assert.match(compose, /read_only:\s*true/);
  assert.match(compose, /no-new-privileges:true/);
  assert.match(compose, /cap_drop:\s*\r?\n\s*-\s*ALL/);
  assert.match(compose, /memory:\s*2G/);

  // Python service capabilities & security guards
  assert.match(py, /format:\s*Literal\["png",\s*"jpeg"\]/);
  assert.match(py, /full_page:\s*bool/);
  assert.match(py, /CAPTURE_SEMAPHORE/);
  assert.match(py, /finally:/);
  assert.match(py, /await browser\.close\(\)/);
  assert.match(py, /browser_available/);
  assert.match(py, /route_guard/);
  assert.match(py, /169\.254\.169\.254/);
  assert.match(py, /100\.64\.0\.0\/10/);
  assert.match(py, /metadata\.google\.internal/);
  assert.match(py, /hmac\.compare_digest/);
});

test('DP-025: Edge Functions use Playwright primary, optional signed ScreenshotOne fallback, and unique evidence paths', () => {
  const sharedSrc = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'functions', '_shared', 'screenshot.ts'),
    'utf8',
  );
  const adminFnSrc = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'functions', 'admin-screenshot-config', 'index.ts'),
    'utf8',
  );
  const netlifyFnSrc = fs.readFileSync(
    path.join(repoRoot, 'netlify', 'functions', 'screenshot.mjs'),
    'utf8',
  );

  // Primary = Playwright, fallback = ScreenshotOne (only when enabled)
  const pwIdx = sharedSrc.indexOf('tryPlaywrightPrimary(');
  const s1Idx = sharedSrc.indexOf('tryScreenshotOneFallback(');
  assert.ok(pwIdx > 0 && s1Idx > pwIdx, 'Playwright must run before ScreenshotOne fallback');
  assert.match(sharedSrc, /readFallbackEnabled\(admin\)/);
  assert.match(sharedSrc, /buildSignedScreenshotOneUrl/);
  assert.match(sharedSrc, /SCREENSHOTONE_SECRET_KEY/);
  assert.match(sharedSrc, /isJpegSignature/);
  assert.match(sharedSrc, /buildUniqueScreenshotPath/);
  assert.match(sharedSrc, /crypto\.randomUUID\(\)/);
  assert.match(sharedSrc, /upsert:\s*false/);
  assert.match(sharedSrc, /198 && \(b === 18 \|\| b === 19\)/);
  assert.match(sharedSrc, /quotaExhausted = code === "screenshots_limit_reached"/);

  // Admin function exposes status, test_connection, capture_test, set_fallback_enabled and enforces admin role
  assert.match(adminFnSrc, /role !== "admin"/);
  assert.match(adminFnSrc, /"test_connection"/);
  assert.match(adminFnSrc, /"capture_test"/);
  assert.match(adminFnSrc, /"set_fallback_enabled"/);
  assert.match(adminFnSrc, /fallback_has_secret_key/);

  // Netlify proxy supports optional HMAC signing + PNG/JPEG + full_page
  assert.match(netlifyFnSrc, /SCREENSHOTONE_SECRET_KEY/);
  assert.match(netlifyFnSrc, /createHmac\('sha256'/);
  assert.match(netlifyFnSrc, /full_page/);
});

test('DP-025: SQL migration, Admin Panel UI, and repository remain free of hardcoded API keys', () => {
  const sql = fs.readFileSync(
    path.join(repoRoot, 'supabase', 'migrations', '20261219190000_playwright_primary_screenshot_provider.sql'),
    'utf8',
  );
  assert.match(sql, /fallback_enabled boolean NOT NULL DEFAULT true/);
  assert.match(sql, /browser_available boolean/);
  assert.match(sql, /avg_capture_duration_ms integer/);
  assert.match(sql, /storage_bytes_used bigint/);
  assert.match(sql, /provider = 'playwright'/);
  assert.match(sql, /fallback_provider = 'screenshotone'/);
  assert.match(sql, /REVOKE INSERT, UPDATE, DELETE ON TABLE public\.screenshot_provider_config FROM PUBLIC, anon, authenticated/);

  const adminSrc = fs.readFileSync(path.join(repoRoot, 'src', 'pages', 'AdminPage.tsx'), 'utf8');
  assert.match(adminSrc, /Self-Hosted Playwright/);
  assert.match(adminSrc, /Refresh Status/);
  assert.match(adminSrc, /Test Connection/);
  assert.match(adminSrc, /Capture Test Screenshot/);
  assert.match(adminSrc, /Enable Fallback|Disable Fallback/);
  assert.match(adminSrc, /Browser:/);
  assert.match(adminSrc, /Storage:/);

  // Confirm pasted keys are NEVER hardcoded anywhere in code/config/docs
  const forbidden = ['73a3a11f3a94b8d8191a58427b08c092', '5225ea897986cfd0fd9031d0bae35747a8c2f7d6c51e0883a6b71addd3ce5ddd'];
  const checkFiles = [
    path.join(repoRoot, 'supabase', 'functions', '_shared', 'screenshot.ts'),
    path.join(repoRoot, 'supabase', 'functions', 'admin-screenshot-config', 'index.ts'),
    path.join(repoRoot, 'netlify', 'functions', 'screenshot.mjs'),
    path.join(repoRoot, 'services', 'screenshot-service', 'main.py'),
    path.join(repoRoot, 'services', 'screenshot-service', 'README.md'),
    path.join(repoRoot, 'services', 'screenshot-service', 'Dockerfile'),
    path.join(repoRoot, 'services', 'screenshot-service', 'docker-compose.yml'),
    path.join(repoRoot, 'services', 'screenshot-service', '.env.example'),
    path.join(repoRoot, 'src', 'pages', 'AdminPage.tsx'),
    path.join(repoRoot, 'src', 'lib', 'api.ts'),
    path.join(repoRoot, 'src', 'lib', 'supabase.ts'),
  ];
  for (const file of checkFiles) {
    const content = fs.readFileSync(file, 'utf8');
    for (const secret of forbidden) {
      assert.equal(content.includes(secret), false, `Secret leaked into ${file}`);
    }
  }
});
