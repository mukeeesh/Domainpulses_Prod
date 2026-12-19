import { build } from 'esbuild';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const tmpDir = fs.mkdtempSync(path.join(repoRoot, '.tmp-tests-'));

try {
  const entryPoints = [
    path.join(repoRoot, 'tests', 'security.otp.test.ts'),
    path.join(repoRoot, 'tests', 'dashboard.ui.test.tsx'),
    path.join(repoRoot, 'tests', 'admin.and.auth.test.tsx'),
    path.join(repoRoot, 'tests', 'domain-limit.test.tsx'),
    path.join(repoRoot, 'tests', 'screenshot.dp025.test.ts'),
    path.join(repoRoot, 'tests', 'lookup.optimization.test.ts'),
  ];

  const outFiles = [];
  for (const entry of entryPoints) {
    const outFile = path.join(tmpDir, `${path.basename(entry)}.mjs`);
    await build({
      entryPoints: [entry],
      outfile: outFile,
      bundle: true,
      platform: 'node',
      format: 'esm',
      target: 'node22',
      jsx: 'automatic',
      alias: {
        '@': path.join(repoRoot, 'src'),
      },
      define: {
        'import.meta.env.VITE_SUPABASE_URL': JSON.stringify('https://example.supabase.co'),
        'import.meta.env.VITE_SUPABASE_ANON_KEY': JSON.stringify('anon-test-key'),
      },
      packages: 'external',
    });
    outFiles.push(outFile);
  }

  const res = spawnSync(process.execPath, ['--test', ...outFiles], {
    cwd: repoRoot,
    stdio: 'inherit',
  });
  process.exitCode = res.status ?? 1;
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
