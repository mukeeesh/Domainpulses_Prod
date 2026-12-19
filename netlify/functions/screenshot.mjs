import crypto from 'node:crypto';
import dns from 'node:dns/promises';

const MAX_BYTES = 5 * 1024 * 1024;
const BLOCKED_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
  '169.254.169.254',
  '100.100.100.200',
]);

function isBlockedIp(ipRaw) {
  const ip = String(ipRaw || '').trim().toLowerCase();
  const ipv4 = ip.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      a >= 224
    );
  }
  const clean6 = ip.replace(/^\[|\]$/g, '');
  if (clean6 === '::' || clean6 === '::1' || clean6.startsWith('fe80:') || clean6.startsWith('fc') || clean6.startsWith('fd') || clean6.startsWith('ff')) {
    return true;
  }
  const mappedV4 = clean6.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mappedV4) return isBlockedIp(mappedV4[1]);
  return false;
}

async function validatePublicUrl(rawUrl) {
  const parsed = new URL(String(rawUrl || '').trim());
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only HTTP and HTTPS destinations are allowed.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('URLs with embedded credentials are blocked.');
  }
  const host = parsed.hostname.toLowerCase();
  if (!host || !host.includes('.') || BLOCKED_HOSTS.has(host) || host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.localhost')) {
    throw new Error('Blocked local or metadata hostname.');
  }
  if (/^[\d.]+$/.test(host) || host.includes(':')) {
    if (isBlockedIp(host)) throw new Error('Blocked private or loopback IP.');
    return parsed.toString();
  }
  const records = await dns.lookup(host, { all: true }).catch(() => []);
  for (const r of records) {
    if (isBlockedIp(r.address)) {
      throw new Error(`DNS resolved to blocked internal IP (${r.address}).`);
    }
  }
  return parsed.toString();
}

function timingSafeEquals(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export default async function handler(req) {
  if (req.method !== 'POST') {
    return Response.json({ captured: false, error: 'Method not allowed' }, { status: 405 });
  }

  const configuredSecret = (process.env.SCREENSHOT_API_KEY || '').trim();
  const providedSecret = (req.headers.get('x-screenshot-secret') || '').trim();
  if (!configuredSecret) {
    return Response.json({ captured: false, status: 'failed', error: 'SCREENSHOT_API_KEY is not configured in Netlify environment variables.' }, { status: 503 });
  }
  if (!timingSafeEquals(providedSecret, configuredSecret)) {
    return Response.json({ captured: false, status: 'failed', error: 'Unauthorized screenshot request.' }, { status: 401 });
  }

  let body = {};
  try {
    body = await req.json();
  } catch {
    return Response.json({ captured: false, status: 'failed', error: 'Invalid JSON request body.' }, { status: 400 });
  }

  const s1Key = (process.env.SCREENSHOTONE_ACCESS_KEY || '').trim();
  const s1Secret = (process.env.SCREENSHOTONE_SECRET_KEY || '').trim();
  if (body.mode === 'health') {
    return Response.json({
      ok: Boolean(s1Key),
      provider: 'screenshotone',
      has_screenshotone_key: Boolean(s1Key),
      has_screenshotone_secret: Boolean(s1Secret),
    });
  }

  const nowIso = new Date().toISOString();
  if (!s1Key) {
    return Response.json({
      captured: false,
      status: 'failed',
      captured_at: nowIso,
      error: 'SCREENSHOTONE_ACCESS_KEY is not configured in Netlify environment variables.',
    });
  }

  let targetUrl;
  try {
    targetUrl = await validatePublicUrl(body.url);
  } catch (err) {
    return Response.json({
      captured: false,
      status: 'failed',
      captured_at: nowIso,
      error: `SSRF check blocked target URL: ${err instanceof Error ? err.message : String(err)}`,
    });
  }

  try {
    const format = body.format === 'jpeg' ? 'jpeg' : 'png';
    const fullPage = Boolean(body.full_page);
    const apiUrl = new URL('https://api.screenshotone.com/take');
    apiUrl.searchParams.set('access_key', s1Key);
    apiUrl.searchParams.set('url', targetUrl);
    apiUrl.searchParams.set('format', format);
    apiUrl.searchParams.set('viewport_width', '1280');
    apiUrl.searchParams.set('viewport_height', '720');
    apiUrl.searchParams.set('full_page', fullPage ? 'true' : 'false');
    apiUrl.searchParams.set('cache', 'false');
    apiUrl.searchParams.set('timeout', '12');
    apiUrl.searchParams.set('ignore_host_errors', 'true');
    if (s1Secret) {
      const signature = crypto
        .createHmac('sha256', s1Secret)
        .update(apiUrl.searchParams.toString())
        .digest('hex');
      apiUrl.searchParams.set('signature', signature);
    }

    const resp = await fetch(apiUrl.toString(), {
      method: 'GET',
      headers: { 'X-Access-Key': s1Key },
      signal: AbortSignal.timeout(15000),
    });

    if (!resp.ok) {
      const txt = await resp.text();
      return Response.json({
        captured: false,
        status: 'failed',
        captured_at: new Date().toISOString(),
        error: `ScreenshotOne returned HTTP ${resp.status}: ${txt.slice(0, 180)}`,
      });
    }

    const buf = Buffer.from(await resp.arrayBuffer());
    if (buf.length > MAX_BYTES) {
      return Response.json({
        captured: false,
        status: 'failed',
        captured_at: new Date().toISOString(),
        error: `Screenshot exceeded 5 MiB size limit (${buf.length} bytes).`,
      });
    }
    const isValid = format === 'jpeg'
      ? buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff
      : buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47;
    if (!isValid) {
      return Response.json({
        captured: false,
        status: 'failed',
        captured_at: new Date().toISOString(),
        error: `ScreenshotOne returned invalid ${format.toUpperCase()} payload.`,
      });
    }

    return Response.json({
      captured: true,
      status: 'captured',
      format,
      mime_type: format === 'jpeg' ? 'image/jpeg' : 'image/png',
      image_base64: buf.toString('base64'),
      captured_at: new Date().toISOString(),
      error: null,
    });
  } catch (err) {
    return Response.json({
      captured: false,
      status: 'failed',
      captured_at: new Date().toISOString(),
      error: err instanceof Error ? err.message : String(err),
    });
  }
}
