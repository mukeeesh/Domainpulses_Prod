# DomainPulses Self-Hosted Playwright Screenshot Service (DP-025)

FastAPI + headless Chromium microservice deployed as the **primary** screenshot engine for DomainPulses incident outage and recovery captures.

> Note: Self-hosted Chromium removes third-party per-screenshot API quotas, but capture throughput is still bounded by host CPU, RAM, and bandwidth (recommend at least 2 vCPU / 2 GB RAM for 3 concurrent captures).

## Security Design

- Runs as non-root `pwuser` with read-only root filesystem, `cap_drop: ALL`, `no-new-privileges:true`, and Chromium sandbox enabled by default (`PLAYWRIGHT_NO_SANDBOX=0`).
- SSRF guard validates protocols (`http`/`https` only), rejects embedded credentials, blocks localhost/private/link-local/CGNAT/metadata IPs (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `169.254.169.254`, `::1`, `fc00::/7`, `fe80::/10`, `::ffff:*`), resolves DNS freshly, and re-validates redirects and subresources.
- Browser container never receives Supabase keys, database URLs, or ScreenshotOne keys — only `SCREENSHOT_API_KEY` for authenticating Edge Function requests.
- Enforces concurrency limits, navigation timeouts, cumulative response-size limits, 5 MiB image cap, and `try/finally` browser/context cleanup.

## Deploy with Docker Compose

```bash
cd services/screenshot-service
cp .env.example .env
# Edit .env with a strong random SCREENSHOT_API_KEY (e.g. openssl rand -hex 32)
docker compose up -d --build
```

Verify health locally:

```bash
curl http://127.0.0.1:8080/health
```

Put a TLS reverse proxy (Caddy, Nginx, Cloudflare Tunnel, or managed ingress on Railway / Fly.io / Cloud Run / Render) in front of port `8080` so Supabase Edge Functions call it over HTTPS.

## Configure Supabase Edge Function Secrets

Do **NOT** put any screenshot secrets in frontend `.env` or Vite `VITE_*` variables. Set them strictly in **Supabase Dashboard → Edge Functions → Secrets** (or via CLI):

```bash
# Primary: Self-hosted Playwright service
npx supabase secrets set SCREENSHOT_SERVICE_URL=https://screenshot.yourdomain.com/capture
npx supabase secrets set SCREENSHOT_API_KEY=<same-secret-as-container>

# Optional fallback: ScreenshotOne (signed requests when secret key is present)
npx supabase secrets set SCREENSHOTONE_ACCESS_KEY=<your-screenshotone-access-key>
npx supabase secrets set SCREENSHOTONE_SECRET_KEY=<your-screenshotone-secret-key>
```

## Resource & Cost Notes

- Typical idle RAM: ~120–200 MB; peak per concurrent Chromium tab: ~300–500 MB.
- Hosting options: small VPS (Hetzner / DigitalOcean / Linode ~\$6–\$12/mo), Railway, Render, Fly.io, or Google Cloud Run (`min-instances: 0`, `2Gi` RAM, `2` vCPU).
- If your container platform blocks Linux user namespaces for Chromium sandboxing, either supply a custom seccomp profile or set `PLAYWRIGHT_NO_SANDBOX=1` explicitly.
