# DomainPulses SSRF-Protected Screenshot Service

FastAPI + headless Chromium microservice called by the `check-domains` Supabase Edge Function when a monitored website transitions to confirmed `OFFLINE`.

## Run with Docker

```bash
docker build -t domainpulses-screenshot .
docker run -p 8080:8080 -e SCREENSHOT_API_KEY="replace-with-strong-secret" domainpulses-screenshot
```

## Configure Supabase Secrets

Once deployed (Railway, Fly.io, Cloud Run, Render, etc.), set these secrets on Supabase:

```bash
npx supabase secrets set SCREENSHOT_SERVICE_URL=https://your-screenshot-service.example.com/capture
npx supabase secrets set SCREENSHOT_API_KEY=replace-with-strong-secret
```
