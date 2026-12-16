# Project memory

## Product intent & audience

- Domain monitoring dashboard: track health/uptime of multiple domains from a single page
- Audience: users needing lightweight operational monitoring without a full SRE toolset
- Core flows: add domain by URL, run batch checks, view per-domain detail/history, pause or remove domains
- Parked domain detection: identify and surface parked domains with evidence

## Brand personality & voice

- Operational, trustworthy, "dev tool" feel
- Concise status language: operational / offline / pending / parked
- Polished but utility-first

## Visual design & UX direction

- Dark theme, polished UI; not cookie-cutter
- Status pulse indicators, smooth animations on state changes
- Responsive: mobile through desktop
- Left sidebar is collapsible via edge toggle handle; slides closed (width → 0, content fades), icon swaps between collapse/expand; small expand button remains when collapsed
- Top overview stats (total / online / offline / unknown)
- Search + filter bar (all / up / down / paused)
- Domain cards show live status, response time, last-checked relative time, SSL expiry, PARKED badge
- Click card → detail panel with uptime %, avg response time, check history log, delete/pause actions
- Modal for adding domains; auto-normalizes URL to hostname
- PARKED badge is clickable; opens dedicated dialog (not the domain detail panel) showing:
  - Domain name at top
  - "Why it was flagged" section with detection evidence (parking name servers or page text triggers)
  - Detection timestamp, registrar, expiry date, link to visit site
  - Closes via X button, Close button, or outside click
- Icons from lucide-react; `@/` import alias for `src/`

## Decisions, constraints & rationale

- Stack: Vite + React + Tailwind + Lucide React; no extra UI/icon packages
- Persistence: Supabase database (domains + check history tables)
- Domain checks run server-side via Supabase edge function (Deno); parallel across active domains
- Edge function records HTTP status, response time, up/down result, parked detection evidence
- SSL cert inspection simplified to avoid unstable Deno TLS APIs in Supabase edge runtime — monitoring core prioritized over fragile cert detail
- Parked domain intelligence data (registrar, expiry) requires running domain lookup from the card; may show "—" until lookup is performed
- Build + typecheck must pass cleanly; CSS `@import` order handled by moving font import to HTML head

## Open questions & assumptions

- SSL expiry detail currently limited by edge runtime TLS API; may need a different approach (e.g., external API) for full cert data
- Check scheduling: no automated cron yet; checks are manually triggered via "Run Checks"
- Auth/multi-tenancy: not addressed; assumes single-user/shared dashboard for now
- Alerting (email/Slack on downtime): not yet implemented
- Parked detection heuristics: current rules based on parking name servers and page text; may need refinement for edge cases