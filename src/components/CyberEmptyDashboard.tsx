import {
  Activity,
  Bell,
  Bug,
  ChevronRight,
  Globe,
  Lock,
  LogIn,
  Plus,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  UserPlus,
} from 'lucide-react';

interface CyberEmptyDashboardProps {
  guest?: boolean;
  domainLimit: number;
  onPrimaryAction: () => void;
  onSecondaryAction?: () => void;
  onAddSingleDomain?: () => void;
}

const CAPABILITY_MODULES = [
  {
    code: 'MOD-01',
    title: 'Uptime & HTTP Health',
    description: 'Continuous reachability probes, response latency, status codes, and recovery logs.',
    icon: Activity,
    tone: 'accent',
    tag: '30M CYCLE',
  },
  {
    code: 'MOD-02',
    title: 'SSL / TLS Watch',
    description: 'Live certificate chain checks, issuer inspection, and early expiry tracking.',
    icon: Lock,
    tone: 'primary',
    tag: 'ENCRYPTED',
  },
  {
    code: 'MOD-03',
    title: 'WHOIS & DNS Intel',
    description: 'Registrar data, nameservers, MX / TXT records, and parked-domain detection.',
    icon: Globe,
    tone: 'primary',
    tag: 'RECON',
  },
  {
    code: 'MOD-04',
    title: 'Brand Abuse Radar',
    description: 'Typosquatting, homoglyph, and lookalike domain tracking with certificate signals.',
    icon: ShieldAlert,
    tone: 'gold',
    tag: 'PROTECT',
  },
  {
    code: 'MOD-05',
    title: 'CVE Exposure Scans',
    description: 'Vulnerability lookups mapped to your monitored domains with CSV / XLSX export.',
    icon: Bug,
    tone: 'error',
    tag: 'SECOPS',
  },
  {
    code: 'MOD-06',
    title: 'Evidence & Alerts',
    description: 'Automated outage screenshots, incident timelines, and real-time email alerts.',
    icon: Bell,
    tone: 'accent',
    tag: 'DISPATCH',
  },
] as const;

const TONE_STYLES = {
  accent: {
    iconBox:
      'border-accent-500/30 bg-accent-500/10 text-accent-600 dark:border-accent-400/30 dark:bg-accent-500/15 dark:text-accent-300',
    tag: 'border-accent-500/25 bg-accent-500/10 text-accent-700 dark:text-accent-300',
    hoverBorder: 'hover:border-accent-500/45 dark:hover:border-accent-400/45',
    topLine: 'from-transparent via-accent-500/60 to-transparent',
  },
  primary: {
    iconBox:
      'border-primary-500/30 bg-primary-500/10 text-primary-600 dark:border-primary-400/30 dark:bg-primary-500/15 dark:text-primary-300',
    tag: 'border-primary-500/25 bg-primary-500/10 text-primary-700 dark:text-primary-300',
    hoverBorder: 'hover:border-primary-500/45 dark:hover:border-primary-400/45',
    topLine: 'from-transparent via-primary-500/60 to-transparent',
  },
  gold: {
    iconBox:
      'border-gold-500/35 bg-gold-500/10 text-gold-700 dark:border-gold-400/35 dark:bg-gold-500/15 dark:text-gold-300',
    tag: 'border-gold-500/30 bg-gold-500/10 text-gold-800 dark:text-gold-200',
    hoverBorder: 'hover:border-gold-500/50 dark:hover:border-gold-400/50',
    topLine: 'from-transparent via-gold-400/70 to-transparent',
  },
  error: {
    iconBox:
      'border-error-500/30 bg-error-500/10 text-error-600 dark:border-error-400/30 dark:bg-error-500/15 dark:text-error-300',
    tag: 'border-error-500/25 bg-error-500/10 text-error-700 dark:text-error-300',
    hoverBorder: 'hover:border-error-500/45 dark:hover:border-error-400/45',
    topLine: 'from-transparent via-error-500/60 to-transparent',
  },
} as const;

const DEPLOY_STEPS = [
  {
    step: '01',
    title: 'Authenticate Session',
    detail: 'Verify your email with 6-digit OTP to unlock isolated multi-tenant monitoring.',
  },
  {
    step: '02',
    title: 'Add Target Domains',
    detail: 'Register domains individually or bulk-import your portfolio in seconds.',
  },
  {
    step: '03',
    title: 'Activate Telemetry',
    detail: 'Auto-checks run every 30 min with outage screenshots and alert dispatch.',
  },
] as const;

export function CyberEmptyDashboard({
  guest = false,
  domainLimit,
  onPrimaryAction,
  onSecondaryAction,
  onAddSingleDomain,
}: CyberEmptyDashboardProps) {
  return (
    <section
      aria-label={guest ? 'Welcome to DomainPulses' : 'Domain monitoring command console'}
      className="relative overflow-hidden rounded-3xl border border-slate-200/90 bg-white shadow-xl shadow-slate-900/5 dark:border-primary-500/20 dark:bg-[#070d1d] dark:shadow-black/50"
    >
      {/* Top animated energy line */}
      <div
        className="h-[2px] w-full bg-gradient-to-r from-primary-600 via-accent-400 to-gold-400 animate-shimmer-x motion-reduce:animate-none"
        style={{ backgroundSize: '200% 100%' }}
      />

      {/* Tactical grid backdrop */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 opacity-[0.45] dark:opacity-[0.22]"
        style={{
          backgroundImage:
            'linear-gradient(to right, rgba(59,130,246,0.14) 1px, transparent 1px), linear-gradient(to bottom, rgba(59,130,246,0.14) 1px, transparent 1px)',
          backgroundSize: '36px 36px',
        }}
      />

      {/* Ambient corner glows */}
      <div aria-hidden="true" className="pointer-events-none absolute -top-28 right-10 h-72 w-72 rounded-full bg-primary-500/15 blur-3xl dark:bg-primary-500/20" />
      <div aria-hidden="true" className="pointer-events-none absolute -bottom-24 left-8 h-64 w-64 rounded-full bg-accent-500/10 blur-3xl dark:bg-accent-500/15" />

      {/* Corner reticle brackets */}
      <span aria-hidden="true" className="pointer-events-none absolute left-3 top-3 h-4 w-4 border-l-2 border-t-2 border-primary-500/50 dark:border-primary-400/55" />
      <span aria-hidden="true" className="pointer-events-none absolute right-3 top-3 h-4 w-4 border-r-2 border-t-2 border-accent-500/50 dark:border-accent-400/55" />
      <span aria-hidden="true" className="pointer-events-none absolute bottom-3 left-3 h-4 w-4 border-b-2 border-l-2 border-accent-500/50 dark:border-accent-400/55" />
      <span aria-hidden="true" className="pointer-events-none absolute bottom-3 right-3 h-4 w-4 border-b-2 border-r-2 border-gold-500/50 dark:border-gold-400/55" />

      <div className="relative p-4 sm:p-5 lg:p-5">
        {/* Hero panel */}
        <div className="grid items-center gap-4 lg:grid-cols-[1fr_auto] lg:gap-8">
          <div className="min-w-0">
            {/* Telemetry status badges */}
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-accent-500/35 bg-accent-500/10 px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-accent-700 dark:border-accent-400/35 dark:text-accent-300">
                <span className="h-1.5 w-1.5 rounded-full bg-accent-500 animate-pulse-ring" />
                System Ready
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-300 bg-slate-100/90 px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-600 dark:border-slate-700/80 dark:bg-slate-900/80 dark:text-slate-300">
                <Terminal className="h-3 w-3 text-primary-500" />
                {guest ? 'Unauthenticated View' : 'Console Standby'}
              </span>
              <span className="inline-flex items-center gap-1 rounded-full border border-primary-500/30 bg-primary-500/10 px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-primary-700 dark:border-primary-400/30 dark:text-primary-300">
                <Sparkles className="h-3 w-3" />
                {guest ? 'Free: 5 · Account: 10' : `0 / ${domainLimit} Domains`}
              </span>
            </div>

            <h3 className="mt-4 text-2xl font-bold tracking-tight text-slate-900 dark:text-white sm:text-3xl lg:text-4xl">
              {guest ? (
                <>
                  Welcome to{' '}
                  <span className="bg-gradient-to-r from-primary-600 via-primary-500 to-accent-500 bg-clip-text text-transparent dark:from-primary-400 dark:via-sky-300 dark:to-accent-400">
                    DomainPulses
                  </span>
                </>
              ) : (
                <>
                  Monitoring Console{' '}
                  <span className="bg-gradient-to-r from-primary-600 via-primary-500 to-accent-500 bg-clip-text text-transparent dark:from-primary-400 dark:via-sky-300 dark:to-accent-400">
                    Armed &amp; Ready
                  </span>
                </>
              )}
            </h3>

            <p className="mt-3 max-w-2xl text-sm leading-relaxed text-slate-600 dark:text-slate-300 sm:text-[15px]">
              {guest
                ? 'A unified cybersecurity command surface for domain uptime, HTTP health, SSL/TLS certificates, brand impersonation radar, and CVE intelligence — running continuous 30-minute auto-checks.'
                : 'Add your first target domain to initialize live availability probes, certificate expiry watches, WHOIS/DNS intelligence, and automated outage screenshots.'}
            </p>

            {/* Primary CTAs */}
            <div className="mt-4 flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                onClick={onPrimaryAction}
                className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-primary-600 to-primary-500 px-5 py-2.5 text-sm font-semibold text-white shadow-lg shadow-primary-600/25 ring-1 ring-primary-400/30 transition-all hover:-translate-y-0.5 hover:from-primary-500 hover:to-primary-400 hover:shadow-primary-500/35"
              >
                {guest ? <LogIn className="h-4 w-4" /> : <Plus className="h-4 w-4" />}
                <span>{guest ? 'Get Started Adding Domain' : 'Add Your First Domain'}</span>
              </button>

              {guest && onSecondaryAction && (
                <button
                  type="button"
                  onClick={onSecondaryAction}
                  className="inline-flex items-center gap-2 rounded-xl border border-slate-300 bg-white/90 px-4 py-2.5 text-sm font-semibold text-slate-700 transition-all hover:-translate-y-0.5 hover:border-accent-500/50 hover:text-accent-700 dark:border-slate-700 dark:bg-slate-900/80 dark:text-slate-200 dark:hover:border-accent-400/50 dark:hover:text-accent-300"
                >
                  <UserPlus className="h-4 w-4" />
                  <span>Create Account</span>
                </button>
              )}
            </div>
          </div>

          {/* Right HUD Radar Scope Box */}
          <div className="mx-auto w-full max-w-[260px] shrink-0 rounded-2xl border border-slate-200 bg-slate-50/90 p-4 shadow-inner dark:border-primary-500/25 dark:bg-slate-950/80 lg:mx-0">
            <div className="mb-2 flex items-center justify-between font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              <span>Radar Scope</span>
              <span className="text-accent-600 dark:text-accent-400">Standby</span>
            </div>

            <div className="relative mx-auto flex h-44 w-44 items-center justify-center rounded-full border border-primary-500/30 bg-white/80 dark:bg-[#050b18]">
              {/* Concentric rings */}
              <div className="absolute inset-4 rounded-full border border-primary-500/20" />
              <div className="absolute inset-9 rounded-full border border-primary-500/25" />
              <div className="absolute inset-14 rounded-full border border-accent-500/30" />

              {/* Crosshair axes */}
              <div className="pointer-events-none absolute inset-x-0 top-1/2 h-px -translate-y-1/2 bg-primary-500/15" />
              <div className="pointer-events-none absolute inset-y-0 left-1/2 w-px -translate-x-1/2 bg-primary-500/15" />

              {/* Rotating conic radar sweep */}
              <div
                aria-hidden="true"
                className="pointer-events-none absolute inset-0 rounded-full animate-radar-sweep motion-reduce:animate-none"
                style={{
                  background:
                    'conic-gradient(from 0deg, rgba(16,185,129,0.28) 0deg, rgba(59,130,246,0.12) 48deg, transparent 78deg, transparent 360deg)',
                }}
              />

              {/* Subtle layer blips */}
              <span
                title="HTTP module ready"
                className="absolute left-9 top-9 h-2 w-2 rounded-full bg-accent-400 shadow-[0_0_8px_rgba(52,211,153,0.9)] animate-pulse-ring"
              />
              <span
                title="SSL module ready"
                className="absolute bottom-11 right-8 h-2 w-2 rounded-full bg-primary-400 shadow-[0_0_8px_rgba(96,165,250,0.9)] animate-pulse-ring"
              />
              <span
                title="Brand radar ready"
                className="absolute right-12 top-12 h-1.5 w-1.5 rounded-full bg-gold-400 shadow-[0_0_8px_rgba(212,175,55,0.9)] animate-pulse-ring"
              />

              {/* Center emblem */}
              <div className="relative z-10 flex h-11 w-11 items-center justify-center rounded-xl border border-primary-500/40 bg-primary-600/15 text-primary-600 shadow-lg shadow-primary-500/20 dark:bg-primary-500/20 dark:text-primary-300">
                <Radar className="h-5 w-5" />
              </div>
            </div>

            <div className="mt-3 grid grid-cols-2 gap-2 font-mono text-[10px]">
              <div className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-center dark:border-slate-800 dark:bg-slate-900/90">
                <span className="block text-[9px] text-slate-400 dark:text-slate-500">CYCLE</span>
                <span className="font-semibold text-slate-800 dark:text-slate-200">30 MIN</span>
              </div>
              <div className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-center dark:border-slate-800 dark:bg-slate-900/90">
                <span className="block text-[9px] text-slate-400 dark:text-slate-500">MODULES</span>
                <span className="font-semibold text-accent-600 dark:text-accent-400">6 READY</span>
              </div>
            </div>
          </div>
        </div>

        {/* Modular Cybersecurity Capability Matrix */}
        <div className="mt-7">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <p className="flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-[0.14em] text-slate-500 dark:text-slate-400">
              <ShieldCheck className="h-3.5 w-3.5 text-primary-500" />
              Defense &amp; Monitoring Modules
            </p>
            <span className="font-mono text-[10px] text-slate-400 dark:text-slate-500">
              READY TO INITIALIZE
            </span>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {CAPABILITY_MODULES.map((mod) => {
              const Icon = mod.icon;
              const tone = TONE_STYLES[mod.tone];
              return (
                <div
                  key={mod.code}
                  className={`group relative overflow-hidden rounded-2xl border border-slate-200 bg-slate-50/85 p-4 transition-all duration-200 hover:-translate-y-0.5 hover:bg-white hover:shadow-lg dark:border-slate-800/90 dark:bg-slate-900/65 dark:hover:bg-slate-900/95 ${tone.hoverBorder}`}
                >
                  <div
                    aria-hidden="true"
                    className={`pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r opacity-0 transition-opacity duration-200 group-hover:opacity-100 ${tone.topLine}`}
                  />
                  <div className="flex items-start justify-between gap-2">
                    <div className={`flex h-9 w-9 items-center justify-center rounded-xl border ${tone.iconBox}`}>
                      <Icon className="h-4 w-4" />
                    </div>
                    <div className="flex flex-col items-end gap-1">
                      <span className="font-mono text-[10px] text-slate-400 dark:text-slate-500">
                        {mod.code}
                      </span>
                      <span className={`rounded-md border px-1.5 py-0.5 font-mono text-[9px] font-bold tracking-wider ${tone.tag}`}>
                        {mod.tag}
                      </span>
                    </div>
                  </div>
                  <h4 className="mt-3 text-sm font-semibold text-slate-900 dark:text-white">
                    {mod.title}
                  </h4>
                  <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                    {mod.description}
                  </p>
                </div>
              );
            })}
          </div>
        </div>

        {/* 3-Step Activation Pipeline */}
        <div className="mt-4 grid gap-2.5 md:grid-cols-3">
          {DEPLOY_STEPS.map((item, idx) => (
            <div
              key={item.step}
              className="relative flex items-start gap-3 rounded-2xl border border-slate-200/90 bg-white/80 p-3.5 dark:border-slate-800/90 dark:bg-slate-950/60"
            >
              <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-primary-500/30 bg-primary-500/10 font-mono text-[11px] font-bold text-primary-600 dark:border-primary-400/30 dark:text-primary-300">
                {item.step}
              </span>
              <div className="min-w-0 flex-1">
                <p className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  {item.title}
                </p>
                <p className="mt-0.5 text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
                  {item.detail}
                </p>
              </div>
              {idx < DEPLOY_STEPS.length - 1 && (
                <ChevronRight
                  aria-hidden="true"
                  className="mt-1 hidden h-4 w-4 shrink-0 text-slate-400/70 dark:text-slate-600 md:block"
                />
              )}
            </div>
          ))}
        </div>

        {/* Security telemetry strip */}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-slate-200/90 pt-3 font-mono text-[10px] uppercase tracking-wider text-slate-500 dark:border-slate-800/90 dark:text-slate-400">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span>Isolation: RLS + Email OTP</span>
            <span className="hidden sm:inline text-slate-300 dark:text-slate-700">•</span>
            <span>Schedule: Auto-Check Every 30 Min</span>
            <span className="hidden sm:inline text-slate-300 dark:text-slate-700">•</span>
            <span>Alerts: Email &amp; Console</span>
          </div>
          <span className="text-primary-600 dark:text-primary-400">
            Zero telemetry stored until first domain is added
          </span>
        </div>
      </div>
    </section>
  );
}
