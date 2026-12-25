import { useEffect, useState } from 'react';
import {
  Building2,
  Mail,
  ShieldCheck,
  Cpu,
  Loader2,
  Sparkles,
  Crosshair,
  Terminal,
  ArrowUpRight,
  Award,
  MessageSquare,
} from 'lucide-react';
import { fetchFounderProfile } from '@/lib/api';
import { getFounderBioParagraphs, getFounderRoleTags } from '@/lib/founderFormat';
import type { FounderProfile } from '@/lib/supabase';

const FOUNDER_LINKEDIN_URL = 'https://www.linkedin.com/in/mukeeesh/';

function LinkedInIcon({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <path d="M19 3A2 2 0 0 1 21 5v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h14m-.5 15.5v-5.3a3.26 3.26 0 0 0-3.26-3.26c-.85 0-1.84.52-2.28 1.3v-1.11h-2.79v8.37h2.79v-4.93c0-.77.62-1.4 1.39-1.4a1.4 1.4 0 0 1 1.4 1.4v4.93h2.75M6.88 8.56a1.68 1.68 0 0 0 1.68-1.68c0-.93-.75-1.69-1.68-1.69a1.69 1.69 0 0 0-1.69 1.69c0 .93.76 1.68 1.69 1.68m1.39 9.94v-8.37H5.5v8.37h2.77z" />
    </svg>
  );
}

export function AboutPage() {
  const [profile, setProfile] = useState<FounderProfile | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const data = await fetchFounderProfile();
        if (active) setProfile(data);
      } catch { /* fall through to generic copy */ }
      finally { if (active) setLoading(false); }
    })();
    return () => { active = false; };
  }, []);

  const roleTags = getFounderRoleTags(profile?.title, profile?.full_name);
  const bioParagraphs = getFounderBioParagraphs(profile?.bio, profile?.title, profile?.full_name);

  return (
    <div className="mx-auto max-w-4xl px-4 py-10 sm:px-6">
      <h1 className="text-3xl font-bold tracking-tight dark:text-white text-slate-900 sm:text-4xl">
        About DomainPulses
      </h1>
      <p className="mt-4 max-w-2xl text-base leading-relaxed dark:text-slate-300 text-slate-600">
        DomainPulses is a lightweight domain monitoring platform: it watches the uptime of every
        domain you add, checks SSL/TLS certificates, scans reputation signals, detects parked
        domains, and flags brand impersonation — all from a single dashboard, with email alerts the
        moment a domain changes status.
      </p>
      <p className="mt-3 max-w-2xl text-base leading-relaxed dark:text-slate-300 text-slate-600">
        It is built for teams and individuals who need dependable monitoring without a full
        operations toolset: add a domain, get continuous checks every 30 minutes, and see the full
        intelligence picture on one screen.
      </p>

      <div className="mt-10 grid gap-4 sm:grid-cols-3">
        <div className="rounded-2xl border border-slate-200 bg-white p-5 transition-colors hover:border-accent-500/40 dark:border-slate-800 dark:bg-slate-900/60">
          <ShieldCheck className="h-6 w-6 text-accent-500" />
          <h3 className="mt-3 font-semibold dark:text-white text-slate-900">Continuous monitoring</h3>
          <p className="mt-1 text-sm dark:text-slate-400 text-slate-500">
            Automatic checks, instant status changes, full history.
          </p>
        </div>
        <div className="rounded-2xl border border-slate-200 bg-white p-5 transition-colors hover:border-primary-500/40 dark:border-slate-800 dark:bg-slate-900/60">
          <Cpu className="h-6 w-6 text-primary-500" />
          <h3 className="mt-3 font-semibold dark:text-white text-slate-900">Deep intelligence</h3>
          <p className="mt-1 text-sm dark:text-slate-400 text-slate-500">
            WHOIS, DNS, ports, reputation, SSL, and brand protection.
          </p>
        </div>
        <div className="rounded-2xl border border-slate-200 bg-white p-5 transition-colors hover:border-warning-500/40 dark:border-slate-800 dark:bg-slate-900/60">
          <Building2 className="h-6 w-6 text-warning-500" />
          <h3 className="mt-3 font-semibold dark:text-white text-slate-900">Brand protection</h3>
          <p className="mt-1 text-sm dark:text-slate-400 text-slate-500">
            Parked-domain and impersonation detection with real evidence.
          </p>
        </div>
      </div>

      {/* Founder spotlight */}
      <section className="relative mt-12 overflow-hidden rounded-3xl border border-slate-200 bg-white shadow-xl shadow-slate-900/5 dark:border-slate-700/80 dark:bg-gradient-to-br dark:from-slate-900 dark:via-slate-900/95 dark:to-slate-950 dark:shadow-black/40">
        {/* Top accent shimmer bar */}
        <div className="h-1 w-full bg-gradient-to-r from-primary-500 via-gold-400 to-accent-500" />

        {/* Ambient radial glows */}
        <div className="pointer-events-none absolute -top-24 -right-24 h-64 w-64 rounded-full bg-primary-500/10 blur-3xl dark:bg-primary-500/15" />
        <div className="pointer-events-none absolute -bottom-24 -left-24 h-64 w-64 rounded-full bg-gold-500/10 blur-3xl dark:bg-gold-400/10" />

        <div className="relative p-6 sm:p-8">
          <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-gold-500/35 bg-gold-100/80 px-3 py-1 text-[11px] font-bold uppercase tracking-wider text-gold-800 dark:border-gold-400/35 dark:bg-gold-950/70 dark:text-gold-200">
                <Award className="h-3.5 w-3.5" />
                Founder
              </span>
              <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                Built with a security-first mindset
              </span>
            </div>
          </div>

          {loading ? (
            <div className="flex items-center gap-2 py-10 text-sm text-slate-500 dark:text-slate-400">
              <Loader2 className="h-4 w-4 animate-spin" /> Loading profile...
            </div>
          ) : profile ? (
            <div>
              {/* Identity header */}
              <div className="flex flex-col gap-6 sm:flex-row sm:items-start">
                <div className="relative shrink-0 self-start">
                  <div className="rounded-2xl bg-gradient-to-br from-primary-500 via-gold-400 to-accent-500 p-[2px] shadow-lg shadow-primary-500/15">
                    {profile.photo_url ? (
                      <img
                        src={profile.photo_url}
                        alt={profile.full_name}
                        onError={(e) => {
                          const img = e.currentTarget;
                          if (!img.dataset.fallbackApplied) {
                            img.dataset.fallbackApplied = '1';
                            img.src = '/image.png';
                          }
                        }}
                        className="h-28 w-28 rounded-[14px] bg-slate-900 object-cover sm:h-32 sm:w-32"
                      />
                    ) : (
                      <div className="flex h-28 w-28 items-center justify-center rounded-[14px] bg-slate-900 text-3xl font-bold text-primary-400 sm:h-32 sm:w-32">
                        {profile.full_name?.charAt(0) || 'F'}
                      </div>
                    )}
                  </div>
                  <span
                    title="Security-focused founder"
                    className="absolute -bottom-2 -right-2 flex h-8 w-8 items-center justify-center rounded-xl border-2 border-white bg-primary-600 text-white shadow-md dark:border-slate-900"
                  >
                    <ShieldCheck className="h-4 w-4" />
                  </span>
                </div>

                <div className="min-w-0 flex-1">
                  <h2 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white sm:text-3xl">
                    {profile.full_name}
                  </h2>

                  {/* Deduplicated role badges (each shown once, never repeating the name) */}
                  {roleTags.length > 0 ? (
                    <div className="mt-2.5 flex flex-wrap items-center gap-2">
                      {roleTags.map((tag, idx) => (
                        <span
                          key={tag}
                          className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-semibold ${
                            idx === 0
                              ? 'border-primary-500/30 bg-primary-500/10 text-primary-700 dark:border-primary-400/30 dark:bg-primary-500/15 dark:text-primary-300'
                              : 'border-gold-500/30 bg-gold-50 text-gold-800 dark:border-gold-400/30 dark:bg-gold-950/60 dark:text-gold-200'
                          }`}
                        >
                          {idx === 0 ? (
                            <Sparkles className="h-3 w-3 shrink-0" />
                          ) : (
                            <ShieldCheck className="h-3 w-3 shrink-0" />
                          )}
                          {tag}
                        </span>
                      ))}
                    </div>
                  ) : (
                    profile.title && (
                      <p className="mt-1.5 text-sm font-medium text-primary-600 dark:text-primary-400">
                        {profile.title}
                      </p>
                    )
                  )}

                  {/* Bio paragraphs with duplicate headline line automatically stripped */}
                  {bioParagraphs.length > 0 && (
                    <div className="mt-5 space-y-3.5 text-[15px] leading-relaxed text-slate-600 dark:text-slate-300">
                      {bioParagraphs.map((paragraph, index) => (
                        <p key={`${index}-${paragraph.slice(0, 24)}`} className="whitespace-pre-line">
                          {paragraph}
                        </p>
                      ))}
                    </div>
                  )}

                  <div className="mt-6 flex flex-wrap items-center gap-2.5">
                    {profile.email && (
                      <a
                        href={`mailto:${profile.email}`}
                        className="inline-flex items-center gap-2 rounded-xl border border-primary-500/35 bg-primary-600 px-4 py-2 text-xs font-semibold text-white shadow-sm transition-all hover:-translate-y-0.5 hover:bg-primary-700 hover:shadow-md"
                      >
                        <Mail className="h-3.5 w-3.5" />
                        <span>Connect: {profile.email}</span>
                        <ArrowUpRight className="h-3.5 w-3.5 opacity-85" />
                      </a>
                    )}
                    <a
                      href={FOUNDER_LINKEDIN_URL}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-2 rounded-xl border border-[#0A66C2]/50 bg-[#0A66C2] px-4 py-2 text-xs font-semibold text-white shadow-sm transition-all hover:-translate-y-0.5 hover:bg-[#004182] hover:shadow-md"
                    >
                      <LinkedInIcon className="h-3.5 w-3.5" />
                      <span>LinkedIn</span>
                      <ArrowUpRight className="h-3.5 w-3.5 opacity-85" />
                    </a>
                    <a
                      href="#tickets"
                      className="inline-flex items-center gap-2 rounded-xl border border-accent-500/35 bg-accent-500/10 px-4 py-2 text-xs font-semibold text-accent-700 transition-all hover:-translate-y-0.5 hover:bg-accent-500/20 dark:border-accent-400/35 dark:text-accent-300"
                    >
                      <MessageSquare className="h-3.5 w-3.5" />
                      <span>Contact Us</span>
                    </a>
                  </div>
                </div>
              </div>

              {/* Skills & Focus areas */}
              {(profile.skills.length > 0 || profile.focus_areas.length > 0) && (
                <div className="mt-7 grid gap-4 border-t border-slate-200 pt-6 dark:border-slate-800 sm:grid-cols-2">
                  {profile.skills.length > 0 && (
                    <div className="rounded-2xl border border-slate-200 bg-slate-50/80 p-4 dark:border-slate-800 dark:bg-slate-950/50">
                      <p className="flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                        <Terminal className="h-3.5 w-3.5 text-primary-500" />
                        Core Expertise &amp; Skills
                      </p>
                      <div className="mt-3 flex flex-wrap gap-1.5">
                        {profile.skills.map((s) => (
                          <span
                            key={s}
                            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 dark:border-slate-700/80 dark:bg-slate-800/80 dark:text-slate-200"
                          >
                            {s}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                  {profile.focus_areas.length > 0 && (
                    <div className="rounded-2xl border border-slate-200 bg-slate-50/80 p-4 dark:border-slate-800 dark:bg-slate-950/50">
                      <p className="flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                        <Crosshair className="h-3.5 w-3.5 text-accent-500" />
                        Focus Areas
                      </p>
                      <div className="mt-3 flex flex-wrap gap-1.5">
                        {profile.focus_areas.map((s) => (
                          <span
                            key={s}
                            className="rounded-lg border border-accent-500/25 bg-accent-500/10 px-2.5 py-1 text-xs font-medium text-accent-700 dark:border-accent-400/25 dark:bg-accent-500/15 dark:text-accent-300"
                          >
                            {s}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          ) : (
            <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">
              Founder profile is not yet published. Questions? Email{' '}
              <a
                href="mailto:support@domainpulses.com"
                className="inline-flex items-center gap-1 font-medium text-primary-500 hover:underline"
              >
                <Mail className="h-3.5 w-3.5" /> support@domainpulses.com
              </a>
            </p>
          )}
        </div>
      </section>
    </div>
  );
}
