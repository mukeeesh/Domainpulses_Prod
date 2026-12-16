import { useEffect, useState } from 'react';
import { Building2, Mail, ShieldCheck, Cpu, Loader2 } from 'lucide-react';
import { fetchFounderProfile } from '@/lib/api';
import type { FounderProfile } from '@/lib/supabase';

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

  return (
    <div className="mx-auto max-w-4xl px-4 py-10 sm:px-6">
      <h1 className="text-3xl font-bold dark:text-white text-slate-900">About DomainPulses</h1>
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
        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-5">
          <ShieldCheck className="h-6 w-6 text-accent-500" />
          <h3 className="mt-3 font-semibold dark:text-white text-slate-900">Continuous monitoring</h3>
          <p className="mt-1 text-sm dark:text-slate-400 text-slate-500">Automatic checks, instant status changes, full history.</p>
        </div>
        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-5">
          <Cpu className="h-6 w-6 text-primary-500" />
          <h3 className="mt-3 font-semibold dark:text-white text-slate-900">Deep intelligence</h3>
          <p className="mt-1 text-sm dark:text-slate-400 text-slate-500">WHOIS, DNS, ports, reputation, SSL, and brand protection.</p>
        </div>
        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-5">
          <Building2 className="h-6 w-6 text-warning-500" />
          <h3 className="mt-3 font-semibold dark:text-white text-slate-900">Brand protection</h3>
          <p className="mt-1 text-sm dark:text-slate-400 text-slate-500">Parked-domain and impersonation detection with real evidence.</p>
        </div>
      </div>

      <div className="mt-12 rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-6">
        <h2 className="text-xl font-bold dark:text-white text-slate-900">Founder</h2>
        {loading ? (
          <div className="flex items-center gap-2 py-8 text-sm dark:text-slate-500 text-slate-400">
            <Loader2 className="h-4 w-4 animate-spin" /> Loading profile...
          </div>
        ) : profile ? (
          <div className="mt-4 flex flex-col gap-5 sm:flex-row">
            {profile.photo_url ? (
              <img
                src={profile.photo_url}
                alt={profile.full_name}
                className="h-24 w-24 shrink-0 rounded-2xl object-cover ring-1 ring-slate-300 dark:ring-slate-700"
              />
            ) : (
              <div className="flex h-24 w-24 shrink-0 items-center justify-center rounded-2xl bg-primary-600/15 text-2xl font-bold text-primary-500">
                {profile.full_name?.charAt(0) || 'F'}
              </div>
            )}
            <div className="min-w-0">
              <p className="text-lg font-semibold dark:text-white text-slate-900">{profile.full_name}</p>
              <p className="text-sm font-medium text-primary-500">{profile.title}</p>
              <p className="mt-3 whitespace-pre-line text-sm leading-relaxed dark:text-slate-300 text-slate-600">{profile.bio}</p>
              {profile.skills.length > 0 && (
                <div className="mt-4">
                  <p className="text-xs font-semibold uppercase tracking-wide dark:text-slate-500 text-slate-400">Skills</p>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {profile.skills.map((s) => (
                      <span key={s} className="rounded-md bg-slate-800/60 dark:bg-slate-800 px-2 py-0.5 text-xs text-slate-300 dark:text-slate-300 bg-slate-100 text-slate-700">{s}</span>
                    ))}
                  </div>
                </div>
              )}
              {profile.focus_areas.length > 0 && (
                <div className="mt-3">
                  <p className="text-xs font-semibold uppercase tracking-wide dark:text-slate-500 text-slate-400">Focus areas</p>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {profile.focus_areas.map((s) => (
                      <span key={s} className="rounded-md bg-slate-800/60 dark:bg-slate-800 px-2 py-0.5 text-xs text-slate-300 bg-slate-100 text-slate-700">{s}</span>
                    ))}
                  </div>
                </div>
              )}
              {profile.email && (
                <a href={`mailto:${profile.email}`} className="mt-4 inline-flex items-center gap-1.5 text-sm text-primary-500 hover:underline">
                  <Mail className="h-3.5 w-3.5" /> {profile.email}
                </a>
              )}
            </div>
          </div>
        ) : (
          <p className="mt-3 text-sm dark:text-slate-400 text-slate-500">
            Founder profile is not yet published. Questions? Email{' '}
            <a href="mailto:info@domainpulses.com" className="inline-flex items-center gap-1 text-primary-500 hover:underline">
              <Mail className="h-3.5 w-3.5" /> info@domainpulses.com
            </a>
          </p>
        )}
      </div>
    </div>
  );
}
