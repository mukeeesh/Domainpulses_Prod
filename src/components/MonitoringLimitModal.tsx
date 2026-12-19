import { useEffect, useState } from 'react';
import {
  X,
  LogIn,
  UserPlus,
  Sparkles,
  ArrowRight,
  ShieldCheck,
  Bell,
  Radar,
  Globe,
  CheckCircle2,
  AlertCircle,
} from 'lucide-react';
import {
  MAX_GUEST_OR_UNVERIFIED_DOMAINS,
  MAX_MONITORED_DOMAINS_PER_USER,
  MAX_PAID_MONITORED_DOMAINS,
} from '@/lib/domainLimit';

export const ACCOUNT_TARGET_DOMAIN_LIMIT = MAX_PAID_MONITORED_DOMAINS;

interface MonitoringLimitModalProps {
  isAuthenticated: boolean;
  currentEmail?: string | null;
  currentCount?: number;
  currentLimit?: number;
  skippedDomains?: string[];
  onClose: () => void;
  onSignIn?: () => void;
  onSignUp?: () => void;
  onSwitchToSignUp?: () => void | Promise<void>;
}

const BENEFITS = [
  {
    icon: Globe,
    text: `Monitor up to ${ACCOUNT_TARGET_DOMAIN_LIMIT} domains with live uptime & HTTP health checks`,
  },
  {
    icon: Bell,
    text: 'Automated outage screenshots, SSL expiry tracking & email alerts',
  },
  {
    icon: ShieldCheck,
    text: 'WHOIS, DNS, reputation & CVE security intelligence in one console',
  },
];

export function MonitoringLimitModal({
  isAuthenticated,
  currentEmail = null,
  currentCount,
  currentLimit = MAX_GUEST_OR_UNVERIFIED_DOMAINS,
  skippedDomains = [],
  onClose,
  onSignIn,
  onSignUp,
  onSwitchToSignUp,
}: MonitoringLimitModalProps) {
  const [barReady, setBarReady] = useState(false);
  const [confirmSwitch, setConfirmSwitch] = useState(false);
  const [switching, setSwitching] = useState(false);

  useEffect(() => {
    const raf = requestAnimationFrame(() => setBarReady(true));
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !switching) onClose();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => {
      cancelAnimationFrame(raf);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [onClose, switching]);

  const effectiveLimit = isAuthenticated
    ? Math.max(1, currentLimit)
    : MAX_GUEST_OR_UNVERIFIED_DOMAINS;
  const effectiveCount =
    typeof currentCount === 'number' ? currentCount : effectiveLimit;
  const currentPct = effectiveLimit > 0
    ? Math.min(100, Math.round((effectiveCount / effectiveLimit) * 100))
    : 0;

  const handleConfirmSwitch = async () => {
    if (!onSwitchToSignUp || switching) return;
    setSwitching(true);
    try {
      await onSwitchToSignUp();
    } finally {
      setSwitching(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/70 p-4 backdrop-blur-md animate-fade-in"
      onClick={() => !switching && onClose()}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="monitoring-limit-modal-title"
        className="relative my-auto w-full max-w-lg overflow-hidden rounded-3xl border border-gold-500/35 bg-white shadow-2xl shadow-black/40 dark:border-gold-400/30 dark:bg-slate-900 animate-modal-pop motion-reduce:animate-none"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Animated gradient accent bar */}
        <div
          className="h-1.5 w-full bg-gradient-to-r from-gold-500 via-primary-500 to-accent-500 animate-shimmer-x motion-reduce:animate-none"
          style={{ backgroundSize: '200% 100%' }}
        />

        {/* Ambient decorative glows */}
        <div className="pointer-events-none absolute -top-20 -right-20 h-48 w-48 rounded-full bg-gold-400/15 blur-3xl dark:bg-gold-400/10" />
        <div className="pointer-events-none absolute -bottom-24 -left-16 h-52 w-52 rounded-full bg-primary-500/15 blur-3xl dark:bg-primary-500/10" />

        {/* Close button */}
        <button
          type="button"
          onClick={() => !switching && onClose()}
          aria-label="Close monitoring limit popup"
          className="absolute right-4 top-4 z-10 flex h-8 w-8 items-center justify-center rounded-full border dark:border-slate-700/80 dark:bg-slate-800/70 dark:text-slate-400 dark:hover:text-white border-slate-200 bg-slate-100/90 text-slate-500 transition-colors hover:bg-slate-200"
        >
          <X className="h-4 w-4" />
        </button>

        <div className="relative p-6 sm:p-7">
          {/* Hero icon + title */}
          <div className="flex flex-col items-center text-center">
            <div className="relative mb-4">
              <div className="absolute inset-0 rounded-2xl bg-gold-400/25 blur-xl animate-pulse-ring motion-reduce:animate-none" />
              <div className="relative flex h-14 w-14 items-center justify-center rounded-2xl border border-gold-500/40 bg-gradient-to-br from-gold-100 via-gold-50 to-primary-50 text-gold-700 shadow-lg dark:border-gold-400/40 dark:from-gold-950 dark:via-gold-900/60 dark:to-primary-950 dark:text-gold-300 animate-float-gentle motion-reduce:animate-none">
                <Radar className="h-7 w-7" />
                <span className="absolute -bottom-1 -right-1 flex h-6 w-6 items-center justify-center rounded-full border-2 border-white bg-primary-600 text-white shadow dark:border-slate-900">
                  <Sparkles className="h-3 w-3" />
                </span>
              </div>
            </div>

            <span className="inline-flex items-center gap-1.5 rounded-full border border-gold-500/35 bg-gold-100/80 px-3 py-1 text-[11px] font-bold tracking-wide text-gold-800 dark:border-gold-400/35 dark:bg-gold-950/70 dark:text-gold-200">
              <Sparkles className="h-3 w-3" />
              Unlock Up to {ACCOUNT_TARGET_DOMAIN_LIMIT} Domains
            </span>

            <h2
              id="monitoring-limit-modal-title"
              className="mt-3 text-xl font-bold tracking-tight dark:text-white text-slate-900 sm:text-2xl"
            >
              Monitoring Limit Reached
            </h2>

            <p className="mt-2 max-w-md text-sm leading-relaxed dark:text-slate-300 text-slate-600">
              {isAuthenticated
                ? `You've hit the ${effectiveLimit}-domain limit. Verify your free account for up to ${MAX_MONITORED_DOMAINS_PER_USER} domains, or upgrade to an active Paid plan for up to ${ACCOUNT_TARGET_DOMAIN_LIMIT} domains.`
                : `Without an account or on unverified free access, you can monitor up to ${MAX_GUEST_OR_UNVERIFIED_DOMAINS} domains. Create and verify an account for up to ${MAX_MONITORED_DOMAINS_PER_USER} domains, or Paid for up to ${ACCOUNT_TARGET_DOMAIN_LIMIT} domains.`}
            </p>
          </div>

          {/* Animated capacity comparison */}
          <div className="mt-5 grid grid-cols-[1fr_auto_1fr] items-center gap-2.5 sm:gap-3">
            <div className="rounded-2xl border border-warning-500/30 bg-warning-500/10 p-3.5 transition-transform duration-300 hover:-translate-y-0.5">
              <div className="flex items-center justify-between gap-1 text-[11px] font-bold text-warning-800 dark:text-warning-300">
                <span>{isAuthenticated ? 'Current Tier' : 'Without Account'}</span>
                <span className="shrink-0 whitespace-nowrap tabular-nums font-mono">
                  {effectiveCount}/{effectiveLimit}
                </span>
              </div>
              <div className="mt-2 h-2 overflow-hidden rounded-full bg-warning-500/20">
                <div
                  className="h-full rounded-full bg-gradient-to-r from-warning-500 to-gold-500 transition-all duration-700 ease-out"
                  style={{ width: barReady ? `${currentPct}%` : '0%' }}
                />
              </div>
              <p className="mt-1.5 text-[11px] font-medium text-warning-700 dark:text-warning-200/90 tabular-nums">
                {effectiveCount >= effectiveLimit
                  ? `Full (${effectiveCount} monitored)`
                  : `Up to ${effectiveLimit} domains`}
              </p>
            </div>

            <div className="flex h-8 w-8 items-center justify-center rounded-full border dark:border-slate-700 dark:bg-slate-800 border-slate-200 bg-slate-100 text-primary-500">
              <ArrowRight className="h-4 w-4" />
            </div>

            <div className="rounded-2xl border border-accent-500/35 bg-gradient-to-br from-accent-500/10 to-primary-500/10 p-3.5 ring-1 ring-accent-500/15 transition-transform duration-300 hover:-translate-y-0.5">
              <div className="flex items-center justify-between gap-1 text-[11px] font-bold text-accent-700 dark:text-accent-300">
                <span>{isAuthenticated ? 'Account / Paid' : 'With Account'}</span>
                <span className="rounded bg-accent-500/20 px-1.5 py-0.5 text-[10px]">
                  {effectiveLimit >= MAX_MONITORED_DOMAINS_PER_USER ? '5x' : '10 / 50'}
                </span>
              </div>
              <div className="mt-2 h-2 overflow-hidden rounded-full bg-accent-500/20">
                <div
                  className="h-full rounded-full bg-gradient-to-r from-primary-500 to-accent-500 transition-all duration-1000 ease-out"
                  style={{ width: barReady ? '100%' : '0%' }}
                />
              </div>
              <p className="mt-1.5 text-[11px] font-semibold text-accent-700 dark:text-accent-300 tabular-nums">
                {effectiveLimit >= MAX_MONITORED_DOMAINS_PER_USER
                  ? `Up to ${ACCOUNT_TARGET_DOMAIN_LIMIT} domains`
                  : `Account: ${MAX_MONITORED_DOMAINS_PER_USER} · Paid: ${ACCOUNT_TARGET_DOMAIN_LIMIT}`}
              </p>
            </div>
          </div>

          {/* Skipped domains badge tray */}
          {skippedDomains.length > 0 && (
            <div className="mt-4 rounded-2xl border border-gold-500/30 bg-gold-50/80 px-4 py-3 text-xs dark:border-gold-400/25 dark:bg-gold-950/35 animate-slide-up motion-reduce:animate-none">
              <p className="flex items-center gap-1.5 font-semibold text-gold-900 dark:text-gold-200">
                <AlertCircle className="h-3.5 w-3.5 shrink-0 text-gold-600 dark:text-gold-400" />
                Waiting to be added ({skippedDomains.length}):
              </p>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {skippedDomains.map((name) => (
                  <span
                    key={name}
                    className="rounded-lg border border-gold-500/30 bg-white/80 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-gold-900 dark:border-gold-400/30 dark:bg-gold-900/40 dark:text-gold-100"
                  >
                    {name}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Staggered benefits list */}
          <ul className="mt-5 space-y-2.5">
            {BENEFITS.map(({ icon: Icon, text }, idx) => (
              <li
                key={text}
                className="flex items-start gap-2.5 rounded-xl border dark:border-slate-800/90 dark:bg-slate-950/50 border-slate-200/80 bg-slate-50 px-3.5 py-2.5 text-xs dark:text-slate-300 text-slate-700 animate-slide-up motion-reduce:animate-none"
                style={{ animationDelay: `${110 + idx * 75}ms`, animationFillMode: 'both' }}
              >
                <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-md bg-accent-500/15 text-accent-600 dark:text-accent-400">
                  <Icon className="h-3.5 w-3.5" />
                </span>
                <span className="leading-relaxed">{text}</span>
                <CheckCircle2 className="ml-auto mt-0.5 h-3.5 w-3.5 shrink-0 text-accent-500/80" />
              </li>
            ))}
          </ul>

          {/* Inline sign-out confirmation when an already signed-in user clicks Create Account */}
          {isAuthenticated && confirmSwitch && (
            <div className="mt-4 rounded-2xl border border-primary-500/30 bg-primary-500/10 p-3.5 text-xs dark:text-slate-200 text-slate-700 animate-slide-up">
              <p className="font-semibold dark:text-white text-slate-900">
                Ready to create a new account?
              </p>
              <p className="mt-1 dark:text-slate-300 text-slate-600">
                You&apos;re currently signed in{currentEmail ? ` as ${currentEmail}` : ''}. Continuing will sign you out and open the Create Account form. Your existing {effectiveCount} monitored domain{effectiveCount === 1 ? '' : 's'} remain saved.
              </p>
              <div className="mt-3 flex flex-wrap justify-end gap-2">
                <button
                  type="button"
                  disabled={switching}
                  onClick={() => setConfirmSwitch(false)}
                  className="rounded-lg border dark:border-slate-700 dark:text-slate-300 border-slate-300 px-3 py-1.5 font-semibold text-slate-600 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={switching}
                  onClick={() => void handleConfirmSwitch()}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-primary-600 px-3.5 py-1.5 font-semibold text-white hover:bg-primary-700 disabled:opacity-50"
                >
                  <UserPlus className="h-3.5 w-3.5" />
                  {switching ? 'Opening Sign Up...' : 'Continue to Sign Up'}
                </button>
              </div>
            </div>
          )}

          {/* Action Buttons */}
          {!confirmSwitch && (
            <div className="mt-6 flex flex-col-reverse gap-2.5 sm:flex-row sm:items-center sm:justify-end">
              <button
                type="button"
                onClick={onClose}
                className="rounded-xl border dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 border-slate-300 px-4 py-2.5 text-sm font-semibold text-slate-600 transition-colors hover:bg-slate-100"
              >
                Close
              </button>

              {!isAuthenticated ? (
                <>
                  <button
                    type="button"
                    onClick={onSignIn}
                    className="inline-flex items-center justify-center gap-1.5 rounded-xl border dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 border-slate-300 bg-slate-50 px-4 py-2.5 text-sm font-semibold text-slate-700 transition-colors hover:bg-slate-100 dark:hover:bg-slate-700"
                  >
                    <LogIn className="h-4 w-4" />
                    Sign In
                  </button>
                  <button
                    type="button"
                    onClick={onSignUp}
                    className="inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-primary-600 to-accent-600 px-5 py-2.5 text-sm font-bold text-white shadow-lg shadow-primary-900/30 transition-all hover:scale-[1.02] hover:from-primary-500 hover:to-accent-500 active:scale-[0.99]"
                  >
                    <UserPlus className="h-4 w-4" />
                    Sign Up
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    if (onSwitchToSignUp) {
                      setConfirmSwitch(true);
                    } else if (onSignUp) {
                      onSignUp();
                    }
                  }}
                  className="inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-primary-600 to-accent-600 px-5 py-2.5 text-sm font-bold text-white shadow-lg shadow-primary-900/30 transition-all hover:scale-[1.02] hover:from-primary-500 hover:to-accent-500 active:scale-[0.99]"
                >
                  <UserPlus className="h-4 w-4" />
                  Create Account (Up to {ACCOUNT_TARGET_DOMAIN_LIMIT})
                </button>
              )}
            </div>
          )}

          {isAuthenticated && !confirmSwitch && (
            <p className="mt-3 text-center text-[11px] dark:text-slate-500 text-slate-500">
              Your {effectiveCount} existing domain{effectiveCount === 1 ? '' : 's'} remain actively monitored. You can also remove a domain to free a slot.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
