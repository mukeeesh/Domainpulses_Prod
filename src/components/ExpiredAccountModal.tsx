import { useEffect, useState } from 'react';
import { ShieldAlert, Clock, MailCheck, LogOut, AlertTriangle } from 'lucide-react';
import { supabase } from '@/lib/supabase';

interface ExpiredAccountModalProps {
  email: string;
  initialDeadlineIso?: string | null;
  onProceedToOtp: () => void;
  onSignOut: () => void | Promise<void>;
}

function formatRemaining(msRemaining: number): string {
  if (msRemaining <= 0) return '00:00:00';
  const totalSec = Math.floor(msRemaining / 1000);
  const hours = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  return [hours, mins, secs].map((v) => String(v).padStart(2, '0')).join(':');
}

export function ExpiredAccountModal({
  email,
  initialDeadlineIso = null,
  onProceedToOtp,
  onSignOut,
}: ExpiredAccountModalProps) {
  const [deadlineIso, setDeadlineIso] = useState<string | null>(initialDeadlineIso);
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    const id = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  // Ensure a 24-hour backend re-verification window exists for pre-existing EXPIRED accounts
  useEffect(() => {
    if (initialDeadlineIso) {
      setDeadlineIso(initialDeadlineIso);
      return;
    }
    let active = true;
    (async () => {
      try {
        const { data, error } = await supabase.rpc('start_expired_reverification_window');
        if (!active || error || !data) return;
        const parsed = data as { expired_reverify_deadline_at?: string | null };
        if (parsed.expired_reverify_deadline_at) {
          setDeadlineIso(parsed.expired_reverify_deadline_at);
        }
      } catch {
        // Non-fatal if migration is not applied yet
      }
    })();
    return () => {
      active = false;
    };
  }, [initialDeadlineIso]);

  const deadlineMs = deadlineIso ? new Date(deadlineIso).getTime() : NaN;
  const hasDeadline = Number.isFinite(deadlineMs);
  const msRemaining = hasDeadline ? Math.max(0, deadlineMs - nowMs) : null;
  const windowElapsed = hasDeadline && msRemaining === 0;

  return (
    <div className="dark:bg-slate-950 dark:text-slate-100 fixed inset-0 z-50 flex min-h-screen items-center justify-center overflow-y-auto bg-slate-100/95 p-4 backdrop-blur-md animate-fade-in">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="expired-account-modal-title"
        className="relative my-auto w-full max-w-md overflow-hidden rounded-3xl border border-error-500/40 bg-white shadow-2xl dark:border-error-500/35 dark:bg-slate-900 animate-modal-pop motion-reduce:animate-none"
      >
        <div
          className="h-1.5 w-full bg-gradient-to-r from-error-500 via-warning-500 to-error-600 animate-shimmer-x motion-reduce:animate-none"
          style={{ backgroundSize: '200% 100%' }}
        />

        <div className="p-6 sm:p-7 space-y-5">
          <div className="flex flex-col items-center text-center">
            <div className="relative mb-4">
              <div className="absolute inset-0 rounded-2xl bg-error-500/25 blur-xl animate-pulse-ring motion-reduce:animate-none" />
              <div className="relative flex h-14 w-14 items-center justify-center rounded-2xl border border-error-500/35 bg-error-500/15 text-error-600 dark:text-error-400">
                <ShieldAlert className="h-7 w-7" />
              </div>
            </div>

            <span className="inline-flex items-center gap-1.5 rounded-full bg-error-500/15 px-3 py-1 text-[11px] font-bold uppercase tracking-wide text-error-600 dark:text-error-400">
              <AlertTriangle className="h-3 w-3" />
              Account Expired
            </span>

            <h2
              id="expired-account-modal-title"
              className="mt-3 text-xl font-bold dark:text-white text-slate-900"
            >
              Verify Your Email Within 24 Hours
            </h2>

            <p className="mt-2 text-sm leading-relaxed dark:text-slate-300 text-slate-600">
              Your account (<span className="font-mono font-semibold">{email}</span>) has been marked as <strong>EXPIRED</strong>. To keep your account and monitored domains active, please verify your email using a 6-digit OTP code.
            </p>
          </div>

          <div className="rounded-2xl border border-warning-500/30 bg-warning-500/10 p-4 text-center">
            <div className="flex items-center justify-center gap-1.5 text-xs font-semibold text-warning-800 dark:text-warning-300">
              <Clock className="h-4 w-4" />
              <span>
                {windowElapsed
                  ? '24-hour verification window elapsed'
                  : 'Time remaining before automatic deletion'}
              </span>
            </div>
            <p className="mt-1.5 font-mono text-2xl font-bold tracking-wider text-error-600 dark:text-error-400 tabular-nums">
              {msRemaining !== null ? formatRemaining(msRemaining) : '24:00:00'}
            </p>
            <p className="mt-1.5 text-[11px] dark:text-slate-300 text-slate-600">
              If email verification is not completed within 24 hours, your account and all associated monitoring records will be permanently deleted from the database.
            </p>
          </div>

          <div className="flex flex-col gap-2.5">
            <button
              type="button"
              onClick={onProceedToOtp}
              className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-primary-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-primary-700"
            >
              <MailCheck className="h-4 w-4" />
              Verify Email with OTP
            </button>
            <button
              type="button"
              onClick={() => void onSignOut()}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-xl border dark:border-slate-700 dark:text-slate-300 border-slate-300 px-4 py-2 text-xs font-semibold text-slate-600 transition-colors hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sign Out
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
