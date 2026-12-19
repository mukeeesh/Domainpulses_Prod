import { MailCheck, LogOut, ShieldCheck, CheckCircle2 } from 'lucide-react';

interface VerifyFreeAccountModalProps {
  email: string;
  onProceedToOtp: () => void;
  onSignOut: () => void | Promise<void>;
}

export function VerifyFreeAccountModal({
  email,
  onProceedToOtp,
  onSignOut,
}: VerifyFreeAccountModalProps) {
  return (
    <div className="dark:bg-slate-950 dark:text-slate-100 fixed inset-0 z-50 flex min-h-screen items-center justify-center overflow-y-auto bg-slate-100/95 p-4 backdrop-blur-md animate-fade-in">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="verify-free-account-modal-title"
        className="relative my-auto w-full max-w-md overflow-hidden rounded-3xl border border-primary-500/35 bg-white shadow-2xl dark:border-primary-400/30 dark:bg-slate-900 animate-modal-pop motion-reduce:animate-none"
      >
        <div
          className="h-1.5 w-full bg-gradient-to-r from-primary-600 via-accent-500 to-gold-400 animate-shimmer-x motion-reduce:animate-none"
          style={{ backgroundSize: '200% 100%' }}
        />

        <div className="space-y-5 p-6 sm:p-7">
          <div className="flex flex-col items-center text-center">
            <div className="relative mb-4">
              <div className="absolute inset-0 rounded-2xl bg-primary-500/20 blur-xl animate-pulse-ring motion-reduce:animate-none" />
              <div className="relative flex h-14 w-14 items-center justify-center rounded-2xl border border-primary-500/35 bg-primary-500/15 text-primary-600 dark:text-primary-400">
                <ShieldCheck className="h-7 w-7" />
              </div>
            </div>

            <span className="inline-flex items-center gap-1.5 rounded-full bg-primary-500/15 px-3 py-1 text-[11px] font-bold uppercase tracking-wide text-primary-600 dark:text-primary-300">
              Email Verification Required
            </span>

            <h2
              id="verify-free-account-modal-title"
              className="mt-3 text-xl font-bold text-slate-900 dark:text-white"
            >
              Verify Your Account to Continue
            </h2>

            <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
              Before accessing your dashboard, please verify your email address (
              <span className="font-mono font-semibold">{email}</span>) using a 6-digit OTP code or the verification link sent to your inbox.
            </p>
          </div>

          <div className="space-y-2 rounded-2xl border border-slate-200 bg-slate-50/90 p-4 text-xs text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
            <p className="flex items-start gap-2">
              <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent-500" />
              <span>No account / unverified free users are limited to <strong>5 domains</strong>. Verify your email to unlock <strong>10 domains</strong>.</span>
            </p>
            <p className="flex items-start gap-2">
              <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-gold-500" />
              <span>Upgrade to an active <strong>PAID</strong> plan anytime to unlock up to <strong>50 monitored domains</strong>.</span>
            </p>
          </div>

          <div className="flex flex-col gap-2.5">
            <button
              type="button"
              onClick={onProceedToOtp}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-primary-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-primary-700"
            >
              <MailCheck className="h-4 w-4" />
              Verify Email with OTP
            </button>
            <button
              type="button"
              onClick={() => { void onSignOut(); }}
              className="flex w-full items-center justify-center gap-2 rounded-xl border border-slate-300 px-4 py-2 text-xs font-semibold text-slate-600 transition-colors hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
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
