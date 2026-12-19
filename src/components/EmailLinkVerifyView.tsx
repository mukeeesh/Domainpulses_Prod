import { useEffect, useState } from 'react';
import { CheckCircle2, AlertCircle, Loader2, ArrowRight, LogIn } from 'lucide-react';
import { verifyEmailLink } from '@/lib/api';

interface EmailLinkVerifyViewProps {
  token: string;
  isAuthenticated: boolean;
  onVerified: () => Promise<void>;
  onGoToDashboard: () => void;
  onOpenSignIn: () => void;
}

export function EmailLinkVerifyView({
  token,
  isAuthenticated,
  onVerified,
  onGoToDashboard,
  onOpenSignIn,
}: EmailLinkVerifyViewProps) {
  const [status, setStatus] = useState<'loading' | 'success' | 'error'>('loading');
  const [email, setEmail] = useState<string | null>(null);
  const [message, setMessage] = useState<string>('Validating your verification link...');

  useEffect(() => {
    let active = true;
    // Strip the secret token from the address bar immediately so it doesn't linger in history
    try {
      window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}#verify-email`);
    } catch { /* ignore history restrictions */ }

    (async () => {
      const res = await verifyEmailLink(token);
      if (!active) return;
      if (res.ok) {
        setEmail(res.email ?? null);
        setMessage(res.message || 'Your email address has been verified.');
        setStatus('success');
        if (isAuthenticated) {
          try { await onVerified(); } catch { /* non-fatal */ }
        }
      } else {
        setMessage(res.error || 'This verification link is invalid or has expired.');
        setStatus('error');
      }
    })();

    return () => { active = false; };
  }, [token, isAuthenticated, onVerified]);

  return (
    <div className="dark:bg-slate-950 dark:text-slate-100 flex min-h-screen items-center justify-center bg-slate-100 p-4">
      <div className="w-full max-w-md overflow-hidden rounded-3xl border border-slate-200 bg-white shadow-2xl dark:border-slate-800 dark:bg-slate-900">
        <div
          className={`h-1.5 w-full ${
            status === 'success'
              ? 'bg-gradient-to-r from-accent-500 to-primary-500'
              : status === 'error'
              ? 'bg-gradient-to-r from-error-500 to-warning-500'
              : 'bg-gradient-to-r from-primary-600 via-accent-400 to-gold-400 animate-shimmer-x'
          }`}
          style={{ backgroundSize: '200% 100%' }}
        />

        <div className="space-y-5 p-6 text-center sm:p-7">
          <div className="flex justify-center">
            {status === 'loading' ? (
              <div className="flex h-14 w-14 items-center justify-center rounded-2xl bg-primary-500/15 text-primary-500">
                <Loader2 className="h-7 w-7 animate-spin" />
              </div>
            ) : status === 'success' ? (
              <div className="flex h-14 w-14 items-center justify-center rounded-2xl bg-accent-500/15 text-accent-500">
                <CheckCircle2 className="h-7 w-7" />
              </div>
            ) : (
              <div className="flex h-14 w-14 items-center justify-center rounded-2xl bg-error-500/15 text-error-500">
                <AlertCircle className="h-7 w-7" />
              </div>
            )}
          </div>

          <div>
            <h1 className="text-xl font-bold text-slate-900 dark:text-white">
              {status === 'loading'
                ? 'Verifying Account'
                : status === 'success'
                ? 'Email Verified'
                : 'Verification Failed'}
            </h1>
            {email && (
              <p className="mt-1 font-mono text-xs font-semibold text-primary-600 dark:text-primary-400">
                {email}
              </p>
            )}
            <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
              {message}
            </p>
          </div>

          {status !== 'loading' && (
            <div className="flex flex-col gap-2.5 pt-1">
              {isAuthenticated ? (
                <button
                  type="button"
                  onClick={onGoToDashboard}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-primary-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-primary-700"
                >
                  <span>Go to Dashboard</span>
                  <ArrowRight className="h-4 w-4" />
                </button>
              ) : (
                <>
                  <button
                    type="button"
                    onClick={onOpenSignIn}
                    className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-primary-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-primary-700"
                  >
                    <LogIn className="h-4 w-4" />
                    <span>Sign In</span>
                  </button>
                  <button
                    type="button"
                    onClick={onGoToDashboard}
                    className="w-full rounded-xl border border-slate-300 px-4 py-2 text-xs font-semibold text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                  >
                    Back to Dashboard
                  </button>
                </>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
