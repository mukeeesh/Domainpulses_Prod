import { useEffect, useRef, useState } from 'react';
import {
  Radar,
  Mail,
  Loader2,
  AlertCircle,
  CheckCircle2,
  RefreshCw,
  ArrowLeft,
  Edit3,
  Clock,
  ShieldCheck,
} from 'lucide-react';
import {
  changeVerificationEmail,
  getOtpVerificationStatus,
  resendEmailOtp,
  verifyEmailOtp,
} from '@/lib/api';
import { validateSignupEmail } from '@/lib/emailValidation';

interface OtpVerificationScreenProps {
  initialEmail: string;
  verificationToken?: string;
  initialExpiresAt?: string | null;
  initialResendAvailableAt?: string | null;
  initialEmailSent?: boolean;
  initialDeliveryError?: string | null;
  initialRateLimitError?: string | null;
  requiredMode?: boolean;
  sessionMode?: boolean;
  onVerified: (verifiedEmail: string) => void | Promise<void>;
  onBackOrSignOut: () => void | Promise<void>;
}

function secondsUntil(iso?: string | null, nowMs = Date.now()): number {
  if (!iso) return 0;
  const target = new Date(iso).getTime();
  if (!Number.isFinite(target)) return 0;
  return Math.max(0, Math.ceil((target - nowMs) / 1000));
}

function formatCountdown(totalSeconds: number): string {
  const mins = Math.floor(totalSeconds / 60);
  const secs = totalSeconds % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

function formatDeliveryFailure(raw: string | null | undefined): string {
  if (!raw) return 'OTP dispatch failed. Please retry.';
  if (/verification service unavailable|not found|timed out|not configured/i.test(raw)) return raw;
  if (/email api error/i.test(raw)) return `Email provider rejected the request (${raw}).`;
  return `OTP dispatch failed: ${raw}`;
}

export function OtpVerificationScreen({
  initialEmail,
  verificationToken: initialToken,
  initialExpiresAt = null,
  initialResendAvailableAt = null,
  initialEmailSent = true,
  initialDeliveryError = null,
  initialRateLimitError = null,
  requiredMode = false,
  sessionMode = false,
  onVerified,
  onBackOrSignOut,
}: OtpVerificationScreenProps) {
  const [email, setEmail] = useState(initialEmail);
  const [verificationToken, setVerificationToken] = useState<string | undefined>(initialToken);
  const [otp, setOtp] = useState('');
  const [expiresAt, setExpiresAt] = useState<string | null>(initialExpiresAt);
  const [resendAvailableAt, setResendAvailableAt] = useState<string | null>(initialResendAvailableAt);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [busy, setBusy] = useState(false);
  const [resending, setResending] = useState(false);
  const [changingEmail, setChangingEmail] = useState(false);
  const [showChangeEmail, setShowChangeEmail] = useState(false);
  const [newEmail, setNewEmail] = useState('');
  const [error, setError] = useState<string | null>(
    initialRateLimitError ||
      (initialDeliveryError ? formatDeliveryFailure(initialDeliveryError) : null),
  );
  const [notice, setNotice] = useState<string | null>(
    initialEmailSent && !initialDeliveryError && !initialRateLimitError && initialExpiresAt
      ? `Verification code sent to ${initialEmail}. Check your inbox to complete verification.`
      : null,
  );

  // Tick every second for OTP expiry and resend cooldown countdowns
  useEffect(() => {
    const id = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  // Sync verification state from backend on mount (survives page refresh; auto-sends for logged-in unverified sessions when no active OTP exists)
  const onVerifiedRef = useRef(onVerified);
  onVerifiedRef.current = onVerified;
  const initialEmailRef = useRef(initialEmail);
  initialEmailRef.current = initialEmail;
  const initialTokenRef = useRef(initialToken);
  initialTokenRef.current = initialToken;

  useEffect(() => {
    if (!sessionMode && !initialTokenRef.current) return;
    let active = true;
    (async () => {
      try {
        const status = await getOtpVerificationStatus(sessionMode ? undefined : initialTokenRef.current);
        if (!active) return;
        if (!status.ok) {
          if (status.error) setError(status.error);
          return;
        }
        const targetEmail = status.email || initialEmailRef.current;
        if (status.email) setEmail(status.email);
        if (status.email_verified) {
          await onVerifiedRef.current(targetEmail);
          return;
        }
        const hasActiveOtp = Boolean(status.expires_at && secondsUntil(status.expires_at) > 0);
        if (hasActiveOtp) {
          setExpiresAt(status.expires_at ?? null);
          setResendAvailableAt(status.resend_available_at ?? null);
          if (status.delivery_error || status.email_sent === false) {
            setError(formatDeliveryFailure(status.delivery_error));
            setNotice(null);
          } else {
            setNotice(`Verification code sent to ${targetEmail}. Check your inbox to complete verification.`);
            setError(null);
          }
        } else if (sessionMode) {
          const sent = await resendEmailOtp();
          if (!active) return;
          if (sent.ok) {
            setExpiresAt(sent.expires_at ?? null);
            setResendAvailableAt(sent.resend_available_at ?? null);
            if (sent.email_sent) {
              setNotice(`Verification code sent to ${targetEmail}. Check your inbox to complete verification.`);
              setError(null);
            } else {
              setNotice(null);
              setError(formatDeliveryFailure(sent.delivery_error));
            }
          } else if (sent.error) {
            if (sent.resend_available_at) setResendAvailableAt(sent.resend_available_at);
            setNotice(null);
            setError(sent.error);
          }
        }
      } catch (err) {
        if (active) {
          setError(err instanceof Error ? err.message : 'Unable to connect to verification service.');
        }
      }
    })();
    return () => {
      active = false;
    };
  }, [sessionMode]);

  const expiryRemaining = secondsUntil(expiresAt, nowMs);
  const resendCooldown = secondsUntil(resendAvailableAt, nowMs);
  const isExpired = Boolean(expiresAt) && expiryRemaining === 0;
  const newEmailCheck = validateSignupEmail(newEmail);

  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = otp.replace(/\D/g, '').slice(0, 6);
    if (cleaned.length !== 6) {
      setError('Enter the 6-digit verification code.');
      return;
    }

    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await verifyEmailOtp(cleaned, sessionMode ? undefined : verificationToken);
      if (!res.ok) {
        setError(res.error || 'Verification failed. Please check your code and try again.');
        return;
      }
      setNotice('Email verified successfully. Activating your account...');
      await onVerified(res.email ?? email);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verification failed. Please try again.');
    } finally {
      setBusy(false);
    }
  };

  const handleResend = async () => {
    if (resendCooldown > 0 || resending) return;
    setResending(true);
    setError(null);
    setNotice(null);
    try {
      const res = await resendEmailOtp(sessionMode ? undefined : verificationToken);
      if (res.resend_available_at) {
        setResendAvailableAt(res.resend_available_at);
      }
      if (!res.ok) {
        setError(res.error || 'Unable to send a new verification code.');
        return;
      }
      setExpiresAt(res.expires_at ?? null);
      setOtp('');
      if (res.email_sent) {
        setNotice(`A new 6-digit verification code was sent to ${email}.`);
      } else {
        setError(formatDeliveryFailure(res.delivery_error));
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to resend verification code.');
    } finally {
      setResending(false);
    }
  };

  const handleChangeEmail = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newEmailCheck.valid) {
      setError(newEmailCheck.error ?? 'Enter a valid email address.');
      return;
    }

    setChangingEmail(true);
    setError(null);
    setNotice(null);
    try {
      const res = await changeVerificationEmail(newEmail.trim(), sessionMode ? undefined : verificationToken);
      if (!res.ok) {
        setError(res.error || 'Could not update email address.');
        return;
      }
      const updatedEmail = res.email ?? newEmail.trim().toLowerCase();
      setEmail(updatedEmail);
      if (res.verification_token) {
        setVerificationToken(res.verification_token);
      }
      setExpiresAt(res.expires_at ?? null);
      setResendAvailableAt(res.resend_available_at ?? null);
      setOtp('');
      setNewEmail('');
      setShowChangeEmail(false);
      if (res.email_sent) {
        setNotice(`Email updated. A new 6-digit verification code was sent to ${updatedEmail}.`);
      } else {
        setError(res.delivery_error || `Email updated to ${updatedEmail}, but code delivery failed. Click Resend OTP.`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not update email address.');
    } finally {
      setChangingEmail(false);
    }
  };

  return (
    <div className="dark:bg-slate-950 dark:text-slate-100 min-h-screen bg-slate-100 text-slate-900">
      <div className="pointer-events-none fixed inset-0 overflow-hidden">
        <div className="absolute -top-40 -right-40 h-96 w-96 rounded-full bg-primary-600/10 blur-3xl" />
        <div className="absolute -bottom-40 -left-40 h-96 w-96 rounded-full bg-accent-600/5 blur-3xl" />
      </div>

      <div className="relative flex min-h-screen items-center justify-center px-4 py-10">
        <div className="w-full max-w-md">
          <div className="mb-6 text-center">
            <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-primary-600/20 ring-1 ring-primary-500/30">
              <Radar className="h-7 w-7 text-primary-500" />
            </div>
            <h1 className="mt-4 text-2xl font-bold dark:text-white text-slate-900">
              {requiredMode ? 'Email Verification Required' : 'Verify your email'}
            </h1>
            <p className="mt-1 text-sm dark:text-slate-400 text-slate-500">
              Confirm ownership of your mailbox before accessing DomainPulses
            </p>
          </div>

          <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/70 border-slate-200 bg-white p-6 shadow-xl backdrop-blur-md">
            <div className="mb-4 flex items-center justify-between gap-2 rounded-xl border dark:border-slate-800 dark:bg-slate-950/60 border-slate-200 bg-slate-50 px-3.5 py-2.5">
              <div className="flex min-w-0 items-center gap-2.5">
                <Mail className="h-4 w-4 shrink-0 text-primary-500" />
                <div className="min-w-0">
                  <p className="text-[11px] font-medium dark:text-slate-400 text-slate-500">Registered email</p>
                  <p className="truncate text-sm font-semibold dark:text-white text-slate-900">{email}</p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setShowChangeEmail((v) => !v);
                  setError(null);
                }}
                className="flex shrink-0 items-center gap-1 rounded-lg px-2 py-1 text-xs font-medium text-primary-500 hover:bg-primary-500/10"
              >
                <Edit3 className="h-3.5 w-3.5" />
                Change Email
              </button>
            </div>

            {error && (
              <div className="mb-4 flex items-start gap-2 rounded-lg border border-error-500/20 bg-error-500/10 px-3 py-2 text-sm text-error-600 dark:text-error-400" role="alert">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            {notice && (
              <div className="mb-4 flex items-start gap-2 rounded-lg border border-accent-500/20 bg-accent-500/10 px-3 py-2 text-sm text-accent-700 dark:text-accent-300" role="status">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{notice}</span>
              </div>
            )}

            {showChangeEmail && (
              <form onSubmit={handleChangeEmail} className="mb-5 space-y-3 rounded-xl border dark:border-slate-800 dark:bg-slate-950/50 border-slate-200 bg-slate-50 p-3.5">
                <label htmlFor="changeEmailInput" className="block text-xs font-semibold dark:text-slate-300 text-slate-700">
                  New email address
                </label>
                <input
                  id="changeEmailInput"
                  type="email"
                  required
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                  placeholder="you@company.com"
                  className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-900 dark:text-white border-slate-300 bg-white px-3 py-2 text-sm outline-none focus:border-primary-500"
                />
                {newEmail.trim().length > 0 && !newEmailCheck.valid && (
                  <p className="text-xs text-error-600 dark:text-error-400">{newEmailCheck.error}</p>
                )}
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setShowChangeEmail(false);
                      setNewEmail('');
                    }}
                    className="rounded-lg px-3 py-1.5 text-xs font-medium dark:text-slate-400 text-slate-600 hover:bg-slate-200 dark:hover:bg-slate-800"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={changingEmail || !newEmailCheck.valid}
                    className="flex items-center gap-1.5 rounded-lg bg-primary-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-primary-700 disabled:opacity-50"
                  >
                    {changingEmail && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                    Update & Send Code
                  </button>
                </div>
              </form>
            )}

            <form onSubmit={handleVerify} className="space-y-4">
              <div>
                <div className="mb-1.5 flex items-center justify-between">
                  <label htmlFor="otpInput" className="text-xs font-semibold dark:text-slate-300 text-slate-700">
                    6-digit verification code
                  </label>
                  {expiresAt && (
                    <span
                      className={`flex items-center gap-1 text-xs font-mono ${
                        isExpired ? 'text-error-500' : 'dark:text-slate-400 text-slate-500'
                      }`}
                    >
                      <Clock className="h-3 w-3" />
                      {isExpired ? 'Expired' : `Expires in ${formatCountdown(expiryRemaining)}`}
                    </span>
                  )}
                </div>
                <input
                  id="otpInput"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={6}
                  value={otp}
                  onChange={(e) => setOtp(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="000000"
                  aria-label="6-digit verification code"
                  className="w-full rounded-xl border dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder-slate-700 border-slate-300 bg-slate-50 text-slate-900 placeholder-slate-400 py-3 px-4 text-center font-mono text-2xl font-bold tracking-[0.5em] outline-none transition-colors focus:border-primary-500 focus:ring-2 focus:ring-primary-500/20"
                />
              </div>

              <button
                type="submit"
                disabled={busy || otp.length !== 6}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-primary-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
                Verify Email
              </button>
            </form>

            <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t dark:border-slate-800 border-slate-200 pt-4 text-xs">
              <button
                type="button"
                onClick={handleResend}
                disabled={resending || resendCooldown > 0}
                className="flex items-center gap-1.5 font-semibold text-primary-500 hover:underline disabled:cursor-not-allowed disabled:opacity-50"
              >
                {resending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
                {resendCooldown > 0 ? `Resend OTP (${resendCooldown}s)` : 'Resend OTP'}
              </button>

              <button
                type="button"
                onClick={() => void onBackOrSignOut()}
                className="flex items-center gap-1 dark:text-slate-400 text-slate-500 hover:dark:text-slate-200 hover:text-slate-700"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                {sessionMode ? 'Sign out' : 'Back to sign in'}
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
