import { useEffect, useState } from 'react';
import { Radar, Loader2, Mail, Lock, User as UserIcon, AlertCircle, CheckCircle2, XCircle, Eye, EyeOff, ArrowRight, X } from 'lucide-react';
import { getAuthPersistence, setAuthPersistence, supabase } from '@/lib/supabase';
import { checkUnverifiedLogin, signUpWithPolicy } from '@/lib/api';
import { validateSignupEmail } from '@/lib/emailValidation';
import { OtpVerificationScreen } from '@/components/OtpVerificationScreen';

type Mode = 'login' | 'signup' | 'reset';

interface AuthScreenProps {
  onSuccess: () => void;
  asModal?: boolean;
  initialMode?: Mode;
  onClose?: () => void;
}

const PENDING_OTP_STORAGE_KEY = 'dp_pending_otp_verification';

function readStoredPendingVerification(): PendingVerificationState | null {
  if (typeof window === 'undefined') return null;
  try {
    const raw = window.sessionStorage.getItem(PENDING_OTP_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<PendingVerificationState>;
    if (typeof parsed.email === 'string' && parsed.email && typeof parsed.verificationToken === 'string' && parsed.verificationToken) {
      return {
        email: parsed.email,
        verificationToken: parsed.verificationToken,
        expiresAt: parsed.expiresAt ?? null,
        resendAvailableAt: parsed.resendAvailableAt ?? null,
        emailSent: parsed.emailSent !== false,
        deliveryError: parsed.deliveryError ?? null,
        rateLimitError: parsed.rateLimitError ?? null,
        requiredMode: Boolean(parsed.requiredMode),
      };
    }
  } catch { /* ignore storage errors */ }
  return null;
}

function writeStoredPendingVerification(state: PendingVerificationState | null): void {
  if (typeof window === 'undefined') return;
  try {
    if (state) {
      window.sessionStorage.setItem(PENDING_OTP_STORAGE_KEY, JSON.stringify(state));
    } else {
      window.sessionStorage.removeItem(PENDING_OTP_STORAGE_KEY);
    }
  } catch { /* ignore storage errors */ }
}

interface PendingVerificationState {
  email: string;
  verificationToken?: string;
  expiresAt: string | null;
  resendAvailableAt: string | null;
  emailSent: boolean;
  deliveryError: string | null;
  rateLimitError: string | null;
  requiredMode: boolean;
}

export function AuthScreen({ onSuccess, asModal = false, initialMode = 'login', onClose }: AuthScreenProps) {
  const [mode, setMode] = useState<Mode>(initialMode);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [fullName, setFullName] = useState('');
  const [rememberMe, setRememberMe] = useState<boolean>(() => getAuthPersistence());
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [pendingVerification, setPendingVerification] = useState<PendingVerificationState | null>(() => readStoredPendingVerification());

  useEffect(() => {
    if (!asModal || !onClose) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy && !pendingVerification) {
        onClose();
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [asModal, onClose, busy, pendingVerification]);

  const updatePendingVerification = (next: PendingVerificationState | null) => {
    setPendingVerification(next);
    writeStoredPendingVerification(next);
  };

  const switchMode = (m: Mode) => {
    setMode(m);
    setError(null);
    setNotice(null);
  };

  const emailValidation = validateSignupEmail(email);
  const passwordRules = [
    { label: 'At least 12 characters', valid: password.length >= 12 },
    { label: 'One uppercase letter', valid: /[A-Z]/.test(password) },
    { label: 'One lowercase letter', valid: /[a-z]/.test(password) },
    { label: 'One number', valid: /\d/.test(password) },
    { label: 'One special character', valid: /[^A-Za-z0-9]/.test(password) },
  ];
  const passwordValid = passwordRules.every((rule) => rule.valid);
  const confirmationValid = confirmPassword.length > 0 && password === confirmPassword;
  const signupValid = emailValidation.valid && passwordValid && confirmationValid;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      if (mode === 'login') {
        setAuthPersistence(rememberMe);
        const { error: err } = await supabase.auth.signInWithPassword({ email: email.trim(), password });
        if (err) {
          if (/email not confirmed|not verified/i.test(err.message)) {
            const challenge = await checkUnverifiedLogin(email.trim(), password);
            updatePendingVerification({
              email: challenge.email,
              verificationToken: challenge.verification_token,
              expiresAt: challenge.expires_at,
              resendAvailableAt: challenge.resend_available_at,
              emailSent: challenge.email_sent,
              deliveryError: challenge.email_sent ? null : challenge.delivery_error,
              rateLimitError: challenge.error ?? null,
              requiredMode: true,
            });
            return;
          }
          throw err;
        }
        onSuccess();
      } else if (mode === 'signup') {
        if (!emailValidation.valid) throw new Error(emailValidation.error ?? 'Enter a valid permanent email address.');
        if (!signupValid) throw new Error('Password does not meet all requirements.');
        setAuthPersistence(true);
        const init = await signUpWithPolicy(email.trim(), password, fullName.trim());
        updatePendingVerification({
          email: init.email,
          verificationToken: init.verification_token,
          expiresAt: init.expires_at,
          resendAvailableAt: init.resend_available_at,
          emailSent: init.email_sent,
          deliveryError: init.email_sent ? null : init.delivery_error,
          rateLimitError: init.rate_limit_error ?? null,
          requiredMode: false,
        });
      } else {
        // Neutral outcome regardless of whether the account exists
        const { error: err } = await supabase.auth.resetPasswordForEmail(email.trim());
        if (err) throw err;
        setNotice(`If an account exists for ${email.trim()}, a reset link has been sent.`);
      }
    } catch (err) {
      const raw = err instanceof Error ? err.message : 'Something went wrong';
      setError(friendlyError(raw));
    } finally {
      setBusy(false);
    }
  };

  const title = mode === 'login' ? 'Sign in' : mode === 'signup' ? 'Create account' : 'Reset password';

  if (pendingVerification) {
    const otpScreen = (
      <OtpVerificationScreen
        initialEmail={pendingVerification.email}
        verificationToken={pendingVerification.verificationToken}
        initialExpiresAt={pendingVerification.expiresAt}
        initialResendAvailableAt={pendingVerification.resendAvailableAt}
        initialEmailSent={pendingVerification.emailSent}
        initialDeliveryError={pendingVerification.deliveryError}
        initialRateLimitError={pendingVerification.rateLimitError}
        requiredMode={pendingVerification.requiredMode}
        onVerified={async (verifiedEmail) => {
          updatePendingVerification(null);
          setAuthPersistence(mode === 'signup' ? true : rememberMe);
          if (password) {
            const { error: signInErr } = await supabase.auth.signInWithPassword({
              email: verifiedEmail,
              password,
            });
            if (!signInErr) {
              onSuccess();
              return;
            }
          }
          setMode('login');
          setEmail(verifiedEmail);
          setNotice('Email verified successfully. Please sign in to continue.');
        }}
        onBackOrSignOut={() => {
          updatePendingVerification(null);
          setMode('login');
          setError(null);
          setNotice(null);
        }}
      />
    );
    if (asModal) {
      return (
        <div
          className="fixed inset-0 z-50 overflow-y-auto bg-black/65 backdrop-blur-sm animate-fade-in"
          role="dialog"
          aria-modal="true"
          aria-label="Email Verification"
        >
          {onClose && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Close verification modal"
              className="fixed right-4 top-4 z-50 flex h-9 w-9 items-center justify-center rounded-lg border dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 border-slate-300 bg-white text-slate-600 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <X className="h-4 w-4" />
            </button>
          )}
          {otpScreen}
        </div>
      );
    }
    return otpScreen;
  }

  const cardContent = (
    <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900 border-slate-200 bg-white p-6 shadow-2xl">
      {asModal && (
        <div className="mb-4 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-primary-600/20 ring-1 ring-primary-500/30">
              <Radar className="h-5 w-5 text-primary-500" />
            </div>
            <div>
              <h1 className="text-base font-bold dark:text-white text-slate-900">DomainPulses</h1>
              <p className="text-[11px] dark:text-slate-400 text-slate-500">Sign in or create your account</p>
            </div>
          </div>
          {onClose && (
            <button
              type="button"
              onClick={() => !busy && onClose()}
              aria-label="Close authentication modal"
              className="flex h-8 w-8 items-center justify-center rounded-lg dark:text-slate-400 dark:hover:bg-slate-800 text-slate-500 hover:bg-slate-100"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>
      )}
      <div className="mb-5 grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => switchMode('login')}
                className={`rounded-lg px-3 py-2 text-sm font-semibold transition-colors ${
                  mode === 'login' ? 'bg-primary-600 text-white' : 'dark:text-slate-400 dark:hover:bg-slate-800 text-slate-600 hover:bg-slate-100'
                }`}
              >
                Sign in
              </button>
              <button
                type="button"
                onClick={() => switchMode('signup')}
                className={`rounded-lg px-3 py-2 text-sm font-semibold transition-colors ${
                  mode === 'signup' ? 'bg-primary-600 text-white' : 'dark:text-slate-400 dark:hover:bg-slate-800 text-slate-600 hover:bg-slate-100'
                }`}
              >
                Create account
              </button>
            </div>

            <h2 className="mb-4 text-lg font-semibold dark:text-white text-slate-900">{title}</h2>

            {error && (
              <div className="mb-4 flex items-start gap-2 rounded-lg border border-error-500/20 bg-error-500/10 px-3 py-2 text-sm text-error-600 dark:text-error-400">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}
            {notice && (
              <div className="mb-4 flex items-start gap-2 rounded-lg border border-accent-500/20 bg-accent-500/10 px-3 py-2 text-sm text-accent-700 dark:text-accent-300">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{notice}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              {mode === 'signup' && (
                <div>
                  <label htmlFor="fullName" className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Full name</label>
                  <div className="relative">
                    <UserIcon className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 dark:text-slate-500 text-slate-400" />
                    <input
                      id="fullName"
                      type="text"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      autoComplete="name"
                      placeholder="Your name"
                      className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder-slate-600 border-slate-300 bg-slate-50 text-slate-900 placeholder-slate-400 py-2.5 pl-10 pr-3 text-sm outline-none transition-colors focus:border-primary-500 focus:ring-2 focus:ring-primary-500/20"
                    />
                  </div>
                </div>
              )}
              <div>
                <label htmlFor="email" className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Email</label>
                <div className="relative">
                  <Mail className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 dark:text-slate-500 text-slate-400" />
                  <input
                    id="email"
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    autoComplete="email"
                    placeholder="you@company.com"
                    className={`w-full rounded-lg border dark:bg-slate-950 dark:text-white dark:placeholder-slate-600 bg-slate-50 text-slate-900 placeholder-slate-400 py-2.5 pl-10 pr-3 text-sm outline-none transition-colors focus:ring-2 focus:ring-primary-500/20 ${
                      mode === 'signup' && email.trim().length > 0
                        ? (emailValidation.valid ? 'border-accent-500' : 'border-error-500')
                        : 'dark:border-slate-700 border-slate-300'
                    } focus:border-primary-500`}
                  />
                </div>
                {mode === 'signup' && email.trim().length > 0 && (
                  <p className={`mt-1 text-xs ${emailValidation.valid ? 'text-accent-600 dark:text-accent-400' : 'text-error-600 dark:text-error-400'}`}>
                    {emailValidation.valid ? `Email domain (${emailValidation.domain}) is valid.` : emailValidation.error}
                  </p>
                )}
              </div>
              {mode !== 'reset' && (
                <div>
                  <label htmlFor="password" className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Password</label>
                  <div className="relative">
                    <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 dark:text-slate-500 text-slate-400" />
                    <input
                      id="password"
                      type={showPassword ? 'text' : 'password'}
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                      placeholder={mode === 'signup' ? 'Create a strong password' : 'Your password'}
                      className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder-slate-600 border-slate-300 bg-slate-50 text-slate-900 placeholder-slate-400 py-2.5 pl-10 pr-10 text-sm outline-none transition-colors focus:border-primary-500 focus:ring-2 focus:ring-primary-500/20"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 dark:text-slate-500 text-slate-400 hover:dark:text-slate-300 hover:text-slate-600"
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                    >
                      {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                  {mode === 'signup' && (
                    <div className="mt-3 rounded-lg border dark:border-slate-800 border-slate-200 bg-slate-50/70 p-3 dark:bg-slate-950/60" aria-live="polite">
                      <p className="mb-2 text-xs font-semibold dark:text-slate-300 text-slate-700">Password requirements</p>
                      <div className="grid gap-1 sm:grid-cols-2">
                        {passwordRules.map((rule) => (
                          <div key={rule.label} className={`flex items-center gap-1.5 text-xs ${rule.valid ? 'text-accent-600 dark:text-accent-400' : 'text-slate-500 dark:text-slate-400'}`}>
                            {rule.valid ? <CheckCircle2 className="h-3.5 w-3.5" /> : <XCircle className="h-3.5 w-3.5" />}
                            {rule.label}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
              {mode === 'signup' && (
                <div>
                  <label htmlFor="confirmPassword" className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Confirm password</label>
                  <div className="relative">
                    <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 dark:text-slate-500 text-slate-400" />
                    <input
                      id="confirmPassword"
                      type={showPassword ? 'text' : 'password'}
                      required
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      autoComplete="new-password"
                      placeholder="Re-enter your password"
                      className={`w-full rounded-lg border dark:bg-slate-950 dark:text-white dark:placeholder-slate-600 bg-slate-50 text-slate-900 placeholder-slate-400 py-2.5 pl-10 pr-3 text-sm outline-none transition-colors focus:ring-2 focus:ring-primary-500/20 ${confirmPassword.length > 0 ? (confirmationValid ? 'border-accent-500' : 'border-error-500') : 'dark:border-slate-700 border-slate-300'} focus:border-primary-500`}
                    />
                  </div>
                  {confirmPassword.length > 0 && (
                    <p className={`mt-1 text-xs ${confirmationValid ? 'text-accent-600 dark:text-accent-400' : 'text-error-600 dark:text-error-400'}`}>
                      {confirmationValid ? 'Passwords match.' : 'Passwords do not match.'}
                    </p>
                  )}
                </div>
              )}

              {mode === 'login' && (
                <div className="flex items-center justify-between gap-2">
                  <label htmlFor="rememberMe" className="flex cursor-pointer items-center gap-2 text-xs font-medium dark:text-slate-300 text-slate-700 select-none">
                    <input
                      id="rememberMe"
                      type="checkbox"
                      checked={rememberMe}
                      onChange={(e) => setRememberMe(e.target.checked)}
                      className="h-4 w-4 cursor-pointer rounded border-slate-300 dark:border-slate-600 bg-slate-50 dark:bg-slate-900 accent-primary-600"
                    />
                    Remember me
                  </label>
                  <span className="text-[11px] dark:text-slate-500 text-slate-400">
                    {rememberMe ? 'Stay signed in' : 'This browser session only'}
                  </span>
                </div>
              )}

              <button
                type="submit"
                disabled={busy || (mode === 'signup' && !signupValid)}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-primary-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <ArrowRight className="h-4 w-4" />}
                {mode === 'login' ? 'Sign in' : mode === 'signup' ? 'Create account' : 'Send reset link'}
              </button>
            </form>

            <div className="mt-4 flex items-center justify-between text-xs">
              {mode === 'login' ? (
                <>
                  <button onClick={() => switchMode('reset')} className="dark:text-slate-400 text-slate-500 hover:dark:text-slate-200 hover:text-slate-700 hover:underline">
                    Forgot password?
                  </button>
                  <button onClick={() => switchMode('signup')} className="font-medium text-primary-500 hover:underline">
                    Need an account? Sign up
                  </button>
                </>
              ) : (
                <button onClick={() => switchMode('login')} className="font-medium text-primary-500 hover:underline mx-auto">
                  Back to sign in
                </button>
              )}
            </div>
    </div>
  );

  if (asModal) {
    return (
      <div
        className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/65 p-4 backdrop-blur-sm animate-fade-in"
        onClick={() => !busy && onClose?.()}
        role="dialog"
        aria-modal="true"
        aria-label={title}
      >
        <div
          className="my-auto w-full max-w-md animate-slide-up"
          onClick={(e) => e.stopPropagation()}
        >
          {cardContent}
        </div>
      </div>
    );
  }

  return (
    <div className="dark:bg-slate-950 dark:text-slate-100 min-h-screen bg-slate-100 text-slate-900">
      <div className="pointer-events-none fixed inset-0 overflow-hidden">
        <div className="absolute -top-40 -right-40 h-96 w-96 rounded-full bg-primary-600/10 blur-3xl" />
        <div className="absolute -bottom-40 -left-40 h-96 w-96 rounded-full bg-accent-600/5 blur-3xl" />
      </div>
      <div className="relative flex min-h-screen items-center justify-center px-4 py-10">
        <div className="w-full max-w-md">
          <div className="mb-8 text-center">
            <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-primary-600/20 ring-1 ring-primary-500/30">
              <Radar className="h-7 w-7 text-primary-500" />
            </div>
            <h1 className="mt-4 text-2xl font-bold dark:text-white text-slate-900">DomainPulses</h1>
            <p className="mt-1 text-sm dark:text-slate-400 text-slate-500">Domain monitoring, reputation, and SSL intelligence</p>
          </div>
          {cardContent}
        </div>
      </div>
    </div>
  );
}

function friendlyError(raw: string): string {
  if (/disposable or temporary email/i.test(raw)) return raw;
  if (/valid email address|valid domain/i.test(raw)) return raw;
  if (/unable to connect|verification service|verification endpoint|timed out|not configured|awaiting verification|email delivery|otp dispatch/i.test(raw)) return raw;
  if (/invalid login credentials/i.test(raw)) return 'Incorrect email or password.';
  if (/already registered|already exists/i.test(raw)) return 'An account with this email already exists. Try signing in.';
  if (/rate limit/i.test(raw)) return 'Too many attempts. Please wait a moment and try again.';
  if (/password.*(policy|requirement)|at least 6 characters|password.*short/i.test(raw)) return 'Use at least 12 characters with uppercase, lowercase, number, and special character.';
  return 'Something went wrong. Please try again.';
}
