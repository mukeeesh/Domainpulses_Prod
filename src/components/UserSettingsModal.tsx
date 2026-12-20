import { useEffect, useState } from 'react';
import {
  X, User, Settings, Mail, Bell, Building2, CheckCircle2, AlertCircle,
  Loader2, Copy, Check, Crown, Shield, Sun, Moon, Globe, Lock, Calendar,
  Gauge,
} from 'lucide-react';
import { supabase, type Profile } from '@/lib/supabase';
import { getAlertSettings, saveAlertSettings, sendTestAlertEmail } from '@/lib/api';
import { isActivePaidProfile, getEffectiveMembershipState, getMembershipBadgeLabel } from '@/lib/membership';
import { useApp, TIME_ZONES, type TimeZoneId } from '@/lib/theme';
import { formatTimestamp } from '@/lib/format';

export interface UserSettingsModalProps {
  profile: Profile;
  isAdmin: boolean;
  domainCount: number;
  effectiveDomainLimit: number;
  alertsLocked: boolean;
  onClose: () => void;
  onProfileUpdated: () => Promise<void>;
  onOpenOrgModal: () => void;
  onUpgradeLimit: () => void;
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function UserSettingsModal({
  profile,
  isAdmin,
  domainCount,
  effectiveDomainLimit,
  alertsLocked,
  onClose,
  onProfileUpdated,
  onOpenOrgModal,
  onUpgradeLimit,
}: UserSettingsModalProps) {
  const { theme, toggleTheme, timeZone, setTimeZoneId } = useApp();

  // Editable full name
  const [fullNameDraft, setFullNameDraft] = useState(profile.full_name ?? '');
  const [nameSaving, setNameSaving] = useState(false);
  const [nameAck, setNameAck] = useState<{ ok: boolean; text: string } | null>(null);

  // Alert email & enabled toggle
  const [alertsLoading, setAlertsLoading] = useState(true);
  const [alertEmailDraft, setAlertEmailDraft] = useState(profile.alert_email ?? '');
  const [savedAlertEmail, setSavedAlertEmail] = useState(profile.alert_email ?? '');
  const [alertsEnabled, setAlertsEnabled] = useState(profile.email_alerts_enabled !== false);
  const [savedAlertsEnabled, setSavedAlertsEnabled] = useState(profile.email_alerts_enabled !== false);
  const [alertSaving, setAlertSaving] = useState(false);
  const [alertSaved, setAlertSaved] = useState(false);
  const [alertAck, setAlertAck] = useState<{ ok: boolean; text: string } | null>(null);

  const [copiedId, setCopiedId] = useState(false);

  const isActivePaid = isActivePaidProfile(profile);
  const membershipState = getEffectiveMembershipState(profile);
  const badgeLabel = getMembershipBadgeLabel(profile);

  const nameDirty = fullNameDraft.trim() !== (profile.full_name ?? '').trim();
  const alertDirty =
    alertEmailDraft.trim() !== savedAlertEmail.trim() || alertsEnabled !== savedAlertsEnabled;
  const anySaving = nameSaving || alertSaving;

  const quotaPct = effectiveDomainLimit > 0
    ? Math.min(100, Math.round((domainCount / effectiveDomainLimit) * 100))
    : 0;

  useEffect(() => {
    setFullNameDraft(profile.full_name ?? '');
  }, [profile.full_name]);

  useEffect(() => {
    let active = true;
    setAlertsLoading(true);
    (async () => {
      try {
        const settings = await getAlertSettings();
        if (!active) return;
        const email = settings.alertEmail ?? '';
        setAlertEmailDraft(email);
        setSavedAlertEmail(email);
        setAlertsEnabled(settings.enabled);
        setSavedAlertsEnabled(settings.enabled);
      } catch {
        // Best-effort; fall back to profile snapshot already in state
      } finally {
        if (active) setAlertsLoading(false);
      }
    })();
    return () => { active = false; };
  }, [profile.id]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !anySaving) onClose();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [anySaving, onClose]);

  const handleSaveName = async () => {
    const trimmed = fullNameDraft.trim();
    setNameSaving(true);
    setNameAck(null);
    try {
      const { error } = await supabase
        .from('profiles')
        .update({
          full_name: trimmed || null,
          updated_at: new Date().toISOString(),
        })
        .eq('id', profile.id);
      if (error) throw error;
      await onProfileUpdated();
      setNameAck({ ok: true, text: 'Display name updated.' });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to update display name.';
      setNameAck({ ok: false, text: msg });
    } finally {
      setNameSaving(false);
    }
  };

  const handleSaveAlerts = async () => {
    if (alertsLocked) return;
    const trimmed = alertEmailDraft.trim();
    if (trimmed && !EMAIL_RE.test(trimmed)) {
      setAlertAck({ ok: false, text: 'Enter a valid alert email address.' });
      return;
    }
    const emailChanged = trimmed !== savedAlertEmail.trim();
    setAlertSaving(true);
    setAlertAck(null);
    try {
      await saveAlertSettings({ alertEmail: trimmed || null, enabled: alertsEnabled });
      setSavedAlertEmail(trimmed);
      setSavedAlertsEnabled(alertsEnabled);
      setAlertSaved(true);
      setTimeout(() => setAlertSaved(false), 2000);
      setTimeout(() => setAlertAck((prev) => (prev?.ok ? null : prev)), 2000);
      await onProfileUpdated();

      if (trimmed && alertsEnabled && emailChanged) {
        const test = await sendTestAlertEmail({ email: trimmed });
        setAlertAck(
          test.sent
            ? { ok: true, text: `Saved and confirmation email sent to ${test.recipient ?? trimmed}.` }
            : { ok: false, text: `Saved, but confirmation email failed: ${test.error ?? 'unknown reason'}` },
        );
      } else if (!trimmed && emailChanged) {
        setAlertAck({
          ok: true,
          text: alertsEnabled
            ? 'Console alert email cleared — using your account email.'
            : 'Console alert email cleared and email notifications paused.',
        });
      } else {
        setAlertAck({
          ok: true,
          text: alertsEnabled ? 'Alert settings saved.' : 'Email notifications paused.',
        });
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to save alert settings.';
      setAlertAck({ ok: false, text: msg });
    } finally {
      setAlertSaving(false);
    }
  };

  const handleCopyId = async () => {
    try {
      await navigator.clipboard.writeText(profile.id);
      setCopiedId(true);
      setTimeout(() => setCopiedId(false), 1800);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/65 p-4 backdrop-blur-sm"
      onClick={() => { if (!anySaving) onClose(); }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="user-settings-modal-title"
        className="flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl animate-modal-pop dark:border-slate-700 dark:bg-slate-900"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div
          className={`flex items-center justify-between border-b px-5 py-4 ${
            isActivePaid
              ? 'border-gold-500/30 bg-gradient-to-r from-gold-50 via-gold-100/70 to-white dark:border-gold-400/25 dark:from-gold-950/60 dark:via-gold-900/30 dark:to-slate-900'
              : 'border-slate-200 dark:border-slate-800'
          }`}
        >
          <div className="flex items-center gap-3 min-w-0">
            <div
              className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl ${
                isActivePaid
                  ? 'bg-gold-500/15 text-gold-700 ring-1 ring-gold-500/30 dark:bg-gold-400/15 dark:text-gold-300 dark:ring-gold-400/30'
                  : 'bg-primary-500/15 text-primary-600 ring-1 ring-primary-500/25 dark:text-primary-400'
              }`}
            >
              {isActivePaid ? <Crown className="h-5 w-5" /> : <Settings className="h-5 w-5" />}
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2
                  id="user-settings-modal-title"
                  className="text-base font-bold text-slate-900 dark:text-white"
                >
                  User Profile &amp; Settings
                </h2>
                <span
                  className={`rounded px-1.5 py-0.5 text-[10px] font-bold tracking-wide ${
                    isActivePaid
                      ? 'bg-gold-600 text-white dark:bg-gold-400/25 dark:text-gold-200 dark:ring-1 dark:ring-gold-400/45'
                      : badgeLabel === 'EXPIRED'
                      ? 'bg-error-500/15 text-error-600 dark:text-error-400'
                      : 'bg-primary-500/15 text-primary-600 dark:text-primary-400'
                  }`}
                >
                  {badgeLabel}
                </span>
              </div>
              <p className="truncate text-xs text-slate-500 dark:text-slate-400">
                Manage your account information, alert delivery email, and display preferences.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={anySaving}
            aria-label="Close settings"
            className="rounded-lg p-1.5 text-slate-400 transition-colors hover:bg-slate-100 hover:text-slate-700 disabled:opacity-50 dark:hover:bg-slate-800 dark:hover:text-slate-200"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 space-y-5 overflow-y-auto px-5 py-5">
          {/* 1. User Information */}
          <section className="rounded-xl border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-slate-950/40">
            <div className="mb-3 flex items-center gap-2">
              <User className="h-4 w-4 text-primary-500" />
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-600 dark:text-slate-300">
                Account Information
              </h3>
            </div>

            {/* Editable display name */}
            <div className="mb-4">
              <label
                htmlFor="settings-full-name"
                className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400"
              >
                Full Name
              </label>
              <div className="flex gap-2">
                <input
                  id="settings-full-name"
                  type="text"
                  value={fullNameDraft}
                  onChange={(e) => {
                    setFullNameDraft(e.target.value);
                    setNameAck(null);
                  }}
                  placeholder="Your full name"
                  className="min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder-slate-400 outline-none transition-colors focus:border-primary-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white dark:placeholder-slate-600"
                />
                <button
                  type="button"
                  onClick={handleSaveName}
                  disabled={nameSaving || !nameDirty}
                  className="inline-flex shrink-0 items-center justify-center rounded-lg bg-primary-600 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {nameSaving ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : 'Save Name'}
                </button>
              </div>
              {nameAck && (
                <div
                  role="status"
                  className={`mt-2 flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs ${
                    nameAck.ok
                      ? 'border-accent-500/30 bg-accent-500/10 text-accent-700 dark:text-accent-300'
                      : 'border-error-500/30 bg-error-500/10 text-error-700 dark:text-error-300'
                  }`}
                >
                  {nameAck.ok ? <CheckCircle2 className="h-3.5 w-3.5 shrink-0" /> : <AlertCircle className="h-3.5 w-3.5 shrink-0" />}
                  <span>{nameAck.text}</span>
                </div>
              )}
            </div>

            {/* Read-only info grid */}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="rounded-lg border border-slate-200 bg-white p-3 dark:border-slate-800 dark:bg-slate-900/70">
                <div className="mb-1 flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  <Mail className="h-3 w-3" /> Email Address
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="break-all text-xs font-semibold text-slate-900 dark:text-slate-100">
                    {profile.email}
                  </span>
                  {profile.email_verified && (
                    <span className="inline-flex items-center gap-0.5 rounded bg-accent-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-accent-600 dark:text-accent-400">
                      <CheckCircle2 className="h-2.5 w-2.5" /> Verified
                    </span>
                  )}
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-white p-3 dark:border-slate-800 dark:bg-slate-900/70">
                <div className="mb-1 flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  <Shield className="h-3 w-3" /> Role &amp; Membership
                </div>
                <div className="flex flex-wrap items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
                  <span>{isAdmin ? 'Administrator' : 'Customer'}</span>
                  <span className="text-slate-400">·</span>
                  <span
                    className={
                      isActivePaid
                        ? 'text-gold-700 dark:text-gold-300'
                        : badgeLabel === 'EXPIRED'
                        ? 'text-error-600 dark:text-error-400'
                        : 'text-slate-700 dark:text-slate-300'
                    }
                  >
                    {isActivePaid ? 'Active PAID' : badgeLabel}
                  </span>
                </div>
                {profile.paid_until && (
                  <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                    {isActivePaid ? 'Valid until' : 'Plan date'}: {formatTimestamp(profile.paid_until, timeZone)}
                  </p>
                )}
                {membershipState === 'UNVERIFIED_PAID' && (
                  <p className="mt-1 text-[11px] text-warning-600 dark:text-warning-400">
                    Pending admin verification for active gold status.
                  </p>
                )}
              </div>

              <div className="rounded-lg border border-slate-200 bg-white p-3 dark:border-slate-800 dark:bg-slate-900/70">
                <div className="mb-1 flex items-center justify-between text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  <span className="flex items-center gap-1.5"><Gauge className="h-3 w-3" /> Domain Quota</span>
                  <span className="font-semibold text-slate-900 dark:text-slate-100">
                    {domainCount} / {effectiveDomainLimit}
                  </span>
                </div>
                <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                  <div
                    className={`h-full rounded-full transition-all ${
                      domainCount >= effectiveDomainLimit
                        ? 'bg-warning-500'
                        : isActivePaid
                        ? 'bg-gold-500'
                        : 'bg-primary-500'
                    }`}
                    style={{ width: `${quotaPct}%` }}
                  />
                </div>
              </div>

              {(() => {
                const emailIsVerifiedOrg = Boolean(
                  profile.email_verified && /@morningstar\.com$/i.test(profile.email ?? ''),
                );
                const effectiveOrgVerified = Boolean(profile.org_domain_verified || emailIsVerifiedOrg);
                const effectiveOrgDomain = profile.org_domain || (emailIsVerifiedOrg ? 'morningstar.com' : null);
                return (
                  <div className="rounded-lg border border-slate-200 bg-white p-3 dark:border-slate-800 dark:bg-slate-900/70">
                    <div className="mb-1 flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                      <Building2 className="h-3 w-3" /> Organization Domain
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={`truncate text-xs font-semibold ${
                          effectiveOrgVerified
                            ? 'text-primary-600 dark:text-primary-400'
                            : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        {effectiveOrgVerified && effectiveOrgDomain
                          ? effectiveOrgDomain
                          : 'Unverified'}
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          onClose();
                          onOpenOrgModal();
                        }}
                        className="shrink-0 rounded-md border border-slate-300 px-2 py-1 text-[11px] font-semibold text-slate-700 transition-colors hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                      >
                        {effectiveOrgVerified ? 'Verified' : 'Verify'}
                      </button>
                    </div>
                  </div>
                );
              })()}

              <div className="rounded-lg border border-slate-200 bg-white p-3 dark:border-slate-800 dark:bg-slate-900/70">
                <div className="mb-1 flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  <Calendar className="h-3 w-3" /> Account Created
                </div>
                <p className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  {formatTimestamp(profile.created_at, timeZone)}
                </p>
              </div>

              <div className="rounded-lg border border-slate-200 bg-white p-3 dark:border-slate-800 dark:bg-slate-900/70">
                <div className="mb-1 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  Account ID
                </div>
                <div className="flex items-center justify-between gap-2">
                  <code className="truncate font-mono text-[11px] text-slate-700 dark:text-slate-300">
                    {profile.id}
                  </code>
                  <button
                    type="button"
                    onClick={handleCopyId}
                    aria-label="Copy account ID"
                    className="inline-flex shrink-0 items-center gap-1 rounded-md border border-slate-300 px-1.5 py-0.5 text-[10px] font-semibold text-slate-600 transition-colors hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                  >
                    {copiedId ? <Check className="h-2.5 w-2.5 text-accent-500" /> : <Copy className="h-2.5 w-2.5" />}
                    {copiedId ? 'Copied' : 'Copy'}
                  </button>
                </div>
              </div>
            </div>
          </section>

          {/* 2. Console Alert Email & Notifications */}
          <section
            className={`rounded-xl border p-4 ${
              alertsLocked
                ? 'border-warning-500/30 bg-slate-100/80 dark:border-warning-500/25 dark:bg-slate-950/60'
                : 'border-slate-200 bg-slate-50/70 dark:border-slate-800 dark:bg-slate-950/40'
            }`}
          >
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {alertsLocked ? (
                  <Lock className="h-4 w-4 text-slate-400" />
                ) : (
                  <Bell className="h-4 w-4 text-primary-500" />
                )}
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-600 dark:text-slate-300">
                  Console Alert Email &amp; Notifications
                </h3>
              </div>
              {alertsLocked && (
                <span className="rounded bg-slate-500/20 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wide text-slate-600 dark:text-slate-300">
                  Paused
                </span>
              )}
            </div>

            {alertsLoading ? (
              <div className="flex items-center gap-2 py-2 text-xs text-slate-500 dark:text-slate-400">
                <Loader2 className="h-3.5 w-3.5 animate-spin" /> Loading alert settings...
              </div>
            ) : (
              <>
                <div className="mb-3 flex items-center justify-between gap-3 rounded-lg border border-slate-200 bg-white px-3 py-2.5 dark:border-slate-800 dark:bg-slate-900/70">
                  <div>
                    <p className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                      Email alerts enabled
                    </p>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">
                      Receive uptime, SSL, and brand-abuse notifications by email.
                    </p>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={alertsEnabled}
                    aria-label="Toggle email alerts"
                    disabled={alertsLocked}
                    onClick={() => {
                      setAlertsEnabled((v) => !v);
                      setAlertAck(null);
                    }}
                    className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${
                      alertsEnabled && !alertsLocked
                        ? 'bg-primary-600'
                        : 'bg-slate-300 dark:bg-slate-700'
                    }`}
                  >
                    <span
                      className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform ${
                        alertsEnabled ? 'translate-x-6' : 'translate-x-1'
                      }`}
                    />
                  </button>
                </div>

                <div>
                  <label
                    htmlFor="settings-alert-email"
                    className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400"
                  >
                    Console alert email
                  </label>
                  <div className="flex flex-col gap-2 sm:flex-row">
                    <input
                      id="settings-alert-email"
                      type="email"
                      disabled={alertsLocked}
                      value={alertEmailDraft}
                      onChange={(e) => {
                        setAlertEmailDraft(e.target.value);
                        setAlertAck(null);
                      }}
                      placeholder={profile.email || 'alerts@yourcompany.com'}
                      className="min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder-slate-400 outline-none transition-colors focus:border-primary-500 disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-white dark:placeholder-slate-600"
                    />
                    {alertsLocked ? (
                      <button
                        type="button"
                        onClick={() => {
                          onClose();
                          onUpgradeLimit();
                        }}
                        className="shrink-0 rounded-lg bg-gold-600 px-3.5 py-2 text-xs font-bold text-white transition-colors hover:bg-gold-700"
                      >
                        Upgrade to Paid (Up to 50)
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={handleSaveAlerts}
                        disabled={alertSaving || !alertDirty}
                        className="inline-flex shrink-0 items-center justify-center rounded-lg bg-primary-600 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        {alertSaving ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : alertSaved ? (
                          'Saved'
                        ) : (
                          'Save & Confirm'
                        )}
                      </button>
                    )}
                  </div>
                </div>

                {alertsLocked ? (
                  <p className="mt-2 text-[11px] text-warning-700 dark:text-warning-300">
                    Limit reached ({domainCount}/{effectiveDomainLimit}). Upgrade to a Paid plan for up to 50 domains to restore email alerts.
                  </p>
                ) : (
                  <>
                    {alertAck && (
                      <div
                        role="status"
                        className={`mt-2 flex items-start gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs ${
                          alertAck.ok
                            ? 'border-accent-500/30 bg-accent-500/10 text-accent-700 dark:text-accent-300'
                            : 'border-warning-500/30 bg-warning-500/10 text-warning-700 dark:text-warning-300'
                        }`}
                      >
                        {alertAck.ok ? (
                          <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                        ) : (
                          <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                        )}
                        <span className="break-words">{alertAck.text}</span>
                      </div>
                    )}
                    <p className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                      Where uptime &amp; brand abuse alerts for your domains are sent by default.
                    </p>
                  </>
                )}
              </>
            )}
          </section>

          {/* 3. Preferences */}
          <section className="rounded-xl border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-slate-950/40">
            <div className="mb-3 flex items-center gap-2">
              <Globe className="h-4 w-4 text-primary-500" />
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-600 dark:text-slate-300">
                Preferences
              </h3>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="flex items-center justify-between rounded-lg border border-slate-200 bg-white px-3 py-2.5 dark:border-slate-800 dark:bg-slate-900/70">
                <div>
                  <p className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                    Appearance
                  </p>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    Current: {theme === 'dark' ? 'Dark' : 'Light'} mode
                  </p>
                </div>
                <button
                  type="button"
                  onClick={toggleTheme}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-xs font-semibold text-slate-700 transition-colors hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                >
                  {theme === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
                  {theme === 'dark' ? 'Light' : 'Dark'}
                </button>
              </div>

              <div className="rounded-lg border border-slate-200 bg-white px-3 py-2.5 dark:border-slate-800 dark:bg-slate-900/70">
                <label
                  htmlFor="settings-timezone"
                  className="mb-1 block text-xs font-semibold text-slate-800 dark:text-slate-200"
                >
                  Default Timezone
                </label>
                <select
                  id="settings-timezone"
                  value={timeZone.id}
                  onChange={(e) => setTimeZoneId(e.target.value as TimeZoneId)}
                  className="w-full rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-800 outline-none transition-colors focus:border-primary-500 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                >
                  {TIME_ZONES.map((tz) => (
                    <option key={tz.id} value={tz.id}>
                      {tz.label} ({tz.offset})
                    </option>
                  ))}
                </select>
              </div>
            </div>
          </section>
        </div>

        {/* Footer */}
        <div className="flex items-center justify-end border-t border-slate-200 bg-slate-50/70 px-5 py-3 dark:border-slate-800 dark:bg-slate-900">
          <button
            type="button"
            onClick={onClose}
            disabled={anySaving}
            className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 transition-colors hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
