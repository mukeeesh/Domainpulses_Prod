import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Plus, RefreshCw, Radar, Loader2, AlertCircle, Globe, Search,
  Sun, Moon, Clock, Layers, PanelLeftClose, PanelLeftOpen, Settings,
  Trash2, FileSpreadsheet, FileText as FileTextIcon,
  LogOut, LogIn, Shield, TicketCheck, Info, Activity, ChevronDown, Bell, Building2, CheckCircle2 as VerifiedIcon,
  Crown, Download, Lock, X,
} from 'lucide-react';
import { supabase, type Domain, type DomainIntel } from '@/lib/supabase';
import { addDomain, fetchDomains, deleteDomains, removeCachedDomainIntel, toggleDomain, runChecks, runGuestChecks, addDomainsBulk, runBulkDomainLookups, fetchCveFindings, scanCves, captureSitePreviewScreenshot, fetchDomainIntelBatch, getCachedDomainIntel, getIncidentScreenshotSignedUrlsBatch, fetchMonitoringIncidents, fetchEmailAlerts, fetchBrandAbuseAlerts, lookupDomainIntel, getEffectiveDomainLimit, userFacingError, type BulkAddResult, type GuestCheckResult } from '@/lib/api';
import { isEmailAlertsLockedByDomainLimit, MAX_GUEST_OR_UNVERIFIED_DOMAINS } from '@/lib/domainLimit';
import { isActivePaidProfile, getMembershipBadgeLabel } from '@/lib/membership';
import { buildCveRows, rowsToCsv, rowsToXlsx, downloadFile } from '@/lib/cveExport';
import { buildDomainMonitoringWorkbook, downloadDomainWorkbook, filterDomainsForExport } from '@/lib/domainExport';
import { getNextNewlyAddedExpiryMs, isConfirmedOffline, isNewlyAddedWithin24h, isTransportReachable } from '@/lib/domainStatus';
import { useApp, TIME_ZONES, type TimeZoneId } from '@/lib/theme';
import { formatTimestamp } from '@/lib/format';
import { StatsOverview } from '@/components/StatsOverview';
import { DomainCard } from '@/components/DomainCard';
import { AddDomainModal } from '@/components/AddDomainModal';
import { BulkAddSummaryModal } from '@/components/BulkAddSummaryModal';
import { MonitoringLimitModal } from '@/components/MonitoringLimitModal';
import { ExpiredAccountModal } from '@/components/ExpiredAccountModal';
import { VerifyFreeAccountModal } from '@/components/VerifyFreeAccountModal';
import { EmailLinkVerifyView } from '@/components/EmailLinkVerifyView';
import { DomainDetail } from '@/components/DomainDetail';
import { AuthScreen } from '@/components/AuthScreen';
import { OtpVerificationScreen } from '@/components/OtpVerificationScreen';
import { OrgDomainVerificationModal } from '@/components/OrgDomainVerificationModal';
import { UserSettingsModal } from '@/components/UserSettingsModal';
import { CyberEmptyDashboard } from '@/components/CyberEmptyDashboard';
import { Footer } from '@/components/Footer';
import { Chatbot } from '@/components/Chatbot';
import { AboutPage } from '@/pages/AboutPage';
import { TicketsPage } from '@/pages/TicketsPage';
import { AdminPage, type AdminTab } from '@/pages/AdminPage';
import { EmailAlertsPage } from '@/pages/EmailAlertsPage';
import { PrivacyPage, TermsPage } from '@/pages/LegalPages';

const VALID_ADMIN_TABS = new Set<AdminTab>(['tree', 'members', 'alerts', 'screenshot', 'apivoid', 'founder']);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type Route =
  | { page: 'dashboard' }
  | { page: 'alerts'; incidentRef?: string | null }
  | { page: 'about' }
  | { page: 'tickets' }
  | { page: 'admin'; tab?: AdminTab; userId?: string | null; domainId?: string | null }
  | { page: 'privacy' }
  | { page: 'terms' }
  | { page: 'verify-email'; token: string };

function parseHash(): Route {
  const raw = window.location.hash.replace(/^#\/?/, '');
  const [pathPart, queryPart] = raw.split('?');
  const h = (pathPart ?? '').replace(/\/+$/, '');
  const params = new URLSearchParams(queryPart ?? '');
  if (h === 'alerts') {
    return { page: 'alerts', incidentRef: params.get('incident') };
  }
  if (h === 'about') return { page: 'about' };
  if (h === 'tickets') return { page: 'tickets' };
  if (h === 'admin' || h.startsWith('admin/')) {
    const segments = h.split('/');
    if (segments[1] === 'users' && segments[2] && UUID_RE.test(segments[2])) {
      const userId = segments[2];
      const domainId =
        segments[3] === 'domains' && segments[4] && UUID_RE.test(segments[4])
          ? segments[4]
          : null;
      return { page: 'admin', tab: 'tree', userId, domainId };
    }
    const rawTab = params.get('tab') as AdminTab | null;
    const tab: AdminTab = rawTab && VALID_ADMIN_TABS.has(rawTab) ? rawTab : 'tree';
    return { page: 'admin', tab, userId: null, domainId: null };
  }
  if (h === 'privacy') return { page: 'privacy' };
  if (h === 'terms') return { page: 'terms' };
  if (h === 'verify-email') {
    return { page: 'verify-email', token: params.get('token') ?? '' };
  }
  return { page: 'dashboard' };
}

export default function App() {
  const { session, profile, profileLoading, authLoading, isAdmin, refreshProfile, signOut } = useApp();
  const [route, setRoute] = useState<Route>(() => parseHash());
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [authModalMode, setAuthModalMode] = useState<'login' | 'signup'>('login');
  const [expiredOtpProceeded, setExpiredOtpProceeded] = useState(false);
  const [freeOtpProceeded, setFreeOtpProceeded] = useState(false);

  useEffect(() => {
    setExpiredOtpProceeded(false);
    setFreeOtpProceeded(false);
  }, [session?.user.id]);

  useEffect(() => {
    const onHash = () => setRoute(parseHash());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  // Close auth modal automatically once a session becomes active
  useEffect(() => {
    if (session && authModalOpen) {
      setAuthModalOpen(false);
    }
  }, [session, authModalOpen]);

  if (authLoading || (session && profileLoading)) {
    return (
      <div className="dark:bg-slate-950 flex min-h-screen items-center justify-center bg-slate-100">
        <Loader2 className="h-8 w-8 animate-spin text-primary-500" />
      </div>
    );
  }

  // Handle admin-issued single-use email verification links before session gates
  if (route.page === 'verify-email') {
    return (
      <EmailLinkVerifyView
        token={route.token}
        isAuthenticated={Boolean(session)}
        onVerified={refreshProfile}
        onGoToDashboard={() => {
          window.location.hash = '';
          setRoute({ page: 'dashboard' });
        }}
        onOpenSignIn={() => {
          window.location.hash = '';
          setRoute({ page: 'dashboard' });
          setAuthModalMode('login');
          setAuthModalOpen(true);
        }}
      />
    );
  }

  // Enforce backend-verified email_verified=true for authenticated sessions before granting dashboard or API access
  if (session) {
    if (profile?.email_verified !== true) {
      const isExpiredNonAdmin =
        profile?.role !== 'admin' && profile?.membership_status === 'EXPIRED';
      if (isExpiredNonAdmin && !expiredOtpProceeded) {
        return (
          <ExpiredAccountModal
            email={profile?.email ?? session.user.email ?? ''}
            initialDeadlineIso={profile?.expired_reverify_deadline_at ?? null}
            onProceedToOtp={() => setExpiredOtpProceeded(true)}
            onSignOut={signOut}
          />
        );
      }
      if (!isExpiredNonAdmin && profile?.role !== 'admin' && !freeOtpProceeded) {
        return (
          <VerifyFreeAccountModal
            email={profile?.email ?? session.user.email ?? ''}
            onProceedToOtp={() => setFreeOtpProceeded(true)}
            onSignOut={signOut}
          />
        );
      }
      return (
        <OtpVerificationScreen
          initialEmail={profile?.email ?? session.user.email ?? ''}
          requiredMode
          sessionMode
          onVerified={async () => {
            setExpiredOtpProceeded(false);
            setFreeOtpProceeded(false);
            await refreshProfile();
          }}
          onBackOrSignOut={signOut}
        />
      );
    }
  }

  // Guard: admin page is strictly for verified admins; non-admins and guests stay on Dashboard
  const effectiveRoute: Route = route.page === 'admin' && (!session || !isAdmin) ? { page: 'dashboard' } : route;

  return (
    <Shell
      key={session?.user.id ?? 'unauthenticated'}
      route={effectiveRoute}
      setRoute={setRoute}
      isAuthenticated={Boolean(session)}
      isAdmin={Boolean(session && isAdmin)}
      profile={session ? profile : null}
      refreshProfile={refreshProfile}
      signOut={signOut}
      authModalOpen={!session && authModalOpen}
      setAuthModalOpen={setAuthModalOpen}
      authModalMode={authModalMode}
      setAuthModalMode={setAuthModalMode}
    />
  );
}

interface ShellProps {
  route: Route;
  setRoute: (r: Route) => void;
  isAuthenticated: boolean;
  isAdmin: boolean;
  profile: import('@/lib/supabase').Profile | null;
  refreshProfile: () => Promise<void>;
  signOut: () => Promise<void>;
  authModalOpen: boolean;
  setAuthModalOpen: (open: boolean) => void;
  authModalMode: 'login' | 'signup';
  setAuthModalMode: (mode: 'login' | 'signup') => void;
}

function Shell({
  route,
  setRoute,
  isAuthenticated,
  isAdmin,
  profile,
  refreshProfile,
  signOut,
  authModalOpen,
  setAuthModalOpen,
  authModalMode,
  setAuthModalMode,
}: ShellProps) {
  const [accountOpen, setAccountOpen] = useState(false);
  const [orgModalOpen, setOrgModalOpen] = useState(false);
  const [settingsModalOpen, setSettingsModalOpen] = useState(false);
  const [upgradeModalOpen, setUpgradeModalOpen] = useState(false);
  const [domainCount, setDomainCount] = useState(0);
  const accountMenuRef = useRef<HTMLDivElement>(null);

  const isActivePaid = isAuthenticated && isActivePaidProfile(profile);
  const badgeLabel = getMembershipBadgeLabel(profile);
  const effectiveDomainLimit = isAuthenticated
    ? getEffectiveDomainLimit(profile)
    : MAX_GUEST_OR_UNVERIFIED_DOMAINS;
  const alertsLockedByLimit = Boolean(
    isAuthenticated && !isAdmin && isEmailAlertsLockedByDomainLimit(domainCount, effectiveDomainLimit),
  );

  useEffect(() => {
    if (!isAuthenticated || !profile?.id) {
      setDomainCount(0);
      return;
    }
    let active = true;
    (async () => {
      try {
        const { count, error } = await supabase
          .from('domains')
          .select('id', { count: 'exact', head: true })
          .eq('user_id', profile.id);
        if (active && !error && typeof count === 'number') {
          setDomainCount(count);
        }
      } catch { /* best-effort; Dashboard also syncs live count */ }
    })();
    return () => { active = false; };
  }, [isAuthenticated, profile?.id]);

  // If the signed-in user's account was deleted externally, clear the stale session & header menu.
  useEffect(() => {
    if (!isAuthenticated) return;
    let active = true;
    const verifyAccount = async () => {
      try {
        const { data, error } = await supabase.auth.getUser();
        if (active && (error || !data.user)) {
          try {
            window.localStorage.removeItem(GUEST_DOMAINS_STORAGE_KEY);
          } catch { /* ignore */ }
          await signOut();
        }
      } catch {
        // Ignore transient network errors
      }
    };
    void verifyAccount();
    const onFocus = () => { void verifyAccount(); };
    window.addEventListener('focus', onFocus);
    return () => {
      active = false;
      window.removeEventListener('focus', onFocus);
    };
  }, [isAuthenticated, signOut]);

  useEffect(() => {
    if (!accountOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (accountMenuRef.current && !accountMenuRef.current.contains(e.target as Node)) {
        setAccountOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setAccountOpen(false);
    };
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [accountOpen]);

  const navigateHash = (hash: string) => {
    const clean = hash.replace(/^#\/?/, '');
    window.location.hash = clean;
    setRoute(parseHash());
    setAccountOpen(false);
  };

  const nav = (r: Route['page']) => {
    navigateHash(r === 'dashboard' ? '' : r);
  };

  const openAuthModal = (mode: 'login' | 'signup' = 'login') => {
    setAccountOpen(false);
    setAuthModalMode(mode);
    setAuthModalOpen(true);
  };

  const handleSwitchToSignUp = async () => {
    setAccountOpen(false);
    try {
      window.localStorage.removeItem(GUEST_DOMAINS_STORAGE_KEY);
    } catch {
      // Ignore storage removal errors
    }
    await signOut();
    setAuthModalMode('signup');
    setAuthModalOpen(true);
  };

  return (
    <div className="dark:bg-slate-950 dark:text-slate-100 flex min-h-screen flex-col bg-slate-100 text-slate-900">
      <header className="dark:border-slate-800 dark:bg-slate-900/80 sticky top-0 z-40 border-b border-slate-200 bg-white/90 backdrop-blur-md">
        <div className="flex w-full items-center justify-between gap-2 px-3 py-3 sm:px-6">
          <button onClick={() => nav('dashboard')} className="flex shrink-0 items-center gap-2.5 text-left sm:gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-primary-600/20 ring-1 ring-primary-500/30">
              <Radar className="h-5 w-5 text-primary-500" />
            </div>
            <div className="flex flex-col leading-tight">
              <span className="font-sans text-sm font-bold tracking-tight dark:text-white text-slate-900 sm:text-base">
                DomainPulses
              </span>
              <span className="mt-0.5 flex items-center gap-1.5 font-mono text-[10px] font-medium tracking-[0.06em] sm:text-[11px]">
                <span className="relative flex h-2 w-2 shrink-0">
                  <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                  <span className="relative inline-flex h-2 w-2 rounded-full bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.9)]" />
                </span>
                <span className="animate-pulse bg-gradient-to-r from-cyan-400 via-primary-400 to-emerald-400 bg-clip-text font-semibold text-transparent">
                  Monitoring the pulses of your domains every 30 mins
                </span>
              </span>
            </div>
          </button>
          <nav className="hidden items-center gap-1 sm:flex">
            <NavBtn active={route.page === 'dashboard'} onClick={() => nav('dashboard')} icon={<Activity className="h-3.5 w-3.5" />}>Dashboard</NavBtn>
            {!isAuthenticated || alertsLockedByLimit ? (
              <button
                type="button"
                onClick={() => setUpgradeModalOpen(true)}
                aria-label="Email Alerts (upgrade required)"
                title={
                  !isAuthenticated
                    ? 'Free/unauthenticated limit: 5 domains. Verify an account for 10 domains (Paid: up to 50).'
                    : `Email alerts paused — ${domainCount}/${effectiveDomainLimit} domain limit reached. Verify for 10 or upgrade to Paid for up to 50 domains.`
                }
                className="flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium text-slate-400 opacity-55 transition-colors hover:bg-slate-200/60 hover:opacity-80 dark:text-slate-500 dark:hover:bg-slate-800/60"
              >
                <Lock className="h-3.5 w-3.5" />
                <span>Email Alerts</span>
              </button>
            ) : (
              <NavBtn active={route.page === 'alerts'} onClick={() => nav('alerts')} icon={<Bell className="h-3.5 w-3.5" />}>Email Alerts</NavBtn>
            )}
            <NavBtn active={route.page === 'tickets'} onClick={() => nav('tickets')} icon={<TicketCheck className="h-3.5 w-3.5" />}>Support</NavBtn>
            <NavBtn active={route.page === 'about'} onClick={() => nav('about')} icon={<Info className="h-3.5 w-3.5" />}>About</NavBtn>
            {isAdmin && (
              <NavBtn
                active={route.page === 'admin'}
                onClick={() => nav('admin')}
                icon={
                  <svg
                    className="h-4 w-4 shrink-0"
                    viewBox="0 0 24 24"
                    fill="none"
                    aria-hidden="true"
                  >
                    <defs>
                      <linearGradient id="dp-admin-grad" x1="0" y1="0" x2="24" y2="24" gradientUnits="userSpaceOnUse">
                        <stop offset="0%" stopColor="#fde047" />
                        <stop offset="50%" stopColor="#f59e0b" />
                        <stop offset="100%" stopColor="#d97706" />
                      </linearGradient>
                    </defs>
                    <path
                      d="M12 2L4 5.5v5.5c0 5.2 3.4 9.9 8 11 4.6-1.1 8-5.8 8-11V5.5L12 2z"
                      fill="url(#dp-admin-grad)"
                      fillOpacity="0.18"
                      stroke="url(#dp-admin-grad)"
                      strokeWidth="1.8"
                      strokeLinejoin="round"
                    />
                    <path
                      d="M8.8 12.2l2.1 2.1 4.4-4.6"
                      stroke="url(#dp-admin-grad)"
                      strokeWidth="1.9"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </svg>
                }
              >
                <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-gold-700 dark:text-gold-300">Admin</span>
              </NavBtn>
            )}
          </nav>
          <div ref={accountMenuRef} className="relative flex shrink-0 items-center justify-end gap-2">
            {!isAuthenticated || !profile ? (
              <div className="flex shrink-0 items-center gap-2">
                <button
                  type="button"
                  onClick={() => openAuthModal('login')}
                  className="hidden h-8 shrink-0 items-center rounded-lg border border-slate-300/80 bg-white/70 px-3 text-xs font-medium text-slate-700 backdrop-blur-sm transition-all hover:border-slate-400 hover:bg-white hover:text-slate-900 dark:border-slate-700/80 dark:bg-slate-900/60 dark:text-slate-300 dark:hover:border-slate-600 dark:hover:bg-slate-800 dark:hover:text-white sm:inline-flex"
                >
                  Sign In
                </button>
                <button
                  type="button"
                  onClick={() => openAuthModal('signup')}
                  aria-label="Sign In / Sign Up"
                  className="group relative inline-flex h-8 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg bg-gradient-to-r from-primary-600 via-primary-500 to-cyan-500 px-3 text-xs font-semibold text-white shadow-md shadow-primary-600/25 ring-1 ring-white/20 transition-all duration-200 hover:-translate-y-0.5 hover:shadow-lg hover:shadow-primary-500/35 active:translate-y-0"
                >
                  <LogIn className="h-3.5 w-3.5 shrink-0 transition-transform duration-200 group-hover:translate-x-0.5" />
                  <span>Sign Up Free</span>
                </button>
              </div>
            ) : (
              <>
                <button
                  type="button"
                  onClick={() => setAccountOpen((v) => !v)}
                  aria-label="User Profile"
                  aria-expanded={accountOpen}
                  title={profile?.email ?? undefined}
                  className={`flex h-8 items-center gap-1.5 rounded-lg border px-2.5 text-xs font-semibold transition-all sm:gap-2 ${isAdmin
                    ? 'border-gold-500/60 bg-gradient-to-r from-gold-50 via-gold-100 to-gold-50 text-gold-900 shadow-sm ring-1 ring-gold-500/25 hover:from-gold-100 hover:to-gold-200 dark:border-gold-400/55 dark:from-gold-950/90 dark:via-gold-900/75 dark:to-gold-950/90 dark:text-gold-200 dark:ring-gold-400/25 dark:hover:from-gold-900/90 dark:hover:to-gold-800/80'
                    : isActivePaid
                      ? 'border-emerald-500/60 bg-gradient-to-r from-emerald-50 via-emerald-100 to-emerald-50 text-emerald-900 shadow-sm ring-1 ring-emerald-500/25 hover:from-emerald-100 hover:to-emerald-200 dark:border-emerald-400/55 dark:from-emerald-950/90 dark:via-emerald-900/75 dark:to-emerald-950/90 dark:text-emerald-200 dark:ring-emerald-400/25 dark:hover:from-emerald-900/90 dark:hover:to-emerald-800/80'
                      : 'dark:border-slate-700 dark:bg-slate-800/50 dark:text-slate-300 border-slate-300 bg-slate-50 text-slate-600 hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                >
                  {(isAdmin || isActivePaid) && (
                    <Crown className={`h-3.5 w-3.5 shrink-0 ${isAdmin ? 'text-gold-600 dark:text-gold-300' : 'text-emerald-600 dark:text-emerald-300'}`} />
                  )}
                  <span className="hidden max-w-[140px] truncate sm:inline">
                    {profile?.full_name || profile?.email || 'Account'}
                  </span>
                  <span
                    className={`rounded px-1.5 py-0.5 text-[10px] font-bold tracking-wide ${isAdmin
                      ? 'bg-gold-600 text-white dark:bg-gold-500/25 dark:text-gold-200 dark:ring-1 dark:ring-gold-400/45'
                      : isActivePaid
                        ? 'bg-emerald-600 text-white dark:bg-emerald-500/25 dark:text-emerald-200 dark:ring-1 dark:ring-emerald-400/45'
                        : badgeLabel === 'EXPIRED'
                          ? 'bg-error-500/15 text-error-600 dark:text-error-400'
                          : 'bg-primary-500/15 text-primary-500'
                      }`}
                  >
                    {isAdmin ? 'ADMIN' : badgeLabel}
                  </span>
                  <ChevronDown className="h-3.5 w-3.5 shrink-0" />
                </button>
                {accountOpen && (
                  <div className="absolute right-0 top-10 z-50 w-60 rounded-xl border dark:border-slate-700 dark:bg-slate-900 border-slate-200 bg-white py-1 shadow-2xl">
                    <div
                      className={`border-b px-3 py-2 ${isAdmin
                        ? 'border-gold-500/30 bg-gradient-to-r from-gold-50 to-gold-100/70 dark:border-gold-400/25 dark:from-gold-950/60 dark:to-slate-900'
                        : isActivePaid
                          ? 'border-emerald-500/30 bg-gradient-to-r from-emerald-50 to-emerald-100/70 dark:border-emerald-400/25 dark:from-emerald-950/60 dark:to-slate-900'
                          : 'dark:border-slate-800 border-slate-200'
                        }`}
                    >
                      <div className="flex items-center gap-1.5">
                        {(isAdmin || isActivePaid) && <Crown className={`h-3.5 w-3.5 shrink-0 ${isAdmin ? 'text-gold-600 dark:text-gold-300' : 'text-emerald-600 dark:text-emerald-300'}`} />}
                        <p className={`truncate text-sm font-semibold ${isAdmin ? 'text-gold-900 dark:text-gold-200' : isActivePaid ? 'text-emerald-900 dark:text-emerald-200' : 'dark:text-white text-slate-900'}`}>
                          {profile?.full_name || 'Account'}
                        </p>
                      </div>
                      <p className="truncate text-xs dark:text-slate-400 text-slate-500">{profile?.email}</p>
                      <p className={`mt-1 text-xs ${isAdmin ? 'font-medium text-gold-800 dark:text-gold-300' : isActivePaid ? 'font-medium text-emerald-800 dark:text-emerald-300' : 'dark:text-slate-400 text-slate-500'}`}>
                        {isAdmin ? 'Administrator' : 'Customer'} · {isActivePaid ? 'Active PAID subscription' : `${badgeLabel} membership`}
                      </p>
                      <div className="mt-1.5 flex flex-wrap gap-1.5">
                        <span className="inline-flex items-center gap-1 rounded bg-accent-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-accent-500">
                          <VerifiedIcon className="h-2.5 w-2.5" /> Email Verified
                        </span>
                        {(() => {
                          const emailDomain = (profile?.email ?? '').split('@')[1]?.toLowerCase() ?? '';
                          const isFreePublic = new Set([
                            'gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.in', 'outlook.com',
                            'hotmail.com', 'live.com', 'msn.com', 'icloud.com', 'me.com',
                            'proton.me', 'protonmail.com', 'aol.com', 'mail.com', 'gmx.com',
                            'yandex.com', 'zoho.com', 'rediffmail.com',
                          ]).has(emailDomain);
                          const isOrgVerified = Boolean(
                            profile?.org_domain_verified ||
                            (profile?.email_verified && emailDomain && !isFreePublic)
                          );
                          return (
                            <span className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold ${isOrgVerified ? 'bg-emerald-500/15 text-emerald-400' : 'bg-slate-500/15 text-slate-400'}`}>
                              <Building2 className="h-2.5 w-2.5" />
                              {isOrgVerified ? 'Org Verified' : 'Org Unverified'}
                            </span>
                          );
                        })()}
                        <span className="inline-flex items-center rounded bg-slate-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-slate-600 dark:text-slate-300">
                          Domains: {domainCount}/{effectiveDomainLimit}
                        </span>
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setAccountOpen(false);
                        setSettingsModalOpen(true);
                      }}
                      className="flex w-full items-center justify-between gap-2 px-3 py-2 text-sm dark:text-slate-300 text-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <span className="flex items-center gap-2">
                        <Settings className="h-3.5 w-3.5" /> Settings
                      </span>
                      {alertsLockedByLimit && (
                        <span className="rounded bg-slate-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-slate-500 dark:text-slate-400">
                          Alerts paused
                        </span>
                      )}
                    </button>
                    <button
                      onClick={() => {
                        setAccountOpen(false);
                        setOrgModalOpen(true);
                      }}
                      className="flex w-full items-center gap-2 px-3 py-2 text-sm dark:text-slate-300 text-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <Building2 className="h-3.5 w-3.5" /> Organization Domain
                    </button>
                    {alertsLockedByLimit ? (
                      <button
                        type="button"
                        onClick={() => {
                          setAccountOpen(false);
                          setUpgradeModalOpen(true);
                        }}
                        className="flex w-full items-center justify-between gap-2 px-3 py-2 text-sm text-slate-400 opacity-70 hover:bg-slate-100 dark:text-slate-500 dark:hover:bg-slate-800"
                        title="Upgrade to a Paid plan for up to 50 domains to restore Email Alerts"
                      >
                        <span className="flex items-center gap-2">
                          <Lock className="h-3.5 w-3.5" /> Email Alerts
                        </span>
                        <span className="rounded bg-gold-500/20 px-1.5 py-0.5 text-[10px] font-bold text-gold-700 dark:text-gold-300">
                          Upgrade
                        </span>
                      </button>
                    ) : (
                      <button onClick={() => nav('alerts')} className="flex w-full items-center gap-2 px-3 py-2 text-sm dark:text-slate-300 text-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800">
                        <Bell className="h-3.5 w-3.5" /> Email Alerts
                      </button>
                    )}
                    <button onClick={() => nav('tickets')} className="flex w-full items-center gap-2 px-3 py-2 text-sm dark:text-slate-300 text-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800">
                      <TicketCheck className="h-3.5 w-3.5" /> Support Tickets
                    </button>
                    <button onClick={() => nav('about')} className="flex w-full items-center gap-2 px-3 py-2 text-sm dark:text-slate-300 text-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800">
                      <Info className="h-3.5 w-3.5" /> About Us
                    </button>
                    {isAdmin && (
                      <button onClick={() => nav('admin')} className="flex w-full items-center gap-2 px-3 py-2 text-sm dark:text-slate-300 text-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800">
                        <Shield className="h-3.5 w-3.5" /> Admin Panel
                      </button>
                    )}
                    <button
                      onClick={() => {
                        try {
                          window.localStorage.removeItem(GUEST_DOMAINS_STORAGE_KEY);
                        } catch {
                          // Ignore storage removal errors
                        }
                        signOut();
                        window.location.hash = '';
                      }}
                      className="flex w-full items-center gap-2 border-t dark:border-slate-800 border-slate-200 px-3 py-2 text-sm text-error-500 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <LogOut className="h-3.5 w-3.5" /> Sign out
                    </button>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      </header>

      <main className="flex-1">
        {route.page === 'dashboard' && (
          <Dashboard
            isAuthenticated={isAuthenticated}
            userId={profile?.id ?? null}
            onOpenAuth={openAuthModal}
            onSwitchToSignUp={handleSwitchToSignUp}
            onDomainCountChange={setDomainCount}
            alertsLocked={alertsLockedByLimit}
            canViewScreenshots={Boolean(isAuthenticated)}
          />
        )}
        {route.page === 'alerts' && (
          <EmailAlertsPage
            initialIncidentRef={route.incidentRef ?? null}
            onOpenAuth={openAuthModal}
            alertsLocked={alertsLockedByLimit}
            domainCount={domainCount}
            domainLimit={effectiveDomainLimit}
            onUpgradeLimit={() => setUpgradeModalOpen(true)}
          />
        )}
        {route.page === 'about' && <AboutPage />}
        {route.page === 'tickets' && <TicketsPage isAdmin={isAdmin} onOpenAuth={openAuthModal} />}
        {route.page === 'admin' && isAdmin && (
          <AdminPage
            initialTab={route.tab ?? 'tree'}
            selectedUserId={route.userId ?? null}
            selectedDomainId={route.domainId ?? null}
            onNavigateHash={navigateHash}
          />
        )}
        {route.page === 'privacy' && <PrivacyPage />}
        {route.page === 'terms' && <TermsPage />}
      </main>

      <Footer />
      <Chatbot />
      {isAuthenticated && profile && settingsModalOpen && (
        <UserSettingsModal
          profile={profile}
          isAdmin={isAdmin}
          domainCount={domainCount}
          effectiveDomainLimit={effectiveDomainLimit}
          alertsLocked={alertsLockedByLimit}
          onClose={() => setSettingsModalOpen(false)}
          onProfileUpdated={refreshProfile}
          onOpenOrgModal={() => setOrgModalOpen(true)}
          onUpgradeLimit={() => setUpgradeModalOpen(true)}
        />
      )}
      {isAuthenticated && orgModalOpen && (
        <OrgDomainVerificationModal
          userEmail={profile?.email ?? ''}
          emailVerified={profile?.email_verified === true}
          onClose={() => setOrgModalOpen(false)}
          onVerified={refreshProfile}
        />
      )}
      {upgradeModalOpen && (
        <MonitoringLimitModal
          isAuthenticated={isAuthenticated}
          currentEmail={profile?.email ?? null}
          currentCount={domainCount}
          currentLimit={effectiveDomainLimit}
          onClose={() => setUpgradeModalOpen(false)}
          onSignIn={() => {
            setUpgradeModalOpen(false);
            openAuthModal('login');
          }}
          onSignUp={() => {
            setUpgradeModalOpen(false);
            openAuthModal('signup');
          }}
          onSwitchToSignUp={async () => {
            setUpgradeModalOpen(false);
            await handleSwitchToSignUp();
          }}
        />
      )}
      {!isAuthenticated && authModalOpen && (
        <AuthScreen
          key={authModalMode}
          asModal
          initialMode={authModalMode}
          onClose={() => setAuthModalOpen(false)}
          onSuccess={() => {
            setAuthModalOpen(false);
            window.location.hash = '';
            setRoute({ page: 'dashboard' });
          }}
        />
      )}
    </div>
  );
}

function NavBtn({ active, onClick, icon, children }: { active: boolean; onClick: () => void; icon: React.ReactNode; children: React.ReactNode }) {
  return (
    <button
      onClick={onClick}
      className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${active
        ? 'bg-primary-600/10 text-primary-600 dark:text-primary-400'
        : 'dark:text-slate-400 dark:hover:bg-slate-800 text-slate-600 hover:bg-slate-100'
        }`}
    >
      {icon}
      {children}
    </button>
  );
}

function Dashboard({
  isAuthenticated,
  userId,
  onOpenAuth,
  onSwitchToSignUp,
  onDomainCountChange,
  alertsLocked = false,
  canViewScreenshots = false,
}: {
  isAuthenticated: boolean;
  userId?: string | null;
  onOpenAuth: (mode?: 'login' | 'signup') => void;
  onSwitchToSignUp: () => Promise<void>;
  onDomainCountChange: (count: number) => void;
  alertsLocked?: boolean;
  canViewScreenshots?: boolean;
}) {
const GUEST_DOMAINS_STORAGE_KEY = 'domainpulses_guest_domains_v1';
const GUEST_DOMAINS_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7-day retention for abandoned guest domains

interface GuestDomainsEnvelope {
  domains: Domain[];
  savedAt: string;
}

function readCachedGuestDomains(): Domain[] {
  try {
    const raw = window.localStorage.getItem(GUEST_DOMAINS_STORAGE_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return (parsed as Domain[]).filter((d) => d && typeof d.name === 'string' && d.name.trim().length > 0);
    }
    if (parsed && typeof parsed === 'object' && Array.isArray((parsed as GuestDomainsEnvelope).domains)) {
      const env = parsed as GuestDomainsEnvelope;
      const savedMs = Date.parse(env.savedAt);
      if (Number.isFinite(savedMs) && Date.now() - savedMs > GUEST_DOMAINS_TTL_MS) {
        window.localStorage.removeItem(GUEST_DOMAINS_STORAGE_KEY);
        return [];
      }
      return env.domains.filter((d) => d && typeof d.name === 'string' && d.name.trim().length > 0);
    }
    return [];
  } catch {
    return [];
  }
}

function writeCachedGuestDomains(domains: Domain[]): void {
  try {
    if (domains.length === 0) {
      window.localStorage.removeItem(GUEST_DOMAINS_STORAGE_KEY);
      return;
    }
    const envelope: GuestDomainsEnvelope = {
      domains,
      savedAt: new Date().toISOString(),
    };
    window.localStorage.setItem(GUEST_DOMAINS_STORAGE_KEY, JSON.stringify(envelope));
  } catch {
    // Ignore storage quota errors
  }
}

  const [domains, setDomains] = useState<Domain[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [exportMessage, setExportMessage] = useState<string | null>(null);
  const [showAdd, setShowAdd] = useState(false);
  const [showBulkModal, setShowBulkModal] = useState(false);
  const [limitModalState, setLimitModalState] = useState<{
    open: boolean;
    skippedDomains: string[];
  }>({ open: false, skippedDomains: [] });
  const [selected, setSelected] = useState<Domain | null>(null);
  const [checking, setChecking] = useState(false);
  const [checkMessage, setCheckMessage] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<'all' | 'up' | 'down' | 'paused' | 'monitoring' | 'parked' | 'clean' | 'malicious' | 'ssl_missing' | 'newly_added'>('all');
  const [sslFilter, setSslFilter] = useState<'all' | 'active' | 'expiring' | 'expired' | 'missing'>('all');
  const [repFilter, setRepFilter] = useState<'all' | 'clean' | 'suspicious' | 'malicious'>('all');
  const [timeFilter, setTimeFilter] = useState<'all' | '2h' | '4h' | '6h' | '12h' | '24h' | '7d' | '30d' | 'custom'>('all');
  const [customDateFrom, setCustomDateFrom] = useState('');
  const [customDateTo, setCustomDateTo] = useState('');
  const [checkedIds, setCheckedIds] = useState<Set<string>>(new Set());
  const [resetHiddenIds, setResetHiddenIds] = useState<Set<string>>(() => {
    try {
      const raw = window.localStorage.getItem('domainpulses_reset_hidden_ids_v1');
      if (!raw) return new Set();
      const parsed: unknown = JSON.parse(raw);
      return Array.isArray(parsed) ? new Set(parsed.filter((id): id is string => typeof id === 'string')) : new Set();
    } catch {
      return new Set();
    }
  });
  useEffect(() => {
    try {
      window.localStorage.setItem('domainpulses_reset_hidden_ids_v1', JSON.stringify(Array.from(resetHiddenIds)));
    } catch { /* ignore quota errors */ }
  }, [resetHiddenIds]);
  const [showBulkRemove, setShowBulkRemove] = useState(false);
  const [bulkRemoving, setBulkRemoving] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const exportMenuRef = useRef<HTMLDivElement>(null);
  const [bulkRefreshing, setBulkRefreshing] = useState(false);

  useEffect(() => {
    if (!exportOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(e.target as Node)) {
        setExportOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setExportOpen(false);
    };
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [exportOpen]);
  const [bulkProgress, setBulkProgress] = useState<{ done: number; total: number } | null>(null);
  const [bulkShotProgress, setBulkShotProgress] = useState<{ done: number; total: number } | null>(null);
  const [ssSummaryPopup, setSsSummaryPopup] = useState<{ ok: number; failed: number; total: number } | null>(null);
  const [bulkToggling, setBulkToggling] = useState(false);
  // Guards against duplicate concurrent scans (toolbar Refresh All Domains / bulk refresh)
  const scanInFlightRef = useRef(false);
  // Guards against duplicate concurrent guest-domain migrations on auth/OTP completion
  const guestMigrationInFlightRef = useRef(false);
  // Tracks domain IDs already auto-dispatched for initial one-time check/screenshot
  // so unchecked (never-checked) domains are initialized once without duplicate jobs.
  const autoCheckedIdsRef = useRef<Set<string>>(new Set());
  const { theme, toggleTheme, timeZone, setTimeZoneId, profile } = useApp();
  const effectiveDomainLimit = isAuthenticated ? getEffectiveDomainLimit(profile) : MAX_GUEST_OR_UNVERIFIED_DOMAINS;
  const canExportReports = profile?.role === 'admin' || profile?.can_export_reports !== false;
  const canBulkImport = profile?.role === 'admin' || profile?.can_bulk_import !== false;
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [sidebarHovered, setSidebarHovered] = useState(false);
  const [sidebarInputFocused, setSidebarInputFocused] = useState(false);
  const [tzOpen, setTzOpen] = useState(false);

  // Animate sidebar popping out once per browser tab load/refresh (never on in-app page switches)
  useEffect(() => {
    const win = window as Window & { __dpSidebarIntroShown?: boolean };
    if (win.__dpSidebarIntroShown) return;
    win.__dpSidebarIntroShown = true;
    const raf = window.requestAnimationFrame(() => {
      setSidebarOpen(true);
    });
    return () => window.cancelAnimationFrame(raf);
  }, []);

  const tzShortLabels: Record<TimeZoneId, string> = {
    UTC: 'UTC', CST: 'CST', CDT: 'CDT', IST: 'IST', EST: 'EST', PST: 'PST',
    PDT: 'PDT', GMT: 'GMT', CET: 'CET', JST: 'JST', AEST: 'AEST',
  };

  // Sidebar multi-add
  const [bulkInput, setBulkInput] = useState('');
  const [bulkLoading, setBulkLoading] = useState(false);
  const [bulkResult, setBulkResult] = useState<BulkAddResult | null>(null);
  const [bulkLookupStats, setBulkLookupStats] = useState<{ total: number; completed: number; failed: number } | null>(null);
  const [showBulkSummary, setShowBulkSummary] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  // Auto-collapse left sidebar after 1.5 seconds of inactivity (paused while hovering, typing, or importing)
  useEffect(() => {
    if (!sidebarOpen || sidebarHovered || sidebarInputFocused || bulkLoading) return;
    const timer = window.setTimeout(() => {
      setSidebarOpen(false);
    }, 1500);
    return () => window.clearTimeout(timer);
  }, [sidebarOpen, sidebarHovered, sidebarInputFocused, bulkLoading]);

  // Auto-dismiss domain check success banner after 2 seconds
  useEffect(() => {
    if (!checkMessage) return;
    const timer = window.setTimeout(() => {
      setCheckMessage(null);
    }, 2000);
    return () => window.clearTimeout(timer);
  }, [checkMessage]);

  // Auto-dismiss error/action-failure banner after 5 seconds
  useEffect(() => {
    if (!error) return;
    const timer = window.setTimeout(() => {
      setError(null);
    }, 5000);
    return () => window.clearTimeout(timer);
  }, [error]);

  // Persist guest/free scan data locally so it survives navigation to signup/OTP
  // and page refreshes until OTP verification completes. Never overwrite stored
  // pending guest domains with an empty list on an unauthenticated mount/refresh.
  useEffect(() => {
    if (isAuthenticated || loading) return;
    const guestOnly = domains.filter((d) => d.id.startsWith('guest-'));
    if (guestOnly.length > 0) {
      writeCachedGuestDomains(guestOnly);
    }
  }, [domains, isAuthenticated, loading]);

  const load = useCallback(async () => {
    if (!isAuthenticated) {
      // Do not display cached guest domain cards on an unauthenticated load/refresh,
      // but keep GUEST_DOMAINS_STORAGE_KEY intact until OTP verification completes
      // or the user explicitly signs out.
      setDomains([]);
      onDomainCountChange(0);
      setLoading(false);
      return;
    }
    setError(null);
    try {
      const loadStart = typeof performance !== 'undefined' ? performance.now() : Date.now();
      let data = await fetchDomains(userId ?? undefined);

      // Immediately render existing saved domains before kicking off background
      // guest-domain migration or intelligence/screenshot prefetches.
      if (data.length > 0) {
        setDomains(data);
        onDomainCountChange(data.length);
        setLoading(false);
        if (typeof performance !== 'undefined') {
          console.debug(`[DP-032] initial domain cards rendered in ${Math.round(performance.now() - loadStart)}ms`);
        }
        // Kick off batched intel + signed URL prefetches in parallel
        void fetchDomainIntelBatch(data.map((d) => d.id)).catch(() => { /* cards handle fallback */ });
        const shotPaths = data.flatMap((d) => [
          d.recovery_screenshot_path ?? '',
          d.outage_screenshot_path ?? '',
          !d.recovery_screenshot_path && !d.outage_screenshot_path ? (d.latest_screenshot_path ?? '') : '',
        ]).filter(Boolean);
        if (shotPaths.length > 0) {
          void getIncidentScreenshotSignedUrlsBatch(shotPaths).catch(() => { /* cards handle fallback */ });
        }
      }

      // Retain and migrate domains added in guest mode after verified sign-in/OTP.
      // Never clear pending guest storage before transfer succeeds so partial/network
      // failures remain safely retryable. Run independent inserts concurrently.
      const cachedGuest = readCachedGuestDomains();
      if (cachedGuest.length > 0 && !guestMigrationInFlightRef.current) {
        guestMigrationInFlightRef.current = true;
        try {
          const existingNames = new Set(data.map((d) => d.name.toLowerCase()));
          const remainingGuest: Domain[] = [];
          const addedDomains: Domain[] = [];

          const candidates = cachedGuest.filter((guest) => {
            const target = (guest.url || guest.name || '').trim();
            const normalizedName = (guest.name || '').trim().toLowerCase().replace(/^www\./, '');
            if (!target || !normalizedName) return false;
            return !existingNames.has(normalizedName);
          });

          const results = await Promise.allSettled(
            candidates.map(async (guest) => {
              const target = (guest.url || guest.name || '').trim();
              const normalizedName = (guest.name || '').trim().toLowerCase().replace(/^www\./, '');
              // addDomain() enforces authenticated user ownership (supabase.auth.getUser()),
              // RLS, per-user domain limits, and ALWAYS sets enabled: false (PAUSED).
              const added = await addDomain(target, guest.alert_email ?? null);
              return { guest, added, normalizedName };
            })
          );

          results.forEach((result, idx) => {
            const guest = candidates[idx];
            const normalizedName = (guest.name || '').trim().toLowerCase().replace(/^www\./, '');
            if (result.status === 'fulfilled') {
              const { added } = result.value;
              existingNames.add(added.name.toLowerCase());
              addedDomains.push(added);
              // Kick off intel lookup + one-time HTTP/screenshot check concurrently
              // while keeping scheduled monitoring PAUSED (enabled: false).
              autoCheckedIdsRef.current.add(added.id);
              void Promise.allSettled([
                lookupDomainIntel(added),
                runChecks(added.id),
              ]).then(() => {
                void fetchDomains().then((fresh) => {
                  setDomains(fresh);
                  onDomainCountChange(fresh.length);
                }).catch(() => { /* keep current cards */ });
              });
            } else {
              const migrationErr = result.reason;
              const errName = migrationErr instanceof Error ? migrationErr.name : '';
              if (errName === 'DuplicateDomainError') {
                existingNames.add(normalizedName);
              } else if (errName === 'DomainLimitReachedError') {
                // Plan limit reached — do not keep retrying infinitely
              } else {
                // Transient/network failure — preserve for safe retry on next load
                remainingGuest.push(guest);
              }
            }
          });

          writeCachedGuestDomains(remainingGuest);

          if (addedDomains.length > 0) {
            data = await fetchDomains();
            void fetchDomainIntelBatch(data.map((d) => d.id)).catch(() => { /* cards handle fallback */ });
          }
        } finally {
          guestMigrationInFlightRef.current = false;
        }
      }

      setDomains(data);
      onDomainCountChange(data.length);

      // DP-032: Auto-initialize one-time HTTP reachability & screenshot checks for any
      // saved domains that have never been checked (last_checked_at == null).
      // Scheduled monitoring remains PAUSED (enabled: false) until explicitly resumed.
      const uncheckedDomains = data.filter(
        (d) => !d.last_checked_at && !autoCheckedIdsRef.current.has(d.id)
      );
      if (uncheckedDomains.length > 0) {
        uncheckedDomains.forEach((d) => autoCheckedIdsRef.current.add(d.id));
        void Promise.allSettled(
          uncheckedDomains.map((d) => runChecks(d.id))
        ).then(() => {
          void fetchDomains().then((fresh) => {
            setDomains(fresh);
            onDomainCountChange(fresh.length);
          }).catch(() => { /* keep current cards */ });
        });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load domains');
    } finally {
      setLoading(false);
    }
  }, [isAuthenticated, userId, onDomainCountChange]);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    if (!isAuthenticated) return;
    const interval = setInterval(() => load(), 60000);
    return () => clearInterval(interval);
  }, [load, isAuthenticated]);

  const handleRunChecks = async () => {
    if (!isAuthenticated) {
      if (domains.length === 0) {
        onOpenAuth();
        return;
      }
      if (scanInFlightRef.current) return;
      scanInFlightRef.current = true;
      setChecking(true);
      setCheckMessage(null);
      setError(null);
      try {
        const result = await runGuestChecks(domains.slice(0, MAX_GUEST_OR_UNVERIFIED_DOMAINS));
        applyGuestCheckResults(result.results);
        setCheckMessage(`Checked ${result.checked} domain${result.checked === 1 ? '' : 's'} — ${result.up} up, ${result.down} down (guest mode, up to ${MAX_GUEST_OR_UNVERIFIED_DOMAINS})`);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Guest check failed');
      } finally {
        scanInFlightRef.current = false;
        setChecking(false);
      }
      return;
    }
    if (scanInFlightRef.current) return;
    scanInFlightRef.current = true;
    setChecking(true);
    setCheckMessage(null);
    setError(null);
    try {
      // Run fast reachability check first and immediately refresh saved data + batched screenshots.
      // Heavy intel lookups and CVE scans continue in the background without blocking the UI.
      const result = await runChecks();
      setCheckMessage(`Refreshed ${result.checked} domain${result.checked === 1 ? '' : 's'} — ${result.up} up, ${result.down} down`);
      await load();

      if (domains.length > 0) {
        void runBulkDomainLookups(domains, {
          onSuccess: (dom, intel) => handleIntelUpdated(dom.id, intel),
          onError: () => {},
        }).catch(() => {});
        void Promise.allSettled(domains.map((dom) => scanCves(dom.id)));
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Check failed');
    } finally {
      scanInFlightRef.current = false;
      setChecking(false);
    }
  };

  const handleBulkCaptureScreenshots = async () => {
    if (!isAuthenticated || bulkShotProgress || domains.length === 0) return;
    const pool = checkedIds.size > 0
      ? domains.filter((d) => checkedIds.has(d.id))
      : domains;
    if (pool.length === 0) return;
    // Never waste SS API quota on domains that already have a stored screenshot
    const targets = pool.filter(
      (d) => !d.latest_screenshot_path && !d.recovery_screenshot_path && !d.outage_screenshot_path
    );
    const skipped = pool.length - targets.length;
    if (targets.length === 0) {
      setCheckMessage(`Skipped ${skipped} domain${skipped === 1 ? '' : 's'} — screenshots already exist.`);
      setSsSummaryPopup({ ok: 0, failed: 0, total: skipped });
      return;
    }
    setBulkShotProgress({ done: 0, total: targets.length });
    setError(null);
    setCheckMessage(null);
    let ok = 0;
    let failed = 0;
    try {
      for (let i = 0; i < targets.length; i += 1) {
        const d = targets[i];
        try {
          await captureSitePreviewScreenshot(d);
          ok += 1;
        } catch (err) {
          console.error(`[bulk-ss] failed for ${d.name}:`, err);
          failed += 1;
        }
        setBulkShotProgress({ done: i + 1, total: targets.length });
      }
      setCheckMessage(
        `Bulk screenshots complete: ${ok} captured${failed > 0 ? `, ${failed} failed` : ''}${skipped > 0 ? `, ${skipped} skipped (already saved)` : ''}`
      );
      setSsSummaryPopup({ ok, failed, total: targets.length });
      await load();
    } finally {
      setBulkShotProgress(null);
    }
  };

  const restoreRemovedDomains = useCallback((removed: Domain[]) => {
    if (removed.length === 0) return;
    setDomains((current) => {
      const existingIds = new Set(current.map((d) => d.id));
      const toRestore = removed.filter((d) => !existingIds.has(d.id));
      if (toRestore.length === 0) return current;
      const next = [...toRestore, ...current].sort(
        (a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime(),
      );
      onDomainCountChange(next.length);
      return next;
    });
  }, [onDomainCountChange]);

  const handleDelete = async (id: string) => {
    const target = domains.find((d) => d.id === id) ?? null;
    const isGuestTarget = !isAuthenticated || id.startsWith('guest-');

    setError(null);
    setSelected((prev) => (prev?.id === id ? null : prev));
    setCheckedIds((prev) => {
      if (!prev.has(id)) return prev;
      const next = new Set(prev);
      next.delete(id);
      return next;
    });
    removeCachedDomainIntel(id);
    setDomains((prev) => {
      const next = prev.filter((d) => d.id !== id);
      onDomainCountChange(next.length);
      return next;
    });

    if (isGuestTarget) return;

    try {
      await deleteDomains([id]);
    } catch (err) {
      if (target) restoreRemovedDomains([target]);
      setError(userFacingError(err, 'Delete failed'));
    }
  };

  const applyGuestCheckResults = useCallback((results: GuestCheckResult[]) => {
    const byName = new Map(results.map((r) => [r.name.toLowerCase(), r]));
    setDomains((prev) =>
      prev.map((d) => {
        const hit = byName.get((d.name || '').toLowerCase());
        if (!hit) return d;
        return {
          ...d,
          last_status: hit.last_status,
          last_status_code: hit.last_status_code,
          last_response_time_ms: hit.last_response_time_ms,
          last_checked_at: hit.last_checked_at,
          ssl_expires_at: hit.ssl_expires_at ?? d.ssl_expires_at,
          reputation_badge: hit.reputation_badge ?? d.reputation_badge,
          ...(typeof hit.rep_harmless === 'number' ? { rep_harmless: hit.rep_harmless } : {}),
          ...(typeof hit.rep_malicious === 'number' ? { rep_malicious: hit.rep_malicious } : {}),
          ...(typeof hit.is_parked === 'boolean' ? { is_parked: hit.is_parked } : {}),
          ...(hit.parked_reason !== undefined ? { parked_reason: hit.parked_reason } : {}),
          ...(hit.parked_checked_at ? { parked_checked_at: hit.parked_checked_at } : {}),
          ...(hit.is_for_sale ? { is_for_sale: hit.is_for_sale } : {}),
          transport_availability: hit.transport_availability,
          http_classification: hit.http_classification,
          http_status_label: hit.http_status_label,
          network_status: hit.network_status,
          last_error: hit.last_error,
        };
      }),
    );
  }, []);

  const handleRenameDomain = useCallback(async (id: string, newName: string) => {
    const cleaned = newName.replace(/^https?:\/\//i, '').replace(/\/.*$/, '').trim().toLowerCase();
    if (!cleaned || !cleaned.includes('.')) return;
    const newUrl = `https://${cleaned}`;
    const target = domains.find((d) => d.id === id);
    if (!target) return;

    const updatedDomain: Domain = {
      ...target,
      name: cleaned,
      url: newUrl,
      last_status: null,
      last_status_code: null,
      last_checked_at: null,
      ssl_expires_at: null,
      is_parked: false,
      parked_reason: null,
    };

    setDomains((prev) => prev.map((d) => (d.id === id ? updatedDomain : d)));
    setCheckMessage(`Renamed to ${cleaned} — re-checking...`);

    if (!isAuthenticated || id.startsWith('guest-')) {
      try {
        const res = await runGuestChecks([updatedDomain]);
        applyGuestCheckResults(res.results);
        setCheckMessage(`Renamed and checked ${cleaned}`);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Re-check failed');
      }
      return;
    }

    try {
      const { error: upErr } = await supabase
        .from('domains')
        .update({ name: cleaned, url: newUrl })
        .eq('id', id);
      if (upErr) throw upErr;
      await runChecks(id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Rename failed');
      await load();
    }
  }, [domains, isAuthenticated, applyGuestCheckResults, load]);

  const handleToggle = async (id: string, enabled: boolean) => {
    if (!isAuthenticated || id.startsWith('guest-')) {
      setError('Create an account to view or perform monitoring features.');
      onOpenAuth('signup');
      return;
    }
    try {
      await toggleDomain(id, enabled);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Toggle failed');
    }
  };

  const handleBulkToggleMonitoring = async (enable: boolean) => {
    if (!isAuthenticated) {
      setError('Create an account to view or perform monitoring features.');
      onOpenAuth('signup');
      return;
    }
    if (bulkToggling || checkedIds.size === 0) return;
    const eligible = filtered.filter((d) => checkedIds.has(d.id) && (enable ? !d.enabled : d.enabled));
    if (eligible.length === 0) {
      setCheckMessage(
        enable
          ? 'No paused domains selected to resume.'
          : 'No active monitoring domains selected to pause.',
      );
      return;
    }

    setBulkToggling(true);
    setError(null);
    setCheckMessage(null);

    try {
      const succeededIds = new Set<string>();
      const failedIds: string[] = [];

      if (!isAuthenticated) {
        for (const d of eligible) succeededIds.add(d.id);
      } else {
        const results = await Promise.allSettled(
          eligible.map(async (d) => {
            if (!d.id.startsWith('guest-')) {
              await toggleDomain(d.id, enable);
            }
            return d.id;
          }),
        );
        results.forEach((res, idx) => {
          if (res.status === 'fulfilled') {
            succeededIds.add(res.value);
          } else {
            failedIds.push(eligible[idx].name);
          }
        });
      }

      if (succeededIds.size > 0) {
        setDomains((prev) =>
          prev.map((d) => (succeededIds.has(d.id) ? { ...d, enabled: enable } : d)),
        );
        setCheckedIds((prev) => {
          const next = new Set(prev);
          succeededIds.forEach((id) => next.delete(id));
          return next;
        });
      }

      const actionLabel = enable ? 'Resumed monitoring for' : 'Paused monitoring for';
      if (succeededIds.size > 0 && failedIds.length === 0) {
        setCheckMessage(
          `${actionLabel} ${succeededIds.size} domain${succeededIds.size === 1 ? '' : 's'}.`,
        );
      } else if (succeededIds.size > 0 && failedIds.length > 0) {
        setCheckMessage(
          `${actionLabel} ${succeededIds.size} domain${succeededIds.size === 1 ? '' : 's'}.`,
        );
        setError(
          `Failed to update ${failedIds.length} domain${failedIds.length === 1 ? '' : 's'}: ${failedIds.join(', ')}`,
        );
      } else {
        setError(
          `Failed to ${enable ? 'resume' : 'pause'} monitoring for ${failedIds.length} domain${failedIds.length === 1 ? '' : 's'}: ${failedIds.join(', ')}`,
        );
      }
    } finally {
      setBulkToggling(false);
    }
  };

  // Bulk refresh: per-domain check + intel for every selected domain, with
  // progress and a shared in-flight guard so a scan can never run twice.

  const handleBulkRefresh = async () => {
    if (scanInFlightRef.current || checkedIds.size === 0) return;
    if (!isAuthenticated) {
      const targets = domains.filter((d) => checkedIds.has(d.id)).slice(0, MAX_GUEST_OR_UNVERIFIED_DOMAINS);
      if (targets.length === 0) return;
      scanInFlightRef.current = true;
      setBulkRefreshing(true);
      setError(null);
      setBulkProgress({ done: 0, total: targets.length });
      try {
        const result = await runGuestChecks(targets);
        applyGuestCheckResults(result.results);
        setBulkProgress({ done: targets.length, total: targets.length });
        setCheckMessage(`Checked ${result.checked} domain${result.checked === 1 ? '' : 's'}: ${result.up} up, ${result.down} down (guest mode, up to ${MAX_GUEST_OR_UNVERIFIED_DOMAINS})`);
        setCheckedIds(new Set());
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Guest check failed');
      } finally {
        scanInFlightRef.current = false;
        setBulkRefreshing(false);
        setBulkProgress(null);
      }
      return;
    }
    scanInFlightRef.current = true;
    setBulkRefreshing(true);
    setError(null);
    const targets = filtered.filter((d) => checkedIds.has(d.id) && !d.id.startsWith('guest-'));
    if (targets.length === 0) {
      scanInFlightRef.current = false;
      setBulkRefreshing(false);
      setError('Sign in to scan these domains.');
      return;
    }
    setBulkProgress({ done: 0, total: targets.length });
    let done = 0;
    let failures = 0;
    let lastError = '';
    try {
      const lookupsPromise = Promise.allSettled(
        targets.map(async (target) => {
          try {
            const intel = await lookupDomainIntel(target);
            handleIntelUpdated(target.id, intel);
          } catch (err) {
            failures++;
            lastError = err instanceof Error ? err.message : 'Intel scan failed';
          } finally {
            done++;
            setBulkProgress({ done, total: targets.length });
          }
        }),
      );
      const checksPromise = Promise.allSettled(
        targets.map((target) => runChecks(target.id)),
      );
      setResetHiddenIds((prev) => {
        const next = new Set(prev);
        for (const t of targets) next.add(t.id);
        return next;
      });
      await lookupsPromise;
      // Do not block the toolbar or monitoring/paused controls waiting for background checks/screenshots.
      void checksPromise.then(() => load()).catch(() => { /* keep current cards */ });
      if (failures === targets.length) {
        setError(
          `Intel scan failed for all ${targets.length} domain${targets.length === 1 ? '' : 's'}${lastError ? `: ${lastError}` : '.'}`,
        );
        setCheckMessage(null);
      } else {
        setCheckMessage(
          `Refreshed ${targets.length} domain${targets.length === 1 ? '' : 's'}${failures > 0 ? ` — ${failures} intel scan${failures === 1 ? '' : 's'} failed` : ''}`,
        );
      }
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Bulk refresh failed');
    } finally {
      scanInFlightRef.current = false;
      setBulkRefreshing(false);
      setBulkProgress(null);
    }
  };

  const handleRefreshDomain = async (domain: Domain) => {
    if (scanInFlightRef.current) return;
    if (!isAuthenticated || domain.id.startsWith('guest-')) {
      scanInFlightRef.current = true;
      setError(null);
      try {
        const result = await runGuestChecks([domain]);
        applyGuestCheckResults(result.results);
        setCheckMessage(`Checked ${domain.name}: ${result.up} up, ${result.down} down (guest mode)`);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Guest check failed');
      } finally {
        scanInFlightRef.current = false;
      }
      return;
    }
    scanInFlightRef.current = true;
    setError(null);
    try {
      const [intelResult, checkResult] = await Promise.allSettled([
        lookupDomainIntel(domain, { force: true }),
        runChecks(domain.id),
      ]);
      if (intelResult.status === 'fulfilled') {
        handleIntelUpdated(domain.id, intelResult.value);
      }
      if (intelResult.status === 'rejected' && checkResult.status === 'rejected') {
        const err = intelResult.reason;
        setError(err instanceof Error ? err.message : 'Refresh failed');
      } else if (intelResult.status === 'rejected') {
        const err = intelResult.reason;
        setError(err instanceof Error ? err.message : 'Intelligence refresh failed');
      } else if (checkResult.status === 'rejected') {
        const err = checkResult.reason;
        setError(err instanceof Error ? err.message : 'Check refresh failed');
      }
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Refresh failed');
      await load();
    } finally {
      scanInFlightRef.current = false;
    }
  };

  const handleIntelUpdated = useCallback((domainId: string, intel: DomainIntel) => {
    setDomains((prev) =>
      prev.map((d) => {
        if (d.id !== domainId) return d;
        return {
          ...d,
          reputation_badge: intel.reputation_badge ?? d.reputation_badge,
          ssl_expires_at: intel.ssl_info?.valid_to ?? d.ssl_expires_at,
          is_parked: (intel.parked_check?.is_parked || intel.parked_check?.is_for_sale) ?? d.is_parked,
          parked_reason: intel.parked_check?.reason ?? d.parked_reason,
          parked_checked_at: intel.parked_check?.checked_at ?? d.parked_checked_at,
        };
      }),
    );
    setSelected((prev) => {
      if (!prev || prev.id !== domainId) return prev;
      return {
        ...prev,
        reputation_badge: intel.reputation_badge ?? prev.reputation_badge,
        ssl_expires_at: intel.ssl_info?.valid_to ?? prev.ssl_expires_at,
        is_parked: (intel.parked_check?.is_parked || intel.parked_check?.is_for_sale) ?? prev.is_parked,
        parked_reason: intel.parked_check?.reason ?? prev.parked_reason,
        parked_checked_at: intel.parked_check?.checked_at ?? prev.parked_checked_at,
      };
    });
  }, []);

  const handleDomainAdded = useCallback(async (domain?: Domain) => {
    setNowMs(Date.now());
    await load();
    if (domain) {
      setCheckMessage(`Added ${domain.name} to monitoring — running initial availability & intelligence checks.`);
      try {
        await runChecks(domain.id);
        await load();
      } catch { /* uptime check is best-effort after single add */ }
    }
    // DomainCard auto-loads intelligence on mount (with queued in-flight deduplication).
  }, [load]);

  const formatBulkStatus = (addedCount: number, stats: { total: number; completed: number; failed: number }): string => {
    const pending = Math.max(0, stats.total - stats.completed - stats.failed);
    const parts = [`${stats.completed} completed`];
    if (pending > 0) parts.push(`${pending} pending`);
    if (stats.failed > 0) parts.push(`${stats.failed} failed`);
    return `${addedCount} domain${addedCount === 1 ? '' : 's'} added successfully. Intelligence lookup: ${parts.join(', ')}.`;
  };

  const handleOpenAddSingle = () => {
    if (domains.length >= effectiveDomainLimit) {
      setLimitModalState({ open: true, skippedDomains: [] });
      return;
    }
    if (!isAuthenticated) {
      setShowBulkModal(true);
      return;
    }
    setShowAdd(true);
  };

  const handleBulkAdd = async () => {
    const lines = bulkInput.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
    if (lines.length === 0) return;
    if (!isAuthenticated) {
      const existingNames = new Set(domains.map((d) => (d.name || '').toLowerCase()));
      const normalized = Array.from(
        new Set(
          lines
            .map((l) => l.replace(/^https?:\/\//i, '').replace(/\/.*$/, '').trim().toLowerCase())
            .filter((d) => d && !existingNames.has(d))
        )
      );
      const remaining = Math.max(0, MAX_GUEST_OR_UNVERIFIED_DOMAINS - domains.length);
      const allowed = normalized.slice(0, remaining);
      const skipped = normalized.slice(remaining);
      if (skipped.length > 0) {
        setLimitModalState({
          open: true,
          skippedDomains: skipped,
        });
        setBulkInput('');
        if (allowed.length === 0) return;
      }
      const now = new Date().toISOString();
      const guestDomains = allowed.map((domainName, idx) => ({
        id: `guest-${Date.now()}-${idx}-${domainName}`,
        user_id: null,
        name: domainName,
        url: `https://${domainName}`,
        enabled: false,
        check_interval_seconds: 1800,
        last_status: null,
        last_response_time_ms: null,
        last_status_code: null,
        last_checked_at: null,
        ssl_expires_at: null,
        is_parked: false,
        parked_reason: null,
        parked_checked_at: null,
        reputation_badge: 'UNKNOWN',
        last_error: null,
        created_at: now,
        updated_at: now,
      })) as Domain[];
      setDomains((prev) => [...guestDomains, ...prev]);
      setBulkInput('');
      if (guestDomains.length > 0) {
        setBulkLoading(true);
        try {
          const checkRes = await runGuestChecks(guestDomains);
          applyGuestCheckResults(checkRes.results);
          setCheckMessage(`Added and checked ${checkRes.checked} domain${checkRes.checked === 1 ? '' : 's'}: ${checkRes.up} up, ${checkRes.down} down (guest mode, up to ${MAX_GUEST_OR_UNVERIFIED_DOMAINS})`);
        } catch (err) {
          setError(err instanceof Error ? err.message : 'Guest check failed');
        } finally {
          setBulkLoading(false);
        }
      }
      return;
    }
    if (!canBulkImport) {
      setError('Bulk domain import is disabled for your account. Contact an administrator to request access.');
      return;
    }
    if (lines.length === 0) return;
    setBulkLoading(true);
    setBulkResult(null);
    setBulkLookupStats(null);
    setError(null);
    try {
      const result = await addDomainsBulk(lines);
      setBulkResult(result);
      if (result.limitReached && result.added.length === 0 && result.alreadyMonitored.length === 0 && result.batchDuplicates.length === 0) {
        setLimitModalState({ open: true, skippedDomains: result.limitSkipped });
      } else {
        setShowBulkSummary(true);
      }
      if (result.added.length > 0) {
        setBulkInput('');
        setNowMs(Date.now());
      }
      const refreshedDomains = await fetchDomains();
      setDomains(refreshedDomains);
      setBulkLoading(false);

      if (result.addedDomains.length > 0) {
        let completed = 0;
        let failed = 0;
        const total = result.addedDomains.length;
        const initialStats = { total, completed: 0, failed: 0 };
        setBulkLookupStats(initialStats);
        setCheckMessage(formatBulkStatus(result.added.length, initialStats));

        const lookupPromise = runBulkDomainLookups(result.addedDomains, {
          onSuccess: (dom, intel) => {
            completed++;
            const nextStats = { total, completed, failed };
            setBulkLookupStats(nextStats);
            setCheckMessage(formatBulkStatus(result.added.length, nextStats));
            handleIntelUpdated(dom.id, intel);
          },
          onError: () => {
            failed++;
            const nextStats = { total, completed, failed };
            setBulkLookupStats(nextStats);
            setCheckMessage(formatBulkStatus(result.added.length, nextStats));
          },
        });

        const checksPromise = Promise.allSettled(
          result.addedDomains.map((dom) => runChecks(dom.id)),
        );
        await Promise.allSettled([lookupPromise, checksPromise]);
        await load();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Bulk add failed');
    } finally {
      setBulkLoading(false);
    }
  };

  const handleCheck = (id: string, isChecked: boolean) => {
    setCheckedIds((prev) => {
      const next = new Set(prev);
      if (isChecked) next.add(id);
      else next.delete(id);
      return next;
    });
  };

  // Automatically transition domains out of the strict 24-hour Newly Added window without requiring refresh
  useEffect(() => {
    const interval = setInterval(() => setNowMs(Date.now()), 30_000);
    const nextExpiry = getNextNewlyAddedExpiryMs(domains, nowMs);
    let expiryTimer: ReturnType<typeof setTimeout> | null = null;
    if (nextExpiry !== null) {
      const waitMs = Math.max(500, Math.min(nextExpiry - nowMs + 250, 2_147_483_647));
      expiryTimer = setTimeout(() => setNowMs(Date.now()), waitMs);
    }
    return () => {
      clearInterval(interval);
      if (expiryTimer) clearTimeout(expiryTimer);
    };
  }, [domains, nowMs]);

  const isParkedOrForSale = (d: Domain): boolean =>
    d.is_parked === true ||
    /for sale|marketplace|dan\.com|afternic|sedo|hugedomains|expireddomains|parked/i.test(d.parked_reason ?? '');

  const newlyAddedCount = domains.filter((d) => isNewlyAddedWithin24h(d, nowMs)).length;

  const filtered = domains
    .filter((d) => {
      if (search && !d.name.toLowerCase().includes(search.toLowerCase())) return false;
      if (filter === 'up' && !isTransportReachable(d)) return false;
      if (filter === 'down' && !isConfirmedOffline(d)) return false;
      if (filter === 'paused' && d.enabled) return false;
      if (filter === 'monitoring' && !d.enabled) return false;
      if (filter === 'parked' && !isParkedOrForSale(d)) return false;
      if (filter === 'clean' && d.reputation_badge !== 'CLEAN') return false;
      if (filter === 'malicious' && d.reputation_badge !== 'MALICIOUS') return false;
      if (filter === 'ssl_missing' && d.ssl_expires_at) return false;
      if (filter === 'newly_added' && !isNewlyAddedWithin24h(d, nowMs)) return false;
      if (sslFilter !== 'all') {
        const cachedIntel = getCachedDomainIntel(d.id);
        const sslExpiry = cachedIntel?.ssl_info?.valid_to ?? d.ssl_expires_at;
        if (!sslExpiry) {
          if (sslFilter !== 'missing') return false;
        } else {
          if (sslFilter === 'missing') return false;
          const daysLeft = (new Date(sslExpiry).getTime() - nowMs) / (1000 * 60 * 60 * 24);
          if (sslFilter === 'expired' && daysLeft > 0) return false;
          if (sslFilter === 'expiring' && (daysLeft <= 0 || daysLeft > 30)) return false;
          if (sslFilter === 'active' && daysLeft <= 30) return false;
        }
      }
      if (repFilter !== 'all') {
        const badge = (d.reputation_badge ?? 'UNKNOWN').toUpperCase();
        if (repFilter === 'clean' && badge !== 'CLEAN') return false;
        if (repFilter === 'suspicious' && badge !== 'SUSPICIOUS') return false;
        if (repFilter === 'malicious' && badge !== 'MALICIOUS') return false;
      }
      if (timeFilter !== 'all') {
        const addedMs = d.created_at ? new Date(d.created_at).getTime() : 0;
        if (!addedMs) return false;
        if (timeFilter === 'custom') {
          if (customDateFrom) {
            const fromMs = new Date(`${customDateFrom}T00:00:00`).getTime();
            if (!Number.isNaN(fromMs) && addedMs < fromMs) return false;
          }
          if (customDateTo) {
            const toMs = new Date(`${customDateTo}T23:59:59.999`).getTime();
            if (!Number.isNaN(toMs) && addedMs > toMs) return false;
          }
        } else {
          const maxAgeMs =
            timeFilter === '2h'
              ? 2 * 3600 * 1000
              : timeFilter === '4h'
                ? 4 * 3600 * 1000
                : timeFilter === '6h'
                  ? 6 * 3600 * 1000
                  : timeFilter === '12h'
                    ? 12 * 3600 * 1000
                    : timeFilter === '24h'
                      ? 24 * 3600 * 1000
                      : timeFilter === '7d'
                        ? 7 * 24 * 3600 * 1000
                        : 30 * 24 * 3600 * 1000;
          if (nowMs - addedMs > maxAgeMs) return false;
        }
      }
      return true;
    })
    .sort((a, b) => {
      const aHasShot = Boolean(a.recovery_screenshot_path || a.outage_screenshot_path || a.latest_screenshot_path);
      const bHasShot = Boolean(b.recovery_screenshot_path || b.outage_screenshot_path || b.latest_screenshot_path);
      if (aHasShot !== bHasShot) return Number(bHasShot) - Number(aHasShot);
      return Number(isParkedOrForSale(b)) - Number(isParkedOrForSale(a));
    });

  const allVisibleChecked = filtered.length > 0 && filtered.every((d) => checkedIds.has(d.id));

  const handleSelectAll = () => {
    setCheckedIds((prev) => {
      if (filtered.every((d) => checkedIds.has(d.id))) {
        const next = new Set(prev);
        filtered.forEach((d) => next.delete(d.id));
        return next;
      }
      const next = new Set(prev);
      filtered.forEach((d) => next.add(d.id));
      return next;
    });
  };

  const handleBulkRemove = async () => {
    const ids = [...checkedIds];
    if (ids.length === 0) {
      setShowBulkRemove(false);
      return;
    }

    const idSet = new Set(ids);
    const removedDomains = domains.filter((d) => idSet.has(d.id));
    const persistedIds = isAuthenticated
      ? ids.filter((id) => !id.startsWith('guest-'))
      : [];

    setBulkRemoving(true);
    setError(null);
    setShowBulkRemove(false);
    setCheckedIds(new Set());
    setSelected((prev) => (prev && idSet.has(prev.id) ? null : prev));
    for (const id of ids) {
      removeCachedDomainIntel(id);
    }
    setDomains((prev) => {
      const next = prev.filter((d) => !idSet.has(d.id));
      onDomainCountChange(next.length);
      return next;
    });

    if (persistedIds.length === 0) {
      setBulkRemoving(false);
      return;
    }

    try {
      await deleteDomains(persistedIds);
    } catch (err) {
      const persistedSet = new Set(persistedIds);
      const toRestore = removedDomains.filter((d) => persistedSet.has(d.id));
      restoreRemovedDomains(toRestore);
      setCheckedIds(persistedSet);
      setError(userFacingError(err, 'Bulk removal failed'));
    } finally {
      setBulkRemoving(false);
    }
  };

  const handleCveExport = async (format: 'csv' | 'xlsx') => {
    if (!canExportReports) {
      setError('Report exports are disabled for your account. Contact an administrator to request access.');
      return;
    }
    setExporting(true);
    setError(null);
    try {
      const ids = [...checkedIds];
      const findings = await fetchCveFindings(ids);
      const rows = buildCveRows(findings, domains);
      if (rows.length === 0) {
        setError('No CVE findings stored for the selected domains. Run a CVE scan first from a domain\'s detail view.');
        return;
      }
      const stamp = new Date().toISOString().slice(0, 10);
      if (format === 'csv') {
        downloadFile(rowsToCsv(rows), `cve-findings-${stamp}.csv`, 'text/csv;charset=utf-8');
      } else {
        downloadFile(rowsToXlsx(rows), `cve-findings-${stamp}.xlsx`,
          'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export failed');
    } finally {
      setExporting(false);
    }
  };

  const handleDomainExport = async () => {
    if (!canExportReports) {
      setError('Report exports are disabled for your account. Contact an administrator to request access.');
      return;
    }
    const exportDomains = filterDomainsForExport(domains, checkedIds, filtered);
    if (!exportDomains.length) return;
    setExporting(true);
    setError(null);
    setExportMessage(null);
    try {
      const [incidents, emailAlerts, intel, brandAlertEntries] = await Promise.all([
        fetchMonitoringIncidents(),
        fetchEmailAlerts(),
        fetchDomainIntelBatch(exportDomains.map((domain) => domain.id)),
        Promise.all(exportDomains.map((domain) => fetchBrandAbuseAlerts(domain.id))),
      ]);
      const includedIds = new Set(exportDomains.map((domain) => domain.id));
      const includedNames = new Set(exportDomains.map((domain) => domain.name.toLowerCase()));
      const workbookBuffer = await buildDomainMonitoringWorkbook({
        domains: exportDomains,
        intel,
        incidents: incidents.filter((incident) =>
          (incident.domain_id && includedIds.has(incident.domain_id)) ||
          includedNames.has(incident.domain_name.toLowerCase()),
        ),
        emailAlerts: emailAlerts.filter((alert) => alert.domain_id != null && includedIds.has(alert.domain_id)),
        brandAlerts: brandAlertEntries.flat(),
      });
      const stamp = new Date().toISOString().slice(0, 10);
      downloadDomainWorkbook(workbookBuffer, `DomainPulses_Domain_Monitoring_Report_${stamp}.xlsx`);
      setExportMessage(`Exported ${exportDomains.length} unique domain${exportDomains.length === 1 ? '' : 's'}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Domain export failed');
    } finally {
      setExporting(false);
    }
  };
  const up = domains.filter((d) => isTransportReachable(d)).length;
  const down = domains.filter((d) => isConfirmedOffline(d)).length;
  const unknown = domains.filter((d) => !isTransportReachable(d) && !isConfirmedOffline(d)).length;

  const lastCheckedLabel = useMemo(() => {
    const stamps = domains.map((d) => d.last_checked_at).filter(Boolean).sort();
    if (stamps.length === 0) return null;
    return stamps[stamps.length - 1];
  }, [domains]);

  return (
    <div className="dark:bg-slate-950 dark:text-slate-100 min-h-screen bg-slate-100 text-slate-900">
      <div className="pointer-events-none fixed inset-0 overflow-hidden">
        <div className="absolute -top-40 -right-40 h-96 w-96 rounded-full bg-primary-600/10 blur-3xl" />
        <div className="absolute -bottom-40 -left-40 h-96 w-96 rounded-full bg-accent-600/5 blur-3xl" />
      </div>

      <div className="relative flex min-h-screen">
        {/* Sidebar */}
        <aside
          onMouseEnter={() => setSidebarHovered(true)}
          onMouseLeave={() => setSidebarHovered(false)}
          onFocusCapture={(e) => {
            const tag = (e.target as HTMLElement | null)?.tagName;
            if (tag === 'TEXTAREA' || tag === 'INPUT' || tag === 'SELECT') {
              setSidebarInputFocused(true);
            }
          }}
          onBlurCapture={(e) => {
            const next = e.relatedTarget as HTMLElement | null;
            if (!next || !e.currentTarget.contains(next)) {
              setSidebarInputFocused(false);
            } else {
              const tag = next.tagName;
              setSidebarInputFocused(tag === 'TEXTAREA' || tag === 'INPUT' || tag === 'SELECT');
            }
          }}
          className={`dark:border-slate-800 dark:bg-slate-900/80 sticky top-0 hidden h-screen shrink-0 flex-col overflow-hidden border-r border-slate-200 bg-white/90 backdrop-blur-md transition-all duration-300 ease-in-out md:flex ${sidebarOpen ? 'w-80' : 'w-0'
            }`}
        >
          <div className={`flex w-80 flex-col h-full transition-opacity duration-200 ${sidebarOpen ? 'opacity-100' : 'opacity-0'}`}>
            <div className="border-b dark:border-slate-800 border-slate-200 px-5 py-3.5">
              <h1 className="font-sans text-[11px] font-semibold uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
                Domain Monitor
              </h1>
            </div>

            <div className="flex-1 overflow-y-auto p-4">
              {/* Multi-domain add */}
              <div className="mb-4">
                <label className="flex items-center gap-1.5 text-xs font-semibold dark:text-slate-300 text-slate-700">
                  <Layers className="h-3.5 w-3.5" />
                  Add Multiple Domains
                </label>
                <textarea
                  value={bulkInput}
                  onChange={(e) => setBulkInput(e.target.value)}
                  placeholder={'google.com\nmicrosoft.com\namazon.com'}
                  rows={4}
                  className="mt-2 w-full resize-none rounded-xl border dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder-slate-600 border-slate-300 bg-slate-50 text-slate-900 placeholder-slate-400 px-3 py-2 text-sm outline-none transition-colors focus:border-primary-500 focus:ring-2 focus:ring-primary-500/20"
                />
                <button
                  onClick={handleBulkAdd}
                  disabled={bulkLoading || !bulkInput.trim()}
                  className="mt-2 flex w-full items-center justify-center gap-2 rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {bulkLoading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />}
                  {bulkLoading ? 'Adding...' : `Add ${bulkInput.split(/[\n,]/).filter((s) => s.trim()).length || ''} Domains`}
                </button>

                {bulkResult && (
                  <div className="mt-3 space-y-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-950/50 border-slate-200 bg-slate-50 p-3 text-xs">
                    {bulkResult.added.length > 0 && (
                      <div className="text-accent-600 dark:text-accent-400">
                        Added {bulkResult.added.length}: {bulkResult.added.join(', ')}
                      </div>
                    )}
                    {(bulkResult.alreadyMonitored.length > 0 || bulkResult.batchDuplicates.length > 0) && (
                      <div className="text-amber-600 dark:text-amber-400">
                        Duplicates {bulkResult.alreadyMonitored.length + bulkResult.batchDuplicates.length}: {[...new Set([...bulkResult.alreadyMonitored, ...bulkResult.batchDuplicates])].join(', ')}
                      </div>
                    )}
                    {bulkLookupStats && bulkLookupStats.total > 0 && (
                      <div className="text-slate-600 dark:text-slate-300">
                        {formatBulkStatus(bulkResult.added.length, bulkLookupStats)}
                      </div>
                    )}
                    {bulkResult.failed.length > 0 && (
                      <div className="text-error-600 dark:text-error-400">
                        Failed {bulkResult.failed.length}: {bulkResult.failed.map((f) => `${f.name} (${f.error})`).join(', ')}
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* Quick actions */}
              <div className="mb-4 space-y-2">
                <button
                  onClick={handleRunChecks}
                  disabled={checking || domains.length === 0}
                  className="flex w-full items-center gap-2 rounded-lg border dark:border-slate-700 dark:bg-slate-800/50 dark:text-slate-200 dark:hover:bg-slate-800 dark:disabled:opacity-50 border-slate-300 bg-slate-50 text-slate-700 hover:bg-slate-100 px-3 py-2 text-sm font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {checking ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
                  {checking ? 'Checking...' : 'Run Checks Now'}
                </button>
              </div>

              {/* Domain list in sidebar */}
              <div>
                <h3 className="mb-2 text-xs font-semibold dark:text-slate-400 text-slate-600">
                  Monitored Domains ({domains.length}/{effectiveDomainLimit})
                </h3>
                <div className="space-y-1">
                  {[...domains].sort((a, b) => Number(a.enabled) - Number(b.enabled)).map((d) => (
                    <button
                      key={d.id}
                      onClick={() => setSelected(d)}
                      className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-sm transition-colors dark:hover:bg-slate-800 dark:text-slate-300 hover:bg-slate-100 text-slate-700"
                    >
                      <div
                        className={`h-2 w-2 shrink-0 rounded-full ${d.last_status === 'up'
                          ? 'bg-accent-500'
                          : d.last_status === 'down'
                            ? 'bg-error-500'
                            : 'bg-slate-400'
                          }`}
                      />
                      <span className="truncate">{d.name}</span>
                      {isAuthenticated && !checkedIds.has(d.id) && !resetHiddenIds.has(d.id) && (
                        !d.enabled ? (
                          <span className="ml-auto shrink-0 rounded-md bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-amber-400 ring-1 ring-amber-500/30">
                            Paused
                          </span>
                        ) : (
                          <span className="ml-auto shrink-0 rounded-md bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-400 ring-1 ring-emerald-500/30">
                            Monitoring
                          </span>
                        )
                      )}
                    </button>
                  ))}
                  {domains.length === 0 && (
                    <p className="px-2.5 py-2 text-xs dark:text-slate-600 text-slate-400">No domains yet</p>
                  )}
                </div>
              </div>
            </div>
          </div>
        </aside>

        {/* Sidebar toggle handle */}
        <button
          onClick={() => setSidebarOpen((v) => !v)}
          className={`fixed top-1/2 z-40 hidden h-48 w-5 -translate-y-1/2 flex-col items-center justify-center gap-2 rounded-r-xl border border-l-0 border-primary-500/40 bg-white/95 text-primary-600 shadow-lg shadow-primary-950/20 backdrop-blur-md transition-all duration-300 ease-in-out hover:w-6 hover:border-primary-400 hover:bg-primary-50 hover:text-primary-700 dark:border-primary-500/40 dark:bg-slate-900/95 dark:text-primary-400 dark:shadow-black/50 dark:hover:border-primary-400 dark:hover:bg-slate-800 dark:hover:text-primary-300 md:flex ${sidebarOpen ? 'left-80' : 'left-0'
            }`}
          title={sidebarOpen ? 'Collapse sidebar' : 'Expand sidebar'}
        >
          {sidebarOpen ? <PanelLeftClose className="h-3.5 w-3.5" /> : <PanelLeftOpen className="h-3.5 w-3.5" />}
          <span className="h-12 w-0.5 rounded-full bg-primary-500/50" />
        </button>

        {/* Main content */}
        <main className="flex-1 overflow-y-auto">
          {/* Top bar */}
          <header className="dark:border-slate-800 dark:bg-slate-900/80 sticky top-0 z-30 flex items-center justify-between border-b border-slate-200 bg-white/90 px-4 py-3 backdrop-blur-md sm:px-6">
            <div className="flex items-center gap-3 md:hidden">
              <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-primary-600/20 ring-1 ring-primary-500/30">
                <Radar className="h-5 w-5 text-primary-500" />
              </div>
              <h1 className="text-base font-bold dark:text-white text-slate-900">Domain Monitor</h1>
            </div>
            <div className="hidden md:block">
              <h2 className="text-lg font-semibold dark:text-white text-slate-900">Dashboard</h2>
            </div>

            <div className="flex items-center gap-2">
              {/* Timezone picker */}
              <div className="relative">
                <button
                  onClick={() => setTzOpen((v) => !v)}
                  className="flex h-9 items-center gap-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-800/50 dark:text-slate-300 dark:hover:bg-slate-800 border-slate-300 bg-slate-50 text-slate-600 hover:bg-slate-100 px-2.5 text-xs font-semibold transition-colors"
                  title="Set timezone"
                >
                  <Globe className="h-3.5 w-3.5" />
                  {tzShortLabels[timeZone.id]}
                </button>
                {tzOpen && (
                  <>
                    <div className="fixed inset-0 z-40" onClick={() => setTzOpen(false)} />
                    <div className="absolute right-0 top-10 z-50 max-h-72 w-56 overflow-y-auto rounded-xl border dark:border-slate-700 dark:bg-slate-900 border-slate-200 bg-white py-1 shadow-2xl">
                      <div className="px-3 py-1.5 text-xs font-semibold dark:text-slate-500 text-slate-400">
                        Select Timezone
                      </div>
                      {TIME_ZONES.map((tz) => (
                        <button
                          key={tz.id}
                          onClick={() => { setTimeZoneId(tz.id); setTzOpen(false); }}
                          className={`flex w-full items-center justify-between px-3 py-2 text-left text-sm transition-colors dark:hover:bg-slate-800 hover:bg-slate-100 ${timeZone.id === tz.id ? 'dark:text-primary-400 dark:bg-slate-800/50 text-primary-600 bg-slate-100' : 'dark:text-slate-300 text-slate-700'
                            }`}
                        >
                          <span>{tz.label}</span>
                          <span className="font-mono text-xs dark:text-slate-500 text-slate-400">{tz.offset}</span>
                        </button>
                      ))}
                    </div>
                  </>
                )}
              </div>
              <button
                onClick={toggleTheme}
                className="flex h-9 items-center gap-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-800/50 dark:text-slate-300 dark:hover:bg-slate-800 border-slate-300 bg-slate-50 px-2.5 text-xs font-semibold text-slate-600 transition-colors hover:bg-slate-100"
                title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
                aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              >
                {theme === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
                <span className="hidden sm:inline">{theme === 'dark' ? 'Light' : 'Dark'}</span>
              </button>
            </div>
          </header>

          <div className="px-4 py-6 sm:px-6 lg:px-8">
            {/* Mobile bulk add */}
            <div className="mb-6 md:hidden">
              <label className="flex items-center gap-1.5 text-xs font-semibold dark:text-slate-300 text-slate-700">
                <Layers className="h-3.5 w-3.5" />
                Add Multiple Domains
              </label>
              <textarea
                value={bulkInput}
                onChange={(e) => setBulkInput(e.target.value)}
                placeholder={'google.com\nmicrosoft.com\namazon.com'}
                rows={3}
                className="mt-2 w-full resize-none rounded-xl border dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder-slate-600 border-slate-300 bg-white text-slate-900 placeholder-slate-400 px-3 py-2 text-sm outline-none transition-colors focus:border-primary-500 focus:ring-2 focus:ring-primary-500/20"
              />
              <button
                onClick={handleBulkAdd}
                disabled={bulkLoading || !bulkInput.trim()}
                className="mt-2 flex w-full items-center justify-center gap-2 rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {bulkLoading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />}
                {bulkLoading ? 'Adding...' : 'Add Domains'}
              </button>
              {bulkResult && (
                <div className="mt-3 space-y-1 rounded-lg border dark:border-slate-700 dark:bg-slate-950/50 border-slate-200 bg-slate-50 p-3 text-xs">
                  {bulkResult.added.length > 0 && (
                    <div className="text-accent-600 dark:text-accent-400">Added: {bulkResult.added.join(', ')}</div>
                  )}
                  {(bulkResult.alreadyMonitored.length > 0 || bulkResult.batchDuplicates.length > 0) && (
                    <div className="text-amber-600 dark:text-amber-400">
                      Already monitored: {[...new Set([...bulkResult.alreadyMonitored, ...bulkResult.batchDuplicates])].join(', ')}
                    </div>
                  )}
                  {bulkLookupStats && bulkLookupStats.total > 0 && (
                    <div className="text-slate-600 dark:text-slate-300">
                      {formatBulkStatus(bulkResult.added.length, bulkLookupStats)}
                    </div>
                  )}
                  {bulkResult.failed.length > 0 && (
                    <div className="text-error-600 dark:text-error-400">
                      Failed: {bulkResult.failed.map((f) => `${f.name} (${f.error})`).join(', ')}
                    </div>
                  )}
                </div>
              )}
            </div>

            {checkMessage && (
              <div className="mb-6 flex items-center gap-2 rounded-xl border border-accent-500/20 bg-accent-500/10 px-4 py-3 text-sm text-accent-700 dark:text-accent-300 animate-slide-up">
                <Radar className="h-4 w-4 shrink-0" />
                {checkMessage}
                <button onClick={() => setCheckMessage(null)} className="ml-auto text-accent-500/60 hover:text-accent-600">
                  ×
                </button>
              </div>
            )}

            {error && (
              <div className="mb-6 flex items-center gap-2 rounded-xl border border-error-500/20 bg-error-500/10 px-4 py-3 text-sm text-error-600 dark:text-error-400">
                <AlertCircle className="h-4 w-4 shrink-0" />
                {error}
              </div>
            )}
            {exportMessage && (
              <p className="-mt-3 mb-4 text-xs font-medium text-emerald-600 dark:text-emerald-400" role="status">
                {exportMessage}
              </p>
            )}

            {/* Prominent last-checked banner */}
            {lastCheckedLabel && (
              <div className="mb-6 flex items-center justify-between gap-3 rounded-xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white px-4 py-3">
                <div className="flex items-center gap-2 text-sm dark:text-slate-300 text-slate-600">
                  <Clock className="h-4 w-4 text-primary-500" />
                  <span className="font-semibold dark:text-white text-slate-900">Last Checked:</span>
                  <span>
                    {formatTimestamp(lastCheckedLabel, timeZone)} {timeZone.id}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {isAuthenticated && domains.length > 0 && (
                    <button
                      type="button"
                      onClick={handleBulkCaptureScreenshots}
                      disabled={Boolean(bulkShotProgress) || checking}
                      className="flex items-center gap-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-800/50 dark:text-slate-200 dark:hover:bg-slate-800 border-slate-300 bg-slate-50 text-slate-700 hover:bg-slate-100 px-3 py-1.5 text-xs font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      {bulkShotProgress ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <RefreshCw className="h-3.5 w-3.5" />
                      )}
                      {bulkShotProgress
                        ? `Capturing SS ${bulkShotProgress.done}/${bulkShotProgress.total}...`
                        : checkedIds.size > 0
                        ? `Load SS (${checkedIds.size})`
                        : 'Load All SS'}
                    </button>
                  )}
                  <button
                    onClick={handleRunChecks}
                    disabled={checking || Boolean(bulkShotProgress) || domains.length === 0}
                    className="flex items-center gap-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-800/50 dark:text-slate-200 dark:hover:bg-slate-800 border-slate-300 bg-slate-50 text-slate-700 hover:bg-slate-100 px-3 py-1.5 text-xs font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    {checking ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
                    {checking ? 'Checking...' : 'Refresh All Domains'}
                  </button>
                </div>
              </div>
            )}

            {/* Stats */}
            <div className="mb-6">
              <StatsOverview
                total={domains.length}
                up={up}
                down={down}
                unknown={unknown}
                monitoring={domains.filter((d) => d.enabled).length}
                paused={domains.filter((d) => !d.enabled).length}
              />
            </div>

            {/* Selection toolbar */}
            <div className="mb-5 flex flex-col gap-3 rounded-xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-3 sm:flex-row sm:items-center sm:justify-between">
              <label
                className={`flex items-center gap-2 text-sm font-medium dark:text-slate-300 text-slate-700 ${filtered.length === 0 ? 'cursor-not-allowed opacity-50' : 'cursor-pointer'
                  }`}
              >
                <input
                  type="checkbox"
                  checked={allVisibleChecked}
                  disabled={filtered.length === 0}
                  onChange={handleSelectAll}
                  className="h-4 w-4 cursor-pointer rounded border-slate-600 bg-slate-800 accent-primary-600 disabled:cursor-not-allowed"
                />
                Select all
                <span className="text-xs font-normal dark:text-slate-400 text-slate-500">
                  {(() => {
                    const visibleSelected = filtered.filter((d) => checkedIds.has(d.id)).length;
                    return visibleSelected > 0
                      ? `(${visibleSelected}/${filtered.length} selected)`
                      : `(${filtered.length})`;
                  })()}
                </span>
              </label>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleBulkToggleMonitoring(true)}
                  disabled={bulkToggling || checkedIds.size === 0}
                  title="Resume monitoring for all selected paused domains"
                  className="flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-600 transition-colors hover:bg-emerald-500/20 disabled:cursor-not-allowed disabled:opacity-45 dark:text-emerald-300"
                >
                  Resume Monitoring
                </button>
                <button
                  type="button"
                  onClick={() => void handleBulkToggleMonitoring(false)}
                  disabled={bulkToggling || checkedIds.size === 0}
                  title="Pause monitoring for all selected active domains"
                  className="flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-xs font-semibold text-amber-600 transition-colors hover:bg-amber-500/20 disabled:cursor-not-allowed disabled:opacity-45 dark:text-amber-300"
                >
                  Pause Monitoring
                </button>
                {isAuthenticated && (
                  <button
                    type="button"
                    onClick={() => void handleBulkCaptureScreenshots()}
                    disabled={Boolean(bulkShotProgress) || checkedIds.size === 0}
                    title="Capture live screenshot for all selected domains"
                    className="flex items-center gap-1.5 rounded-lg border border-primary-500/40 bg-primary-500/10 px-3 py-1.5 text-xs font-semibold text-primary-600 transition-colors hover:bg-primary-500/20 disabled:cursor-not-allowed disabled:opacity-45 dark:text-primary-300"
                  >
                    {bulkShotProgress ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <RefreshCw className="h-3.5 w-3.5" />
                    )}
                    {bulkShotProgress
                      ? `Capturing ${bulkShotProgress.done}/${bulkShotProgress.total}`
                      : checkedIds.size > 0
                      ? `Capture SS (${checkedIds.size})`
                      : 'Capture SS'}
                  </button>
                )}
                <button
                  onClick={handleBulkRefresh}
                  disabled={bulkRefreshing || checkedIds.size === 0 || checking}
                  title="Run a full check and intelligence scan for selected domains (works for paused domains too)"
                  className="group flex items-center gap-1.5 rounded-lg border border-slate-300/80 bg-white/80 px-3 py-1.5 text-xs font-semibold text-slate-700 shadow-sm backdrop-blur-sm transition-all duration-200 hover:-translate-y-0.5 hover:border-primary-400 hover:bg-primary-50/70 hover:text-primary-700 hover:shadow-md disabled:cursor-not-allowed disabled:opacity-45 disabled:hover:translate-y-0 dark:border-slate-700/80 dark:bg-slate-900/70 dark:text-slate-200 dark:hover:border-primary-500/60 dark:hover:bg-slate-800 dark:hover:text-primary-300"
                >
                  {bulkRefreshing ? <Loader2 className="h-3.5 w-3.5 animate-spin text-primary-400" /> : <RefreshCw className="h-3.5 w-3.5 transition-transform duration-300 group-hover:rotate-180" />}
                  {bulkRefreshing && bulkProgress
                    ? `Refreshing ${bulkProgress.done}/${bulkProgress.total}...`
                    : 'Reset'}
                </button>
                <button
                  onClick={handleOpenAddSingle}
                  className="group flex items-center gap-1.5 rounded-lg bg-gradient-to-r from-emerald-600 via-emerald-500 to-teal-500 px-3.5 py-1.5 text-xs font-semibold text-white shadow-md shadow-emerald-600/25 ring-1 ring-white/20 transition-all duration-200 hover:-translate-y-0.5 hover:shadow-lg hover:shadow-emerald-500/35 active:translate-y-0"
                >
                  <Plus className="h-3.5 w-3.5 transition-transform duration-200 group-hover:rotate-90" />
                  Add Domain
                </button>
                <div ref={exportMenuRef} className="relative">
                  <button
                    type="button"
                    onClick={() => setExportOpen((v) => !v)}
                    disabled={exporting || checkedIds.size === 0 || !canExportReports}
                    title={
                      !canExportReports
                        ? 'Report export permission is disabled for your account'
                        : !isAuthenticated
                          ? 'Sign in and select domains to export reports'
                          : checkedIds.size === 0
                            ? 'Select domains to export'
                            : undefined
                    }
                    aria-haspopup="menu"
                    aria-expanded={exportOpen}
                    className="flex items-center gap-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-800/50 dark:text-slate-200 dark:hover:bg-slate-800 dark:disabled:opacity-50 border-slate-300 bg-slate-50 text-slate-700 hover:bg-slate-100 px-3 py-1.5 text-xs font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    {exporting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
                    <span>{exporting ? 'Exporting...' : 'Export'}</span>
                    <ChevronDown className="h-3.5 w-3.5" />
                  </button>
                  {exportOpen && (
                    <div
                      role="menu"
                      aria-label="Export options"
                      className="absolute right-0 top-10 z-40 w-56 rounded-xl border dark:border-slate-700 dark:bg-slate-900 border-slate-200 bg-white py-1 shadow-2xl"
                    >
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          setExportOpen(false);
                          void handleCveExport('csv');
                        }}
                        disabled={exporting || checkedIds.size === 0}
                        className="flex w-full items-center gap-2 px-3 py-2 text-xs font-semibold dark:text-slate-200 text-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
                      >
                        <FileTextIcon className="h-3.5 w-3.5" />
                        Export CSV
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          setExportOpen(false);
                          void handleCveExport('xlsx');
                        }}
                        disabled={exporting || checkedIds.size === 0}
                        className="flex w-full items-center gap-2 px-3 py-2 text-xs font-semibold dark:text-slate-200 text-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
                      >
                        <FileSpreadsheet className="h-3.5 w-3.5" />
                        Export XLSX
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          setExportOpen(false);
                          void handleDomainExport();
                        }}
                        disabled={exporting || checkedIds.size === 0}
                        className="flex w-full items-center gap-2 px-3 py-2 text-xs font-semibold dark:text-slate-200 text-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
                      >
                        <FileSpreadsheet className="h-3.5 w-3.5" />
                        Export Domain Report (.xlsx)
                      </button>                    </div>
                  )}
                </div>
                <button
                  onClick={() => setShowBulkRemove(true)}
                  disabled={checkedIds.size === 0}
                  className="flex items-center gap-1.5 rounded-lg bg-error-600 px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-error-700 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Remove Selected
                </button>
              </div>
            </div>

            {/* Filters + search */}
            <div className="mb-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex flex-wrap items-center gap-2">
                {([
                  { id: 'all', label: 'All' },
                  { id: 'up', label: 'Reachable' },
                  { id: 'down', label: 'Offline' },
                  { id: 'paused', label: 'Paused' },
                  { id: 'monitoring', label: 'Monitoring' },
                  { id: 'parked', label: 'Parked' },
                  { id: 'newly_added', label: newlyAddedCount > 0 ? `Newly Added 24h (${newlyAddedCount})` : 'Newly Added (24h)' },
                ] as const).map((f) => (
                  <button
                    key={f.id}
                    onClick={() => setFilter(f.id)}
                    className={`rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${filter === f.id
                      ? 'dark:bg-slate-800 dark:text-white bg-slate-900 text-white'
                      : 'dark:text-slate-400 dark:hover:bg-slate-800/50 dark:hover:text-slate-200 text-slate-600 hover:bg-slate-200'
                      }`}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={repFilter}
                  onChange={(e) => setRepFilter(e.target.value as typeof repFilter)}
                  aria-label="Filter by reputation"
                  className="rounded-xl border dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white text-slate-700 px-2.5 py-2 text-xs font-medium outline-none focus:border-primary-500"
                >
                  <option value="all">All Rep</option>
                  <option value="clean">Clean</option>
                  <option value="suspicious">Suspicious</option>
                  <option value="malicious">Malicious</option>
                </select>
                <select
                  value={sslFilter}
                  onChange={(e) => setSslFilter(e.target.value as typeof sslFilter)}
                  aria-label="Filter by SSL status"
                  className="rounded-xl border dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white text-slate-700 px-2.5 py-2 text-xs font-medium outline-none focus:border-primary-500"
                >
                  <option value="all">All SSL</option>
                  <option value="active">SSL Active</option>
                  <option value="expiring">Expiring ≤ 30d</option>
                  <option value="expired">Expired</option>
                  <option value="missing">Not Issued</option>
                </select>
                <select
                  value={timeFilter}
                  onChange={(e) => setTimeFilter(e.target.value as typeof timeFilter)}
                  aria-label="Filter by check time"
                  className="rounded-xl border dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white text-slate-700 px-2.5 py-2 text-xs font-medium outline-none transition-colors hover:border-primary-500/60 focus:border-primary-500"
                >
                  <option value="all">All Time</option>
                  <option value="2h">Last 2h</option>
                  <option value="4h">Last 4h</option>
                  <option value="6h">Last 6h</option>
                  <option value="12h">Last 12h</option>
                  <option value="24h">Last 24h</option>
                  <option value="7d">Last 7d</option>
                  <option value="30d">Last 30d</option>
                  <option value="custom">Custom date</option>
                </select>
                {timeFilter === 'custom' && (
                  <div className="flex items-center gap-1.5">
                    <input
                      type="date"
                      value={customDateFrom}
                      onChange={(e) => setCustomDateFrom(e.target.value)}
                      className="rounded-xl border dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white text-slate-700 px-2 py-1.5 text-xs outline-none focus:border-primary-500"
                      aria-label="From date"
                    />
                    <span className="text-xs text-slate-500">to</span>
                    <input
                      type="date"
                      value={customDateTo}
                      onChange={(e) => setCustomDateTo(e.target.value)}
                      className="rounded-xl border dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white text-slate-700 px-2 py-1.5 text-xs outline-none focus:border-primary-500"
                      aria-label="To date"
                    />
                  </div>
                )}
                <div className="relative">
                  <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 dark:text-slate-500 text-slate-400" />
                  <input
                    type="text"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Search domains..."
                    className="w-full rounded-xl border dark:border-slate-800 dark:bg-slate-900 dark:text-white dark:placeholder-slate-600 border-slate-300 bg-white text-slate-900 placeholder-slate-400 py-2 pl-10 pr-3 text-sm outline-none transition-colors focus:border-primary-500 focus:ring-2 focus:ring-primary-500/20 sm:w-56"
                  />
                </div>
                {(filter !== 'all' || repFilter !== 'all' || sslFilter !== 'all' || timeFilter !== 'all' || search.trim() !== '' || customDateFrom !== '' || customDateTo !== '') && (
                  <button
                    type="button"
                    onClick={() => {
                      setFilter('all');
                      setRepFilter('all');
                      setSslFilter('all');
                      setTimeFilter('all');
                      setCustomDateFrom('');
                      setCustomDateTo('');
                      setSearch('');
                      setCheckedIds(new Set());
                    }}
                    className="inline-flex items-center gap-1 rounded-xl border border-slate-300 bg-white px-2.5 py-2 text-xs font-semibold text-slate-600 transition-colors hover:border-primary-400 hover:text-primary-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-primary-500/60 dark:hover:text-primary-300"
                    title="Reset all filters and search"
                  >
                    <X className="h-3.5 w-3.5" />
                    Reset
                  </button>
                )}
              </div>
            </div>

            {/* Domain grid */}
            {loading ? (
              <div className="flex items-center justify-center py-20">
                <Loader2 className="h-8 w-8 animate-spin dark:text-slate-600 text-slate-400" />
              </div>
            ) : !isAuthenticated && domains.length === 0 ? (
              <CyberEmptyDashboard
                guest
                domainLimit={effectiveDomainLimit}
                onPrimaryAction={() => setShowBulkModal(true)}
                onSecondaryAction={() => onOpenAuth('signup')}
              />
            ) : domains.length === 0 ? (
              <CyberEmptyDashboard
                domainLimit={effectiveDomainLimit}
                onPrimaryAction={handleOpenAddSingle}
              />
            ) : filtered.length === 0 ? (
              <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white py-16 text-center">
                <p className="dark:text-slate-400 text-slate-600">No domains match your filters.</p>
              </div>
            ) : (
              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                {filtered.map((domain) => (
                  <DomainCard
                    key={domain.id}
                    domain={domain}
                    onClick={() => setSelected(domain)}
                    onToggle={handleToggle}
                    onRefresh={handleRefreshDomain}
                    onIntelUpdated={handleIntelUpdated}
                    onOpenAuth={onOpenAuth}
                    onRename={handleRenameDomain}
                    selected={checkedIds.has(domain.id)}
                    onCheck={handleCheck}
                    canViewScreenshots={canViewScreenshots}
                  />
                ))}
              </div>
            )}
          </div>
        </main>
      </div>

      {showAdd && (
        <AddDomainModal
          onClose={() => setShowAdd(false)}
          onAdded={handleDomainAdded}
          onLimitReached={(attemptedDomain) =>
            setLimitModalState({ open: true, skippedDomains: attemptedDomain ? [attemptedDomain] : [] })
          }
        />
      )}

      {showBulkModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm"
          onClick={() => setShowBulkModal(false)}
        >
          <div
            className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl dark:border-slate-700 dark:bg-slate-900"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-4 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Layers className="h-4 w-4 text-primary-500" />
                <h2 className="text-base font-bold text-slate-900 dark:text-white">
                  Add Multiple Domains
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setShowBulkModal(false)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-600 dark:hover:bg-slate-800 dark:hover:text-slate-200"
                aria-label="Close modal"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">
              Enter one domain per line (or comma-separated).
            </p>
            <textarea
              value={bulkInput}
              onChange={(e) => setBulkInput(e.target.value)}
              placeholder={'google.com\nmicrosoft.com\namazon.com'}
              rows={5}
              autoFocus
              className="w-full resize-none rounded-xl border border-slate-300 bg-slate-50 px-3 py-2 text-sm text-slate-900 placeholder-slate-400 outline-none transition-colors focus:border-primary-500 focus:ring-2 focus:ring-primary-500/20 dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder-slate-600"
            />
            <div className="mt-4 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowBulkModal(false)}
                className="rounded-lg border border-slate-300 px-4 py-2 text-sm font-medium text-slate-700 transition-colors hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => {
                  void handleBulkAdd();
                  setShowBulkModal(false);
                }}
                disabled={bulkLoading || !bulkInput.trim()}
                className="inline-flex items-center gap-2 rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {bulkLoading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />}
                {bulkLoading ? 'Adding...' : `Add ${bulkInput.split(/[\n,]/).filter((s) => s.trim()).length || ''} Domains`}
              </button>
            </div>
          </div>
        </div>
      )}
      {limitModalState.open && (
        <MonitoringLimitModal
          isAuthenticated={isAuthenticated}
          currentEmail={profile?.email ?? null}
          currentCount={domains.length}
          currentLimit={effectiveDomainLimit}
          skippedDomains={limitModalState.skippedDomains}
          onClose={() => setLimitModalState({ open: false, skippedDomains: [] })}
          onSignIn={() => {
            setLimitModalState({ open: false, skippedDomains: [] });
            onOpenAuth('login');
          }}
          onSignUp={() => {
            setLimitModalState({ open: false, skippedDomains: [] });
            onOpenAuth('signup');
          }}
          onSwitchToSignUp={async () => {
            setLimitModalState({ open: false, skippedDomains: [] });
            await onSwitchToSignUp();
          }}
        />
      )}
      {showBulkSummary && bulkResult && (
        <BulkAddSummaryModal
          result={bulkResult}
          domainLimit={effectiveDomainLimit}
          lookupStats={bulkLookupStats}
          onClose={() => setShowBulkSummary(false)}
          onViewMonitored={() => {
            setShowBulkSummary(false);
            setFilter(bulkResult.added.length > 0 ? 'newly_added' : 'all');
          }}
        />
      )}
      {showBulkRemove && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm animate-fade-in"
          onClick={() => !bulkRemoving && setShowBulkRemove(false)}
        >
          <div
            className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl animate-slide-up"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-error-500/15 ring-1 ring-error-500/30">
                <Trash2 className="h-5 w-5 text-error-400" />
              </div>
              <h3 className="text-lg font-semibold text-white">Remove {checkedIds.size} domain{checkedIds.size === 1 ? '' : 's'}?</h3>
            </div>
            <p className="mt-3 text-sm text-slate-400">
              This permanently stops monitoring and deletes all check history, intelligence data,
              brand-abuse alerts, and CVE findings for:
            </p>
            <div className="mt-3 max-h-40 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950/50 p-3">
              <div className="flex flex-wrap gap-1.5">
                {domains.filter((d) => checkedIds.has(d.id)).map((d) => (
                  <span key={d.id} className="rounded-md bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-300">{d.name}</span>
                ))}
              </div>
            </div>
            <p className="mt-3 text-xs text-error-400/80">This action cannot be undone.</p>
            <div className="mt-5 flex justify-end gap-3">
              <button
                onClick={() => setShowBulkRemove(false)}
                disabled={bulkRemoving}
                className="rounded-lg border border-slate-700 px-4 py-2 text-sm font-medium text-slate-300 transition-colors hover:bg-slate-800 disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                onClick={handleBulkRemove}
                disabled={bulkRemoving}
                className="flex items-center gap-2 rounded-lg bg-error-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-error-700 disabled:opacity-50"
              >
                {bulkRemoving ? <Loader2 className="h-4 w-4 animate-spin" /> : <Trash2 className="h-4 w-4" />}
                {bulkRemoving ? 'Removing...' : `Remove ${checkedIds.size}`}
              </button>
            </div>
          </div>
        </div>
      )}
      {ssSummaryPopup && (
        <div
          role="status"
          className="fixed bottom-6 right-6 z-50 flex items-center gap-3 rounded-2xl border border-slate-700 bg-slate-900/95 px-4 py-3 shadow-2xl backdrop-blur-md"
        >
          <div className="space-y-1">
            <p className="text-xs font-semibold text-white">
              Screenshot Capture Complete ({ssSummaryPopup.total})
            </p>
            <div className="flex items-center gap-2 text-xs font-semibold">
              <span className="rounded-md bg-emerald-500/15 px-2 py-0.5 text-emerald-400">
                {ssSummaryPopup.ok} Succeeded
              </span>
              <span className="rounded-md bg-error-500/15 px-2 py-0.5 text-error-400">
                {ssSummaryPopup.failed} Failed
              </span>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setSsSummaryPopup(null)}
            aria-label="Close screenshot summary"
            className="rounded-lg p-1 text-slate-400 transition-colors hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      )}
      {selected && (
        <DomainDetail
          domain={selected}
          alertsLocked={alertsLocked}
          onUpgradeLimit={() => {
            setSelected(null);
            setLimitModalState({ open: true, skippedDomains: [] });
          }}
          onOpenAuth={(mode) => {
            setSelected(null);
            onOpenAuth(mode);
          }}
          onClose={() => setSelected(null)}
          onDelete={handleDelete}
          onIntelUpdated={handleIntelUpdated}
          onDomainUpdated={(updated) => {
            setDomains((prev) => prev.map((d) => (d.id === updated.id ? updated : d)));
            setSelected((prev) => (prev && prev.id === updated.id ? updated : prev));
          }}
        />
      )}
    </div>
  );
}
