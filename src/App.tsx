import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Plus, RefreshCw, Radar, Loader2, AlertCircle, Globe, Search,
  Sun, Moon, Clock, Layers, PanelLeftClose, PanelLeftOpen, Settings,
  Trash2, FileSpreadsheet, FileText as FileTextIcon,
  LogOut, LogIn, Shield, TicketCheck, Info, Activity, ChevronDown, Bell, Building2, CheckCircle2 as VerifiedIcon,
  Crown, Download, Lock,
} from 'lucide-react';
import { supabase, type Domain, type DomainIntel } from '@/lib/supabase';
import { fetchDomains, deleteDomain, toggleDomain, runChecks, addDomainsBulk, runBulkDomainLookups, fetchCveFindings, fetchDomainIntel, fetchMonitoringIncidents, fetchEmailAlerts, fetchBrandAbuseAlerts, lookupDomainIntel, getEffectiveDomainLimit, type BulkAddResult } from '@/lib/api';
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
              <span className="mt-0.5 flex items-center gap-1 font-sans text-[10px] font-medium tracking-[0.02em] text-slate-500 dark:text-slate-400 sm:text-[11px]">
                <Clock className="h-2.5 w-2.5 shrink-0 text-primary-500/80 dark:text-primary-400/80 sm:h-3 sm:w-3" />
                <span>Auto-checks every 30 min</span>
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
              <NavBtn active={route.page === 'admin'} onClick={() => nav('admin')} icon={<Shield className="h-3.5 w-3.5" />}>Admin</NavBtn>
            )}
          </nav>
          <div ref={accountMenuRef} className="relative flex shrink-0 items-center justify-end gap-2">
            {!isAuthenticated ? (
              <button
                type="button"
                onClick={() => openAuthModal('login')}
                aria-label="Sign In / Sign Up"
                className="inline-flex h-8 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg bg-primary-600 px-2.5 text-xs font-semibold text-white transition-colors hover:bg-primary-700 sm:px-3"
              >
                <LogIn className="h-3.5 w-3.5 shrink-0" />
                <span>Sign In / Sign Up</span>
              </button>
            ) : (
              <>
                <button
                  type="button"
                  onClick={() => setAccountOpen((v) => !v)}
                  aria-label="User Profile"
                  aria-expanded={accountOpen}
                  title={profile?.email ?? undefined}
                  className={`flex h-8 items-center gap-1.5 rounded-lg border px-2.5 text-xs font-semibold transition-all sm:gap-2 ${isActivePaid
                    ? 'border-gold-500/60 bg-gradient-to-r from-gold-50 via-gold-100 to-gold-50 text-gold-900 shadow-sm ring-1 ring-gold-500/25 hover:from-gold-100 hover:to-gold-200 dark:border-gold-400/55 dark:from-gold-950/90 dark:via-gold-900/75 dark:to-gold-950/90 dark:text-gold-200 dark:ring-gold-400/25 dark:hover:from-gold-900/90 dark:hover:to-gold-800/80'
                    : 'dark:border-slate-700 dark:bg-slate-800/50 dark:text-slate-300 border-slate-300 bg-slate-50 text-slate-600 hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                >
                  {isActivePaid && (
                    <Crown className="h-3.5 w-3.5 shrink-0 text-gold-600 dark:text-gold-300" />
                  )}
                  <span className="hidden max-w-[140px] truncate sm:inline">
                    {profile?.full_name || profile?.email || 'Account'}
                  </span>
                  <span
                    className={`rounded px-1.5 py-0.5 text-[10px] font-bold tracking-wide ${isActivePaid
                      ? 'bg-gold-600 text-white dark:bg-gold-400/25 dark:text-gold-200 dark:ring-1 dark:ring-gold-400/45'
                      : badgeLabel === 'EXPIRED'
                        ? 'bg-error-500/15 text-error-600 dark:text-error-400'
                        : 'bg-primary-500/15 text-primary-500'
                      }`}
                  >
                    {badgeLabel}
                  </span>
                  <ChevronDown className="h-3.5 w-3.5 shrink-0" />
                </button>
                {accountOpen && (
                  <div className="absolute right-0 top-10 z-50 w-60 rounded-xl border dark:border-slate-700 dark:bg-slate-900 border-slate-200 bg-white py-1 shadow-2xl">
                    <div
                      className={`border-b px-3 py-2 ${isActivePaid
                        ? 'border-gold-500/30 bg-gradient-to-r from-gold-50 to-gold-100/70 dark:border-gold-400/25 dark:from-gold-950/60 dark:to-slate-900'
                        : 'dark:border-slate-800 border-slate-200'
                        }`}
                    >
                      <div className="flex items-center gap-1.5">
                        {isActivePaid && <Crown className="h-3.5 w-3.5 shrink-0 text-gold-600 dark:text-gold-300" />}
                        <p className={`truncate text-sm font-semibold ${isActivePaid ? 'text-gold-900 dark:text-gold-200' : 'dark:text-white text-slate-900'}`}>
                          {profile?.full_name || 'Account'}
                        </p>
                      </div>
                      <p className="truncate text-xs dark:text-slate-400 text-slate-500">{profile?.email}</p>
                      <p className={`mt-1 text-xs ${isActivePaid ? 'font-medium text-gold-800 dark:text-gold-300' : 'dark:text-slate-400 text-slate-500'}`}>
                        {isAdmin ? 'Administrator' : 'Customer'} · {isActivePaid ? 'Active PAID subscription' : `${badgeLabel} membership`}
                      </p>
                      <div className="mt-1.5 flex flex-wrap gap-1.5">
                        <span className="inline-flex items-center gap-1 rounded bg-accent-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-accent-500">
                          <VerifiedIcon className="h-2.5 w-2.5" /> Email Verified
                        </span>
                        <span className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold ${profile?.org_domain_verified ? 'bg-primary-500/15 text-primary-400' : 'bg-slate-500/15 text-slate-400'}`}>
                          <Building2 className="h-2.5 w-2.5" />
                          {profile?.org_domain_verified ? `Org: ${profile.org_domain}` : 'Org Unverified'}
                        </span>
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
                      onClick={() => { signOut(); window.location.hash = ''; }}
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
            onOpenAuth={openAuthModal}
            onSwitchToSignUp={handleSwitchToSignUp}
            onDomainCountChange={setDomainCount}
            alertsLocked={alertsLockedByLimit}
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
  onOpenAuth,
  onSwitchToSignUp,
  onDomainCountChange,
  alertsLocked = false,
}: {
  isAuthenticated: boolean;
  onOpenAuth: (mode?: 'login' | 'signup') => void;
  onSwitchToSignUp: () => Promise<void>;
  onDomainCountChange: (count: number) => void;
  alertsLocked?: boolean;
}) {
  const [domains, setDomains] = useState<Domain[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [exportMessage, setExportMessage] = useState<string | null>(null);
  const [showAdd, setShowAdd] = useState(false);
  const [limitModalState, setLimitModalState] = useState<{
    open: boolean;
    skippedDomains: string[];
  }>({ open: false, skippedDomains: [] });
  const [selected, setSelected] = useState<Domain | null>(null);
  const [checking, setChecking] = useState(false);
  const [checkMessage, setCheckMessage] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<'all' | 'up' | 'down' | 'paused' | 'parked' | 'newly_added'>('all');
  const [checkedIds, setCheckedIds] = useState<Set<string>>(new Set());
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
  // Guards against duplicate concurrent scans (toolbar Run Check Now / bulk refresh)
  const scanInFlightRef = useRef(false);
  const { theme, toggleTheme, timeZone, setTimeZoneId, profile } = useApp();
  const effectiveDomainLimit = isAuthenticated ? getEffectiveDomainLimit(profile) : MAX_GUEST_OR_UNVERIFIED_DOMAINS;
  const canExportReports = profile?.role === 'admin' || profile?.can_export_reports !== false;
  const canBulkImport = profile?.role === 'admin' || profile?.can_bulk_import !== false;
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [sidebarHovered, setSidebarHovered] = useState(false);
  const [sidebarInputFocused, setSidebarInputFocused] = useState(false);
  const [tzOpen, setTzOpen] = useState(false);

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

  // Auto-collapse left sidebar after 3 seconds of inactivity (paused while hovering, typing, or importing)
  useEffect(() => {
    if (!sidebarOpen || sidebarHovered || sidebarInputFocused || bulkLoading) return;
    const timer = window.setTimeout(() => {
      setSidebarOpen(false);
    }, 3000);
    return () => window.clearTimeout(timer);
  }, [sidebarOpen, sidebarHovered, sidebarInputFocused, bulkLoading]);

  const load = useCallback(async () => {
    if (!isAuthenticated) {
      setDomains([]);
      onDomainCountChange(0);
      setLoading(false);
      return;
    }
    setError(null);
    try {
      const data = await fetchDomains();
      setDomains(data);
      onDomainCountChange(data.length);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load domains');
    } finally {
      setLoading(false);
    }
  }, [isAuthenticated, onDomainCountChange]);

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
      onOpenAuth();
      return;
    }
    if (scanInFlightRef.current) return;
    scanInFlightRef.current = true;
    setChecking(true);
    setCheckMessage(null);
    setError(null);
    try {
      const result = await runChecks();
      setCheckMessage(`Checked ${result.checked} domain${result.checked === 1 ? '' : 's'} — ${result.up} up, ${result.down} down`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Check failed');
    } finally {
      scanInFlightRef.current = false;
      setChecking(false);
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await deleteDomain(id);
      setSelected(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Delete failed');
    }
  };

  const handleToggle = async (id: string, enabled: boolean) => {
    try {
      await toggleDomain(id, enabled);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Toggle failed');
    }
  };

  // Bulk refresh: per-domain check + intel for every selected domain, with
  // progress and a shared in-flight guard so a scan can never run twice.
  const handleBulkRefresh = async () => {
    if (scanInFlightRef.current || checkedIds.size === 0) return;
    scanInFlightRef.current = true;
    setBulkRefreshing(true);
    setError(null);
    const targets = domains.filter((d) => checkedIds.has(d.id));
    setBulkProgress({ done: 0, total: targets.length });
    let failures = 0;
    try {
      for (let i = 0; i < targets.length; i++) {
        try {
          await lookupDomainIntel(targets[i]);
        } catch {
          failures++;
        }
        setBulkProgress({ done: i + 1, total: targets.length });
      }
      await runChecks();
      setCheckMessage(
        `Refreshed ${targets.length} domain${targets.length === 1 ? '' : 's'}${failures > 0 ? ` — ${failures} intel scan${failures === 1 ? '' : 's'} failed` : ''}`,
      );
      setCheckedIds(new Set());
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
    scanInFlightRef.current = true;
    setError(null);
    try {
      await lookupDomainIntel(domain, { force: true });
      await runChecks(domain.id);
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
    if (!isAuthenticated) {
      onOpenAuth('login');
      return;
    }
    if (domains.length >= effectiveDomainLimit) {
      setLimitModalState({ open: true, skippedDomains: [] });
      return;
    }
    setShowAdd(true);
  };

  const handleBulkAdd = async () => {
    const lines = bulkInput.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
    if (!isAuthenticated) {
      if (lines.length > MAX_GUEST_OR_UNVERIFIED_DOMAINS) {
        setLimitModalState({
          open: true,
          skippedDomains: lines.slice(MAX_GUEST_OR_UNVERIFIED_DOMAINS),
        });
      } else {
        onOpenAuth('login');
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
      if (filter === 'up') return isTransportReachable(d);
      if (filter === 'down') return isConfirmedOffline(d);
      if (filter === 'paused') return !d.enabled;
      if (filter === 'parked') return isParkedOrForSale(d);
      if (filter === 'newly_added') return isNewlyAddedWithin24h(d, nowMs);
      return true;
    })
    .sort((a, b) => Number(isParkedOrForSale(b)) - Number(isParkedOrForSale(a)));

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
    setBulkRemoving(true);
    setError(null);
    try {
      const ids = [...checkedIds];
      for (const id of ids) {
        await deleteDomain(id);
      }
      setCheckedIds(new Set());
      setShowBulkRemove(false);
      setSelected(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Bulk removal failed');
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
      const [incidents, emailAlerts, intelEntries, brandAlertEntries] = await Promise.all([
        fetchMonitoringIncidents(),
        fetchEmailAlerts(),
        Promise.all(exportDomains.map((domain) => fetchDomainIntel(domain.id))),
        Promise.all(exportDomains.map((domain) => fetchBrandAbuseAlerts(domain.id))),
      ]);
      const intel = new Map(exportDomains.map((domain, index) => [domain.id, intelEntries[index]]));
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
                  placeholder={'example.com\nmorningstar.com\npitchbook.com'}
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
                  {domains.map((d) => (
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
                      {!d.enabled && <span className="ml-auto text-xs dark:text-slate-600 text-slate-400">paused</span>}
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
          className={`dark:border-slate-800 dark:bg-slate-900 dark:hover:bg-slate-800 dark:text-slate-300 fixed top-1/2 z-40 hidden h-12 w-6 -translate-y-1/2 items-center justify-center rounded-r-lg border border-l-0 border-slate-300 bg-white text-slate-500 shadow-lg hover:bg-slate-100 transition-all duration-300 ease-in-out md:flex ${sidebarOpen ? 'left-80' : 'left-0'
            }`}
          title={sidebarOpen ? 'Collapse sidebar' : 'Expand sidebar'}
        >
          {sidebarOpen ? <PanelLeftClose className="h-4 w-4" /> : <PanelLeftOpen className="h-4 w-4" />}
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
                placeholder={'example.com\nmorningstar.com\npitchbook.com'}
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
                <button
                  onClick={handleRunChecks}
                  disabled={checking || domains.length === 0}
                  className="flex items-center gap-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-800/50 dark:text-slate-200 dark:hover:bg-slate-800 border-slate-300 bg-slate-50 text-slate-700 hover:bg-slate-100 px-3 py-1.5 text-xs font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {checking ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
                  {checking ? 'Checking...' : 'Run Check Now'}
                </button>
              </div>
            )}

            {/* Stats */}
            <div className="mb-6">
              <StatsOverview total={domains.length} up={up} down={down} unknown={unknown} />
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
                {checkedIds.size > 0 && (
                  <span className="text-xs font-normal dark:text-slate-500 text-slate-500">
                    ({checkedIds.size} selected)
                  </span>
                )}
              </label>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  onClick={handleBulkRefresh}
                  disabled={bulkRefreshing || checkedIds.size === 0 || checking}
                  title="Run a full check and intelligence scan for every selected domain"
                  className="flex items-center gap-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-800/50 dark:text-slate-200 dark:hover:bg-slate-800 dark:disabled:opacity-50 border-slate-300 bg-slate-50 text-slate-700 hover:bg-slate-100 px-3 py-1.5 text-xs font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {bulkRefreshing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
                  {bulkRefreshing && bulkProgress
                    ? `Refreshing ${bulkProgress.done}/${bulkProgress.total}...`
                    : 'Refresh Selected'}
                </button>
                <button
                  onClick={handleOpenAddSingle}
                  className="flex items-center gap-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-800/50 dark:text-slate-200 dark:hover:bg-slate-800 border-slate-300 bg-slate-50 text-slate-700 hover:bg-slate-100 px-3 py-1.5 text-xs font-semibold transition-colors"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Add Single Domain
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
            <div className="mb-5 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex flex-wrap items-center gap-2">
                {([
                  { id: 'all', label: 'All' },
                  { id: 'up', label: 'Reachable' },
                  { id: 'down', label: 'Offline' },
                  { id: 'paused', label: 'Paused' },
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
              <div className="relative">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 dark:text-slate-500 text-slate-400" />
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search domains..."
                  className="w-full rounded-xl border dark:border-slate-800 dark:bg-slate-900 dark:text-white dark:placeholder-slate-600 border-slate-300 bg-white text-slate-900 placeholder-slate-400 py-2 pl-10 pr-3 text-sm outline-none transition-colors focus:border-primary-500 focus:ring-2 focus:ring-primary-500/20 sm:w-64"
                />
              </div>
            </div>

            {/* Domain grid */}
            {loading ? (
              <div className="flex items-center justify-center py-20">
                <Loader2 className="h-8 w-8 animate-spin dark:text-slate-600 text-slate-400" />
              </div>
            ) : !isAuthenticated ? (
              <CyberEmptyDashboard
                guest
                domainLimit={effectiveDomainLimit}
                onPrimaryAction={() => onOpenAuth('login')}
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
              <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
                {filtered.map((domain) => (
                  <DomainCard
                    key={domain.id}
                    domain={domain}
                    onClick={() => setSelected(domain)}
                    onToggle={handleToggle}
                    onRefresh={handleRefreshDomain}
                    onIntelUpdated={handleIntelUpdated}
                    selected={checkedIds.has(domain.id)}
                    onCheck={handleCheck}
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
      {selected && (
        <DomainDetail
          domain={selected}
          alertsLocked={alertsLocked}
          onUpgradeLimit={() => {
            setSelected(null);
            setLimitModalState({ open: true, skippedDomains: [] });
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
