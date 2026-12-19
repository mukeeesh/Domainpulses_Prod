import { useCallback, useEffect, useState } from 'react';
import {
  ArrowLeft,
  ChevronRight,
  ChevronDown,
  Loader2,
  AlertCircle,
  User as UserIcon,
  Mail,
  ShieldCheck,
  ShieldAlert,
  Building2,
  CreditCard,
  Crown,
  Globe,
  Wifi,
  WifiOff,
  Server,
  AlertTriangle,
  Activity,
  Clock,
  CheckCircle2,
  RefreshCw,
  Radar,
} from 'lucide-react';
import {
  fetchAdminDomainDetails,
  fetchAdminUserDomains,
  fetchAdminUserOverview,
  type AdminDomainDetailData,
  type AdminUserDomainSummary,
  type AdminUserOverviewResponse,
} from '@/lib/adminMonitoringApi';
import { getEffectiveMembershipState, getMembershipBadgeLabel } from '@/lib/membership';
import { deriveDomainMonitorPresentation } from '@/lib/domainStatus';
import { formatDuration, formatRelativeTime, formatTimestamp, formatTimestampShort } from '@/lib/format';
import { useApp } from '@/lib/theme';
import { AdminDomainDetailPanel } from '@/components/AdminDomainDetailPanel';

interface AdminUserDetailPageProps {
  userId: string;
  initialDomainId?: string | null;
  onBack: () => void;
  onSelectDomain: (domainId: string | null) => void;
}

export function AdminUserDetailPage({
  userId,
  initialDomainId = null,
  onBack,
  onSelectDomain,
}: AdminUserDetailPageProps) {
  const { timeZone } = useApp();
  const [overview, setOverview] = useState<AdminUserOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [domainsPage, setDomainsPage] = useState(1);
  const [domainsTotal, setDomainsTotal] = useState(0);
  const [domains, setDomains] = useState<AdminUserDomainSummary[]>([]);
  const [domainsLoading, setDomainsLoading] = useState(true);
  const [domainsError, setDomainsError] = useState<string | null>(null);

  const [expandedDomainIds, setExpandedDomainIds] = useState<Set<string>>(() =>
    initialDomainId ? new Set([initialDomainId]) : new Set(),
  );
  const [domainDetails, setDomainDetails] = useState<
    Record<string, { loading: boolean; error: string | null; data: AdminDomainDetailData | null }>
  >({});

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchAdminUserOverview(userId);
      setOverview(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load user details.');
    } finally {
      setLoading(false);
    }
  }, [userId]);

  const loadDomains = useCallback(
    async (page = 1) => {
      setDomainsLoading(true);
      setDomainsError(null);
      try {
        const res = await fetchAdminUserDomains(
          userId,
          { search: '', domainStatus: 'all', monitoringStatus: 'all' },
          page,
          15,
        );
        setDomains(res.domains);
        setDomainsTotal(res.total_count);
        setDomainsPage(res.page);
      } catch (err) {
        setDomainsError(err instanceof Error ? err.message : 'Failed to load user domains.');
      } finally {
        setDomainsLoading(false);
      }
    },
    [userId],
  );

  const loadDomainDetail = useCallback(
    async (domainId: string) => {
      setDomainDetails((prev) => ({
        ...prev,
        [domainId]: { loading: true, error: null, data: null },
      }));
      try {
        const data = await fetchAdminDomainDetails(userId, domainId);
        setDomainDetails((prev) => ({
          ...prev,
          [domainId]: { loading: false, error: null, data },
        }));
      } catch (err) {
        setDomainDetails((prev) => ({
          ...prev,
          [domainId]: {
            loading: false,
            error: err instanceof Error ? err.message : 'Failed to load domain details.',
            data: null,
          },
        }));
      }
    },
    [userId],
  );

  useEffect(() => {
    void loadOverview();
    void loadDomains(1);
  }, [loadOverview, loadDomains]);

  useEffect(() => {
    if (!initialDomainId) return;
    setExpandedDomainIds((prev) => {
      const next = new Set(prev);
      next.add(initialDomainId);
      return next;
    });
    void loadDomainDetail(initialDomainId);
  }, [initialDomainId, loadDomainDetail]);

  const toggleDomain = (domainId: string) => {
    setExpandedDomainIds((prev) => {
      const next = new Set(prev);
      if (next.has(domainId)) {
        next.delete(domainId);
        if (initialDomainId === domainId) onSelectDomain(null);
      } else {
        next.add(domainId);
        onSelectDomain(domainId);
        if (!domainDetails[domainId] || domainDetails[domainId].error) {
          void loadDomainDetail(domainId);
        }
      }
      return next;
    });
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center gap-2 py-20 text-sm dark:text-slate-400 text-slate-500">
        <Loader2 className="h-6 w-6 animate-spin text-primary-500" />
        Loading user account and monitoring overview...
      </div>
    );
  }

  if (error || !overview) {
    return (
      <div className="space-y-4">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 rounded-lg border dark:border-slate-700 border-slate-300 px-3 py-1.5 text-xs font-semibold dark:text-slate-200 text-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
        >
          <ArrowLeft className="h-3.5 w-3.5" /> Back to User Tree
        </button>
        <div className="flex items-center gap-2 rounded-xl border border-error-500/25 bg-error-500/10 px-4 py-3 text-sm text-error-600 dark:text-error-400">
          <AlertCircle className="h-4 w-4 shrink-0" />
          {error || 'User overview unavailable.'}
        </div>
      </div>
    );
  }

  const { profile, org_verifications: orgVerifications, stats, recent_incidents: recentIncidents, recent_alerts: recentAlerts } = overview;
  const subState = getEffectiveMembershipState(profile);
  const subLabel = getMembershipBadgeLabel(profile);
  const isPaid = profile.is_active_paid;
  const focusedDomainName = initialDomainId
    ? domains.find((d) => d.id === initialDomainId)?.name ?? domainDetails[initialDomainId]?.data?.domain.name ?? null
    : null;
  const totalDomainPages = Math.max(1, Math.ceil(domainsTotal / 15));

  return (
    <div className="space-y-6">
      {/* Breadcrumbs & Back button */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1.5">
          <nav aria-label="Admin User Detail Breadcrumbs" className="flex flex-wrap items-center gap-1.5 text-xs dark:text-slate-400 text-slate-600">
            <span className="inline-flex items-center gap-1 font-semibold dark:text-white text-slate-900">
              <Radar className="h-3.5 w-3.5 text-primary-500" />
              DomainPulses
            </span>
            <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
            <button type="button" onClick={onBack} className="hover:text-primary-500 hover:underline">
              Admin
            </button>
            <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
            <button type="button" onClick={onBack} className="hover:text-primary-500 hover:underline">
              Users
            </button>
            <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
            <span className="font-semibold dark:text-white text-slate-900">{profile.email}</span>
            {focusedDomainName && (
              <>
                <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
                <span className="font-semibold text-primary-600 dark:text-primary-400">{focusedDomainName}</span>
              </>
            )}
          </nav>
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-xl font-bold dark:text-white text-slate-900">
              {profile.full_name || profile.email}
            </h2>
            <span
              className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-bold ${isPaid
                ? 'border border-gold-500/45 bg-gradient-to-r from-gold-50 to-gold-100 text-gold-800 dark:from-gold-950/80 dark:to-gold-900/70 dark:text-gold-200'
                : subState === 'EXPIRED'
                  ? 'bg-error-500/15 text-error-600 dark:text-error-400'
                  : 'bg-slate-500/15 text-slate-600 dark:text-slate-300'
                }`}
            >
              {isPaid && <Crown className="h-3 w-3" />}
              {subLabel}
            </span>
            <span className={`rounded-md px-2 py-0.5 text-xs font-semibold ${profile.role === 'admin' ? 'bg-primary-500/15 text-primary-600 dark:text-primary-400' : 'bg-slate-500/10 dark:text-slate-400 text-slate-600'}`}>
              {profile.role}
            </span>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => {
              void loadOverview();
              void loadDomains(domainsPage);
            }}
            className="inline-flex items-center gap-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-900 border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold dark:text-slate-200 text-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
          <button
            type="button"
            onClick={onBack}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-800 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-700 dark:bg-slate-800 dark:hover:bg-slate-700"
          >
            <ArrowLeft className="h-3.5 w-3.5" /> Back to Tree
          </button>
        </div>
      </div>

      {/* Account & Subscription Sections */}
      <div className="grid gap-4 lg:grid-cols-2">
        <section className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-5">
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold dark:text-white text-slate-900">
            <UserIcon className="h-4 w-4 text-primary-500" />
            Account Information
          </h3>
          <dl className="grid gap-2.5 text-xs sm:grid-cols-2">
            <div>
              <dt className="dark:text-slate-500 text-slate-500">Full Name</dt>
              <dd className="mt-0.5 font-medium dark:text-slate-200 text-slate-800">{profile.full_name || '—'}</dd>
            </div>
            <div>
              <dt className="dark:text-slate-500 text-slate-500">Email</dt>
              <dd className="mt-0.5 flex items-center gap-1 font-mono dark:text-slate-200 text-slate-800 break-all">
                <Mail className="h-3 w-3 shrink-0 text-slate-400" />
                {profile.email}
              </dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="dark:text-slate-500 text-slate-500">Account ID</dt>
              <dd className="mt-0.5 font-mono text-[11px] dark:text-slate-300 text-slate-700 break-all">{profile.id}</dd>
            </div>
            <div>
              <dt className="dark:text-slate-500 text-slate-500">Account Created</dt>
              <dd className="mt-0.5 dark:text-slate-200 text-slate-800">{formatTimestamp(profile.created_at, timeZone)} {timeZone.id}</dd>
            </div>
            <div>
              <dt className="dark:text-slate-500 text-slate-500">Account Status</dt>
              <dd className="mt-0.5 font-medium dark:text-slate-200 text-slate-800">
                {profile.email_verified ? 'Active (Email Verified)' : `Gated (${profile.verification_status || 'PENDING'})`}
              </dd>
            </div>
            <div>
              <dt className="dark:text-slate-500 text-slate-500">Email Verification</dt>
              <dd className="mt-0.5 inline-flex items-center gap-1 font-semibold">
                {profile.email_verified ? (
                  <span className="inline-flex items-center gap-1 text-accent-600 dark:text-accent-400">
                    <ShieldCheck className="h-3.5 w-3.5" /> Verified
                    {profile.email_verified_at ? ` (${formatTimestampShort(profile.email_verified_at, timeZone)})` : ''}
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 text-warning-600 dark:text-warning-400">
                    <ShieldAlert className="h-3.5 w-3.5" /> {profile.verification_status || 'PENDING'}
                  </span>
                )}
              </dd>
            </div>
            <div>
              <dt className="dark:text-slate-500 text-slate-500">Organization Domain Verification</dt>
              <dd className="mt-0.5 inline-flex items-center gap-1 font-medium">
                <Building2 className="h-3.5 w-3.5 text-slate-400" />
                <span className={profile.org_domain_verified ? 'text-primary-600 dark:text-primary-400' : 'dark:text-slate-400 text-slate-600'}>
                  {profile.org_domain_verified ? `Verified (${profile.org_domain})` : profile.org_verification_status || 'UNVERIFIED'}
                </span>
              </dd>
            </div>
          </dl>
          {orgVerifications.length > 0 && (
            <div className="mt-4 border-t dark:border-slate-800 border-slate-200 pt-3">
              <p className="mb-1.5 text-[11px] font-semibold dark:text-slate-400 text-slate-500">
                Organization Verification Records ({orgVerifications.length})
              </p>
              <div className="space-y-1 text-[11px]">
                {orgVerifications.map((ov) => (
                  <div key={ov.id} className="flex items-center justify-between gap-2 rounded bg-slate-500/5 px-2 py-1">
                    <span className="font-mono dark:text-slate-300 text-slate-700">{ov.domain}</span>
                    <span className="font-semibold dark:text-slate-400 text-slate-600">{ov.status}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>

        <section
          className={`rounded-2xl border p-5 ${isPaid
            ? 'border-gold-500/45 bg-gradient-to-br from-gold-50/80 to-white dark:from-gold-950/35 dark:to-slate-900/70'
            : 'dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white'
            }`}
        >
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold dark:text-white text-slate-900">
            <CreditCard className={`h-4 w-4 ${isPaid ? 'text-gold-600 dark:text-gold-400' : 'text-primary-500'}`} />
            Subscription Information
          </h3>
          <dl className="grid gap-2.5 text-xs sm:grid-cols-2">
            <div>
              <dt className="dark:text-slate-500 text-slate-500">Plan Tier</dt>
              <dd className="mt-0.5 font-semibold dark:text-slate-200 text-slate-800">
                {profile.membership_status}
              </dd>
            </div>
            <div>
              <dt className="dark:text-slate-500 text-slate-500">Effective Subscription Status</dt>
              <dd className="mt-0.5 font-semibold">
                {isPaid ? (
                  <span className="inline-flex items-center gap-1 text-gold-700 dark:text-gold-300">
                    <Crown className="h-3.5 w-3.5" /> Active Paid (Verified)
                  </span>
                ) : subState === 'UNVERIFIED_PAID' ? (
                  <span className="text-warning-600 dark:text-warning-400">Marked PAID, pending admin verification</span>
                ) : subState === 'EXPIRED' ? (
                  <span className="text-error-600 dark:text-error-400">Expired / Inactive</span>
                ) : (
                  <span className="dark:text-slate-300 text-slate-700">Free</span>
                )}
              </dd>
            </div>
            <div>
              <dt className="dark:text-slate-500 text-slate-500">Verified By Admin</dt>
              <dd className="mt-0.5 font-medium dark:text-slate-200 text-slate-800">
                {profile.verified_by_admin ? 'Yes' : 'No'}
              </dd>
            </div>
            <div>
              <dt className="dark:text-slate-500 text-slate-500">Activated / Verified Date</dt>
              <dd className="mt-0.5 dark:text-slate-200 text-slate-800">
                {profile.verified_at ? `${formatTimestamp(profile.verified_at, timeZone)} ${timeZone.id}` : '—'}
              </dd>
            </div>
            <div>
              <dt className="dark:text-slate-500 text-slate-500">Renewal / Expiry Date</dt>
              <dd className="mt-0.5 dark:text-slate-200 text-slate-800">
                {profile.paid_until ? `${formatTimestamp(profile.paid_until, timeZone)} ${timeZone.id}` : '—'}
              </dd>
            </div>
            <div>
              <dt className="dark:text-slate-500 text-slate-500">Alert Email Preference</dt>
              <dd className="mt-0.5 dark:text-slate-200 text-slate-800">
                {profile.email_alerts_enabled === false ? 'Disabled' : 'Enabled'}
                {profile.alert_email ? ` (${profile.alert_email})` : ' (account email)'}
              </dd>
            </div>
          </dl>
          <p className="mt-4 border-t dark:border-slate-800/80 border-slate-200 pt-3 text-[11px] dark:text-slate-500 text-slate-500">
            Subscription records are read directly from <code className="font-mono">public.profiles</code> (managed via verified admin RPC <code className="font-mono">set_membership</code>). No separate payment/invoice ledger table exists in this database.
          </p>
        </section>
      </div>

      {/* Monitoring Summary */}
      <section className="space-y-3">
        <h3 className="flex items-center gap-2 text-sm font-semibold dark:text-white text-slate-900">
          <Activity className="h-4 w-4 text-primary-500" />
          Monitoring Summary
        </h3>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          <MetricCard label="Total Domains" value={stats.total_domains} icon={<Globe className="h-3.5 w-3.5 text-primary-500" />} />
          <MetricCard label="Online" value={stats.online_domains} icon={<Wifi className="h-3.5 w-3.5 text-accent-500" />} />
          <MetricCard label="Offline" value={stats.offline_domains} icon={<WifiOff className="h-3.5 w-3.5 text-error-500" />} />
          <MetricCard label="Warning / Paused" value={stats.warning_domains + stats.paused_domains} icon={<AlertTriangle className="h-3.5 w-3.5 text-warning-500" />} />
          <MetricCard label="Incidents (Open)" value={`${stats.total_incidents} (${stats.open_incidents})`} icon={<AlertTriangle className="h-3.5 w-3.5 text-error-500" />} />
          <MetricCard label="Email Alerts" value={`${stats.email_alerts_delivered}/${stats.email_alerts_total}`} icon={<Mail className="h-3.5 w-3.5 text-primary-500" />} />
        </div>
        <div className="grid gap-3 md:grid-cols-3 text-xs">
          <div className="rounded-xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-3.5">
            <div className="mb-1 flex items-center gap-1.5 font-semibold dark:text-slate-300 text-slate-700">
              <Server className="h-3.5 w-3.5 text-primary-500" /> HTTP Status Breakdown
            </div>
            <p className="font-mono dark:text-slate-400 text-slate-600">
              2xx: {stats.http_2xx} · 3xx: {stats.http_3xx} · 4xx: {stats.http_4xx} · 5xx: {stats.http_5xx}
            </p>
          </div>
          <div className="rounded-xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-3.5">
            <div className="mb-1 flex items-center gap-1.5 font-semibold dark:text-slate-300 text-slate-700">
              <ShieldCheck className="h-3.5 w-3.5 text-accent-500" /> SSL Status Summary
            </div>
            <p className="font-mono dark:text-slate-400 text-slate-600">
              Active: {stats.ssl_active} · Expiring: {stats.ssl_expiring} · Expired: {stats.ssl_expired} · Missing/Failed: {stats.ssl_missing_or_failed}
            </p>
          </div>
          <div className="rounded-xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-3.5">
            <div className="mb-1 flex items-center gap-1.5 font-semibold dark:text-slate-300 text-slate-700">
              <Clock className="h-3.5 w-3.5 text-primary-500" /> Latest Monitoring Activity
            </div>
            <p className="dark:text-slate-400 text-slate-600">
              {stats.latest_checked_at
                ? `${formatRelativeTime(stats.latest_checked_at)} (${formatTimestampShort(stats.latest_checked_at, timeZone)})`
                : 'No checks recorded yet'}
            </p>
          </div>
        </div>
      </section>

      {/* Expandable Domain Details List */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-sm font-semibold dark:text-white text-slate-900">
            <Globe className="h-4 w-4 text-primary-500" />
            Domain Details ({domainsTotal})
          </h3>
        </div>
        {domainsLoading ? (
          <div className="flex items-center gap-2 py-8 text-xs dark:text-slate-400 text-slate-500">
            <Loader2 className="h-4 w-4 animate-spin text-primary-500" /> Loading user domains...
          </div>
        ) : domainsError ? (
          <div className="flex items-center gap-2 rounded-xl border border-error-500/25 bg-error-500/10 px-4 py-3 text-xs text-error-600 dark:text-error-400">
            <AlertCircle className="h-4 w-4 shrink-0" /> {domainsError}
          </div>
        ) : domains.length === 0 ? (
          <div className="rounded-2xl border border-dashed dark:border-slate-800 border-slate-300 py-10 text-center text-xs dark:text-slate-400 text-slate-500">
            This user has no monitored domains.
          </div>
        ) : (
          <div className="space-y-3">
            {domains.map((d) => {
              const isOpen = expandedDomainIds.has(d.id);
              const mon = deriveDomainMonitorPresentation(d);
              const detailEntry = domainDetails[d.id];
              return (
                <div key={d.id} className="overflow-hidden rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white">
                  <button
                    type="button"
                    onClick={() => toggleDomain(d.id)}
                    aria-expanded={isOpen}
                    className="flex w-full flex-wrap items-center justify-between gap-2 px-4 py-3 text-left hover:bg-slate-50 dark:hover:bg-slate-800/60"
                  >
                    <div className="flex min-w-0 items-center gap-2.5">
                      {isOpen ? <ChevronDown className="h-4 w-4 text-slate-400" /> : <ChevronRight className="h-4 w-4 text-slate-400" />}
                      <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${mon.dot}`} />
                      <span className="truncate text-sm font-semibold dark:text-white text-slate-900">{d.name}</span>
                      <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${mon.bg} ${mon.text}`}>
                        {mon.label}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-[11px] dark:text-slate-400 text-slate-500">
                      {d.last_status_code !== null && <span className="font-mono font-semibold">HTTP {d.last_status_code}</span>}
                      <span>{d.total_incidents_count} incident{d.total_incidents_count === 1 ? '' : 's'}</span>
                      <span>{d.email_alerts_count} alert{d.email_alerts_count === 1 ? '' : 's'}</span>
                      <span>{d.last_checked_at ? formatRelativeTime(d.last_checked_at) : 'Never checked'}</span>
                    </div>
                  </button>
                  {isOpen && (
                    <div className="border-t dark:border-slate-800 border-slate-200 p-4">
                      {detailEntry?.data ? (
                        <AdminDomainDetailPanel
                          data={detailEntry.data}
                          loading={detailEntry.loading}
                          error={detailEntry.error}
                        />
                      ) : detailEntry?.error ? (
                        <div className="flex items-center justify-between rounded-xl border border-error-500/25 bg-error-500/10 px-4 py-3 text-xs text-error-600 dark:text-error-400">
                          <span>{detailEntry.error}</span>
                          <button type="button" onClick={() => void loadDomainDetail(d.id)} className="font-semibold underline">
                            Retry
                          </button>
                        </div>
                      ) : (
                        <div className="flex items-center gap-2 py-6 text-xs dark:text-slate-400 text-slate-500">
                          <Loader2 className="h-4 w-4 animate-spin text-primary-500" />
                          Loading monitoring details for {d.name}...
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}

            {domainsTotal > 15 && (
              <div className="flex items-center justify-between text-xs dark:text-slate-400 text-slate-500">
                <span>
                  Page {domainsPage} of {totalDomainPages} ({domainsTotal} domains)
                </span>
                <div className="flex gap-2">
                  <button
                    type="button"
                    disabled={domainsPage <= 1 || domainsLoading}
                    onClick={() => void loadDomains(domainsPage - 1)}
                    className="rounded-lg border dark:border-slate-700 border-slate-300 px-3 py-1 font-semibold disabled:opacity-40"
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    disabled={domainsPage >= totalDomainPages || domainsLoading}
                    onClick={() => void loadDomains(domainsPage + 1)}
                    className="rounded-lg border dark:border-slate-700 border-slate-300 px-3 py-1 font-semibold disabled:opacity-40"
                  >
                    Next
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Recent Incidents & Email Alerts Tables */}
      <div className="grid gap-4 lg:grid-cols-2">
        <section className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-5">
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold dark:text-white text-slate-900">
            <AlertTriangle className="h-4 w-4 text-warning-500" />
            Recent Incident History ({recentIncidents.length})
          </h3>
          {recentIncidents.length === 0 ? (
            <p className="text-xs dark:text-slate-500 text-slate-400">No monitoring incidents recorded for this user.</p>
          ) : (
            <div className="max-h-64 space-y-2 overflow-y-auto pr-1 text-xs">
              {recentIncidents.map((inc) => (
                <div key={inc.id} className="rounded-lg border dark:border-slate-800 border-slate-200 p-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      <span className="font-semibold dark:text-white text-slate-900">{inc.domain_name}</span>
                      <span className="font-mono text-[10px] dark:text-slate-500 text-slate-400">{inc.incident_ref}</span>
                      <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${inc.status === 'OPEN' ? 'bg-error-500/15 text-error-600 dark:text-error-400' : 'bg-accent-500/15 text-accent-700 dark:text-accent-400'}`}>
                        {inc.status}
                      </span>
                    </div>
                    <span className="font-mono text-[10px] dark:text-slate-500 text-slate-400">
                      {formatTimestampShort(inc.detected_at, timeZone)}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] dark:text-slate-400 text-slate-600">
                    {inc.failure_reason || `${inc.previous_status ?? 'UP'} → ${inc.new_status ?? 'DOWN'}`}
                    {typeof inc.duration_seconds === 'number' ? ` · ${formatDuration(inc.duration_seconds)}` : ''}
                  </p>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-5">
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold dark:text-white text-slate-900">
            <Mail className="h-4 w-4 text-primary-500" />
            Email Alert Delivery History ({recentAlerts.length})
          </h3>
          {recentAlerts.length === 0 ? (
            <p className="text-xs dark:text-slate-500 text-slate-400">No email alerts recorded for this user.</p>
          ) : (
            <div className="max-h-64 space-y-2 overflow-y-auto pr-1 text-xs">
              {recentAlerts.map((alert) => (
                <div key={alert.id} className="rounded-lg border dark:border-slate-800 border-slate-200 p-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span className="truncate font-semibold dark:text-white text-slate-900">
                        {alert.domain_name || alert.alert_type}
                      </span>
                      <span
                        className={`inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold ${alert.delivery_status === 'delivered' || alert.delivery_status === 'accepted' || alert.sent_ok
                          ? 'bg-accent-500/15 text-accent-700 dark:text-accent-400'
                          : alert.delivery_status === 'failed' || alert.delivery_status === 'bounced'
                            ? 'bg-error-500/15 text-error-600 dark:text-error-400'
                            : 'bg-slate-500/15 text-slate-600 dark:text-slate-300'
                          }`}
                      >
                        {(alert.delivery_status === 'delivered' || alert.sent_ok) && <CheckCircle2 className="h-2.5 w-2.5" />}
                        {alert.delivery_status || (alert.sent_ok ? 'sent' : 'failed')}
                      </span>
                    </div>
                    <span className="font-mono text-[10px] dark:text-slate-500 text-slate-400">
                      {formatTimestampShort(alert.created_at, timeZone)}
                    </span>
                  </div>
                  <p className="mt-1 truncate text-[11px] dark:text-slate-400 text-slate-600" title={alert.error ?? alert.subject ?? undefined}>
                    {alert.recipient || '—'} · {alert.error || alert.subject || alert.alert_type}
                  </p>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

function MetricCard({ label, value, icon }: { label: string; value: number | string; icon: React.ReactNode }) {
  return (
    <div className="rounded-xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-3.5">
      <div className="flex items-center justify-between text-[11px] font-medium dark:text-slate-400 text-slate-500">
        <span>{label}</span>
        {icon}
      </div>
      <div className="mt-1 text-lg font-bold tabular-nums dark:text-white text-slate-900">{value}</div>
    </div>
  );
}
