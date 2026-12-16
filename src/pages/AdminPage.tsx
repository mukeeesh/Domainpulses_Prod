import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Users, Loader2, AlertCircle, ShieldCheck, ShieldX, Mail, RefreshCw, Save,
  Trash2, X, ShieldAlert, History, Crown, UserCheck, Camera, CheckCircle2, KeyRound, ExternalLink,
} from 'lucide-react';
import {
  fetchProfiles, setMembership, adminDeleteUser, fetchAdminAuditLogs,
  updateFounderProfile, fetchFounderProfile,
  fetchScreenshotConfigStatus, testScreenshotProviderConnection, type ScreenshotConfigStatusResponse,
  fetchApiVoidConfigStatus, testApiVoidAuth, testApiVoidParkedDomain, type ApiVoidConfigStatusResponse,
} from '@/lib/api';
import type { AdminAuditLog, Profile, MembershipStatus, FounderProfile } from '@/lib/supabase';
import { useApp } from '@/lib/theme';
import { formatTimestamp, formatRelativeTime } from '@/lib/format';
import { EmailAlertsDashboard } from '@/components/EmailAlertsDashboard';

export function AdminPage() {
  const [tab, setTab] = useState<'members' | 'alerts' | 'screenshot' | 'apivoid' | 'founder'>('members');
  return (
    <div className="mx-auto max-w-6xl px-4 py-10 sm:px-6">
      <h1 className="text-2xl font-bold dark:text-white text-slate-900">Admin Panel</h1>
      <div className="mt-5 flex flex-wrap gap-2">
        {(['members', 'alerts', 'screenshot', 'apivoid', 'founder'] as const).map((t) => (
          <button
            key={t}
            onClick={() => setTab(t)}
            className={`rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${
              tab === t
                ? 'bg-primary-600 text-white'
                : 'dark:text-slate-400 dark:hover:bg-slate-800 text-slate-600 hover:bg-slate-100'
            }`}
          >
            {t === 'members'
              ? 'Memberships'
              : t === 'alerts'
              ? 'Email Alerts'
              : t === 'screenshot'
              ? 'Screenshot API'
              : t === 'apivoid'
              ? 'APIVoid API'
              : 'Founder Profile'}
          </button>
        ))}
      </div>
      <div className="mt-6">
        {tab === 'members' && <MembersTab />}
        {tab === 'alerts' && <AlertsTab />}
        {tab === 'screenshot' && <ScreenshotConfigTab />}
        {tab === 'apivoid' && <ApiVoidConfigTab />}
        {tab === 'founder' && <FounderTab />}
      </div>
    </div>
  );
}

function MembersTab() {
  const { timeZone, user } = useApp();
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [auditLogs, setAuditLogs] = useState<AdminAuditLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [savingId, setSavingId] = useState<string | null>(null);
  const [deletingTarget, setDeletingTarget] = useState<Profile | null>(null);
  const [deletingBusy, setDeletingBusy] = useState(false);
  const [ack, setAck] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const [profRows, logRows] = await Promise.all([
        fetchProfiles(),
        fetchAdminAuditLogs(25).catch(() => [] as AdminAuditLog[]),
      ]);
      setProfiles(profRows);
      setAuditLogs(logRows);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load members');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const stats = useMemo(() => {
    const admins = profiles.filter((p) => p.role === 'admin').length;
    const paid = profiles.filter((p) => p.membership_status === 'PAID').length;
    const freeOrExpired = profiles.length - paid;
    return { total: profiles.length, admins, paid, freeOrExpired };
  }, [profiles]);

  const changeMembership = async (p: Profile, status: MembershipStatus) => {
    setSavingId(p.id);
    setAck(null);
    setError(null);
    try {
      let until: string | null = p.paid_until;
      if (status === 'PAID' && !until) {
        const d = new Date();
        d.setFullYear(d.getFullYear() + 1);
        until = d.toISOString();
      }
      await setMembership(p.id, status, until);
      setAck(`${p.email} membership updated to ${status}.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update membership');
    } finally {
      setSavingId(null);
    }
  };

  const confirmDeleteUser = async () => {
    if (!deletingTarget) return;
    setDeletingBusy(true);
    setError(null);
    setAck(null);
    try {
      const res = await adminDeleteUser(deletingTarget.id);
      setDeletingTarget(null);
      setAck(
        `User ${res.email} deleted permanently (${res.deleted_domains_count ?? 0} domain(s) removed; audit log recorded).`,
      );
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete user account');
      setDeletingTarget(null);
    } finally {
      setDeletingBusy(false);
    }
  };

  if (loading) {
    return <div className="flex items-center justify-center py-16"><Loader2 className="h-7 w-7 animate-spin text-slate-500" /></div>;
  }

  return (
    <div className="space-y-6">
      {/* Admin Membership Statistics */}
      <div className="grid gap-3 sm:grid-cols-4">
        <AdminStatCard label="Total Members" value={stats.total} icon={<Users className="h-4 w-4 text-primary-400" />} />
        <AdminStatCard label="Active Admins" value={stats.admins} icon={<ShieldCheck className="h-4 w-4 text-primary-400" />} />
        <AdminStatCard label="Paid Members" value={stats.paid} icon={<Crown className="h-4 w-4 text-accent-500" />} />
        <AdminStatCard label="Free / Expired" value={stats.freeOrExpired} icon={<UserCheck className="h-4 w-4 text-slate-400" />} />
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded-xl border border-error-500/20 bg-error-500/10 px-4 py-3 text-sm text-error-600 dark:text-error-400">
          <AlertCircle className="h-4 w-4 shrink-0" /> {error}
        </div>
      )}
      {ack && (
        <div className="flex items-center gap-2 rounded-xl border border-accent-500/20 bg-accent-500/10 px-4 py-3 text-sm text-accent-700 dark:text-accent-300">
          <ShieldCheck className="h-4 w-4 shrink-0" /> {ack}
        </div>
      )}

      <div className="overflow-x-auto rounded-2xl border dark:border-slate-800 border-slate-200">
        <table className="w-full text-sm">
          <thead className="dark:bg-slate-900 bg-slate-50 text-left text-xs font-semibold uppercase tracking-wide dark:text-slate-500 text-slate-400">
            <tr>
              <th className="px-4 py-3">Member</th>
              <th className="px-4 py-3">Role</th>
              <th className="px-4 py-3">Membership</th>
              <th className="px-4 py-3">Verified</th>
              <th className="px-4 py-3">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y dark:divide-slate-800 divide-slate-200">
            {profiles.map((p) => {
              const isSelf = p.id === user?.id;
              const isLastAdmin = p.role === 'admin' && stats.admins <= 1;
              const deleteDisabled = isSelf || isLastAdmin || savingId === p.id;
              const deleteReason = isSelf
                ? 'Cannot delete your own active admin account'
                : isLastAdmin
                ? 'Cannot delete the last active administrator'
                : `Delete user ${p.email}`;

              return (
                <tr key={p.id} className="dark:bg-slate-900/50 bg-white">
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <Users className="h-4 w-4 text-slate-500 shrink-0" />
                      <div>
                        <p className="font-medium dark:text-white text-slate-900">
                          {p.full_name || '—'}
                          {isSelf && (
                            <span className="ml-2 rounded bg-primary-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-primary-400">
                              You
                            </span>
                          )}
                        </p>
                        <p className="flex items-center gap-1 text-xs dark:text-slate-500 text-slate-400"><Mail className="h-3 w-3" />{p.email}</p>
                      </div>
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <span className={`rounded px-1.5 py-0.5 text-xs font-semibold ${p.role === 'admin' ? 'bg-primary-500/15 text-primary-400' : 'dark:bg-slate-800 text-slate-400 bg-slate-100 text-slate-600'}`}>
                      {p.role}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <span className={`rounded px-1.5 py-0.5 text-xs font-semibold ${
                      p.membership_status === 'PAID' ? 'bg-accent-500/15 text-accent-500'
                      : p.membership_status === 'EXPIRED' ? 'bg-error-500/15 text-error-400'
                      : 'dark:bg-slate-800 text-slate-400 bg-slate-100 text-slate-600'}`}>
                      {p.membership_status}
                    </span>
                    {p.paid_until && <p className="mt-0.5 text-xs dark:text-slate-500 text-slate-400">until {formatTimestamp(p.paid_until, timeZone)}</p>}
                  </td>
                  <td className="px-4 py-3 text-xs dark:text-slate-400 text-slate-500">
                    {p.verified_by_admin ? <ShieldCheck className="inline h-4 w-4 text-accent-500" /> : <ShieldX className="inline h-4 w-4 text-slate-500" />}
                  </td>
                  <td className="px-4 py-3">
                    {savingId === p.id ? (
                      <Loader2 className="h-4 w-4 animate-spin text-slate-500" />
                    ) : (
                      <div className="flex flex-wrap items-center gap-1.5">
                        {(['FREE', 'PAID', 'EXPIRED'] as const).map((s) => (
                          <button
                            key={s}
                            onClick={() => changeMembership(p, s)}
                            disabled={p.membership_status === s}
                            className={`rounded px-2 py-1 text-xs font-semibold transition-colors ${
                              p.membership_status === s
                                ? 'cursor-default bg-slate-800 text-slate-400'
                                : 'dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700 bg-slate-100 text-slate-600 hover:bg-slate-200'
                            }`}
                          >
                            {s}
                          </button>
                        ))}
                        <button
                          type="button"
                          onClick={() => setDeletingTarget(p)}
                          disabled={deleteDisabled}
                          title={deleteReason}
                          aria-label={`Delete User ${p.email}`}
                          className="ml-1 inline-flex items-center gap-1 rounded border border-error-500/30 bg-error-500/10 px-2.5 py-1 text-xs font-semibold text-error-500 transition-colors hover:bg-error-500/20 disabled:cursor-not-allowed disabled:opacity-40"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          Delete User
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Admin Audit Log */}
      <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-5">
        <div className="flex items-center justify-between gap-2 mb-3">
          <h2 className="flex items-center gap-2 text-sm font-semibold dark:text-white text-slate-900">
            <History className="h-4 w-4 text-primary-500" />
            Administrator Action Audit Log ({auditLogs.length})
          </h2>
        </div>
        {auditLogs.length === 0 ? (
          <p className="text-xs dark:text-slate-500 text-slate-400">No administrative deletion events recorded yet.</p>
        ) : (
          <div className="divide-y dark:divide-slate-800 divide-slate-200">
            {auditLogs.map((log) => (
              <div key={log.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2">
                    <span className="rounded bg-error-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-error-400">
                      {log.action}
                    </span>
                    <span className="font-medium dark:text-white text-slate-900">{log.target_email ?? log.target_user_id}</span>
                    {log.target_user_id && (
                      <span className="font-mono text-[11px] dark:text-slate-500 text-slate-400">ID: {log.target_user_id.slice(0, 8)}…</span>
                    )}
                  </div>
                  <div className="dark:text-slate-400 text-slate-500">
                    Performed by {log.admin_email ?? log.admin_id ?? 'admin'}
                  </div>
                </div>
                <span className="dark:text-slate-500 text-slate-400 whitespace-nowrap">
                  {formatTimestamp(log.created_at, timeZone)} {timeZone.id}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Explicit Delete User Confirmation Modal */}
      {deletingTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm animate-fade-in"
          onClick={() => !deletingBusy && setDeletingTarget(null)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="delete-user-modal-title"
            className="w-full max-w-md rounded-2xl border dark:border-slate-800 dark:bg-slate-900 border-slate-200 bg-white p-6 shadow-2xl animate-slide-up"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-error-500/15 ring-1 ring-error-500/30">
                  <ShieldAlert className="h-5 w-5 text-error-500" />
                </div>
                <div>
                  <h3 id="delete-user-modal-title" className="text-base font-bold dark:text-white text-slate-900">
                    Delete User Account?
                  </h3>
                  <p className="text-xs dark:text-slate-400 text-slate-500">This permanently removes the user from authentication and deletes their owned data.</p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => !deletingBusy && setDeletingTarget(null)}
                className="rounded-lg p-1 dark:text-slate-400 dark:hover:bg-slate-800 text-slate-500 hover:bg-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 rounded-xl border dark:border-slate-800 dark:bg-slate-950/60 border-slate-200 bg-slate-50 p-3.5 text-xs space-y-1.5">
              <div><span className="dark:text-slate-500 text-slate-400">Email:</span> <strong className="dark:text-white text-slate-900">{deletingTarget.email}</strong></div>
              <div><span className="dark:text-slate-500 text-slate-400">Name:</span> <span className="dark:text-slate-200 text-slate-800">{deletingTarget.full_name || '—'}</span></div>
              <div><span className="dark:text-slate-500 text-slate-400">Role / Tier:</span> <span className="dark:text-slate-200 text-slate-800">{deletingTarget.role} · {deletingTarget.membership_status}</span></div>
              <div><span className="dark:text-slate-500 text-slate-400">Joined:</span> <span className="dark:text-slate-200 text-slate-800">{formatTimestamp(deletingTarget.created_at, timeZone)}</span></div>
              <div className="font-mono text-[11px] dark:text-slate-500 text-slate-400 break-all">ID: {deletingTarget.id}</div>
            </div>

            <p className="mt-3 text-xs dark:text-slate-400 text-slate-600">
              Their monitored domains, uptime checks, incident timeline, alert preferences, and email alert history will be removed. Data belonging to other accounts and shared platform intelligence remain untouched.
            </p>

            <div className="mt-5 flex justify-end gap-3">
              <button
                type="button"
                onClick={() => setDeletingTarget(null)}
                disabled={deletingBusy}
                className="rounded-lg border dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 border-slate-300 text-slate-700 hover:bg-slate-100 px-4 py-2 text-xs font-semibold disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void confirmDeleteUser()}
                disabled={deletingBusy}
                className="inline-flex items-center gap-1.5 rounded-lg bg-error-600 px-4 py-2 text-xs font-semibold text-white hover:bg-error-700 disabled:opacity-50"
              >
                {deletingBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Trash2 className="h-3.5 w-3.5" />}
                {deletingBusy ? 'Deleting...' : 'Confirm Delete User'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function AdminStatCard({ label, value, icon }: { label: string; value: number; icon: React.ReactNode }) {
  return (
    <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
      <div className="flex items-center justify-between text-xs font-semibold dark:text-slate-400 text-slate-500">
        <span>{label}</span>
        {icon}
      </div>
      <div className="mt-1.5 text-2xl font-bold dark:text-white text-slate-900">{value}</div>
    </div>
  );
}

function AlertsTab() {
  return <EmailAlertsDashboard adminMode={true} />;
}

function ScreenshotConfigTab() {
  const { timeZone } = useApp();
  const [status, setStatus] = useState<ScreenshotConfigStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [testing, setTesting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [testFeedback, setTestFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  const load = useCallback(async () => {
    setError(null);
    setLoading(true);
    try {
      setStatus(await fetchScreenshotConfigStatus());
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load Screenshot API configuration');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const runTest = async () => {
    setTesting(true);
    setTestFeedback(null);
    setError(null);
    try {
      const res = await testScreenshotProviderConnection();
      setStatus(res);
      if (res.ok) {
        setTestFeedback({
          ok: true,
          text: `${res.provider} API connection succeeded — authenticated screenshot returned cleanly.`,
        });
      } else {
        setTestFeedback({
          ok: false,
          text: res.test_error ?? 'Screenshot API test did not succeed.',
        });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to test Screenshot API connection');
    } finally {
      setTesting(false);
    }
  };

  if (loading) {
    return <div className="flex items-center justify-center py-16"><Loader2 className="h-7 w-7 animate-spin text-slate-500" /></div>;
  }

  const cfg = status?.config ?? null;
  const stats = status?.capture_stats ?? { total_incidents: 0, captured_count: 0, failed_count: 0, last_30d_captured: 0 };
  const lastTestState = status?.test_status ?? cfg?.last_test_status ?? (status?.is_configured ? null : 'missing');
  const isHealthy = status?.is_configured && lastTestState === 'valid';

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-bold dark:text-white text-slate-900">
            <Camera className="h-5 w-5 text-primary-500" />
            Screenshot API Configuration
          </h2>
          <p className="mt-1 text-xs dark:text-slate-400 text-slate-500">
            Server-side automated screenshot capture configuration for confirmed UP (HTTP 200) → DOWN transitions. Secrets remain strictly server-side.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading || testing}
            className="inline-flex items-center gap-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            type="button"
            onClick={() => void runTest()}
            disabled={testing}
            className="inline-flex items-center gap-1.5 rounded-lg bg-primary-600 px-4 py-2 text-xs font-semibold text-white hover:bg-primary-700 disabled:opacity-50"
          >
            {testing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <KeyRound className="h-3.5 w-3.5" />}
            {testing ? 'Testing Connection...' : 'Test Connection'}
          </button>
        </div>
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded-xl border border-error-500/20 bg-error-500/10 px-4 py-3 text-xs text-error-500">
          <AlertCircle className="h-4 w-4 shrink-0" /> {error}
        </div>
      )}

      {testFeedback && (
        <div
          role="status"
          className={`flex items-start gap-2 rounded-xl border px-4 py-3 text-xs ${
            testFeedback.ok
              ? 'border-accent-500/30 bg-accent-500/10 text-accent-700 dark:text-accent-300'
              : 'border-error-500/30 bg-error-500/10 text-error-600 dark:text-error-400'
          }`}
        >
          {testFeedback.ok ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" /> : <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />}
          <span>{testFeedback.text}</span>
        </div>
      )}

      {(!status?.is_configured || lastTestState === 'invalid' || lastTestState === 'missing') && (
        <div className="rounded-2xl border border-amber-500/30 bg-amber-500/10 p-5 text-xs space-y-2.5">
          <div className="flex items-center gap-2 font-semibold text-amber-400">
            <AlertCircle className="h-4 w-4 shrink-0" />
            {status?.is_configured
              ? 'Screenshot API key verification failed'
              : 'Screenshot API key is not configured'}
          </div>
          <p className="dark:text-slate-300 text-slate-700">
            Downtime monitoring continues normally, and incidents without an active screenshot provider or Playwright fallback record an honest <strong>Capture Failed</strong> status rather than a fake screenshot.
          </p>
          <div className="rounded-xl border dark:border-slate-800 dark:bg-slate-950/70 border-amber-500/20 bg-white/80 p-3.5 space-y-1.5 dark:text-slate-300 text-slate-700">
            <div>
              <strong>1. Provider Website:</strong>{' '}
              <a href={status?.provider_website ?? 'https://screenshotone.com/'} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-primary-400 hover:underline">
                {status?.provider_website ?? 'https://screenshotone.com/'} <ExternalLink className="h-3 w-3" />
              </a>{' '}
              (Free tier: 100 captures/month)
            </div>
            <div>
              <strong>2. Exact Environment Variable Names:</strong>{' '}
              <code className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-amber-300">
                {status?.env_var_name ?? 'SCREENSHOTONE_ACCESS_KEY'}
              </code>{' '}
              (or <code className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-200">SCREENSHOT_SERVICE_URL</code> + <code className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-200">SCREENSHOT_API_KEY</code>)
            </div>
            <div>
              <strong>3. Where to Add Secrets:</strong> Supabase Project Dashboard → <em>Edge Functions → Secrets</em> (for background monitor checks), or set <code className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-200">SCREENSHOTONE_ACCESS_KEY</code> &amp; <code className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-200">SCREENSHOT_API_KEY</code> in Netlify Env Vars with <code className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-200">SCREENSHOT_SERVICE_URL=https://domainpulses.netlify.app/.netlify/functions/screenshot</code> in Supabase Secrets.
            </div>
          </div>
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">Primary Provider</div>
          <div className="mt-1.5 text-base font-bold dark:text-white text-slate-900">{status?.provider ?? 'ScreenshotOne'}</div>
          <div className="mt-1 text-xs dark:text-slate-400 text-slate-500">
            Env var: <code className="font-mono text-primary-400">{status?.env_var_name ?? 'SCREENSHOTONE_ACCESS_KEY'}</code>
          </div>
        </div>

        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">Configuration Status</div>
          <div className="mt-1.5 flex items-center gap-2">
            {isHealthy ? (
              <span className="inline-flex items-center gap-1 rounded-md bg-accent-500/15 px-2.5 py-1 text-xs font-semibold text-accent-500">
                <CheckCircle2 className="h-3.5 w-3.5" /> Configured &amp; Verified
              </span>
            ) : status?.is_configured ? (
              <span className="inline-flex items-center gap-1 rounded-md bg-amber-500/15 px-2.5 py-1 text-xs font-semibold text-amber-400">
                <AlertCircle className="h-3.5 w-3.5" /> {lastTestState === 'invalid' ? 'Invalid Key' : 'Configured (Untested)'}
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 rounded-md bg-error-500/15 px-2.5 py-1 text-xs font-semibold text-error-400">
                <AlertCircle className="h-3.5 w-3.5" /> Missing Key
              </span>
            )}
          </div>
          <div className="mt-1.5 text-[11px] dark:text-slate-400 text-slate-500">
            Fallback ({status?.fallback_provider ?? 'Playwright'}): {status?.fallback_configured ? 'Configured' : 'Not configured'}
          </div>
        </div>

        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">Capture Usage</div>
          <div className="mt-1.5 text-base font-bold dark:text-white text-slate-900">
            {stats.captured_count} captured / {stats.failed_count} failed
          </div>
          <div className="mt-1 text-[11px] dark:text-slate-400 text-slate-500">
            Last 30 days: {stats.last_30d_captured} captures
            {cfg?.usage_summary?.provider_quota_remaining ? ` · Provider remaining: ${cfg.usage_summary.provider_quota_remaining}` : ''}
          </div>
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-5 text-xs">
        <div>
          <div className="font-semibold dark:text-slate-300 text-slate-700">Last Successful API Test</div>
          <div className="mt-1 dark:text-slate-400 text-slate-500">
            {cfg?.last_success_at ? `${formatTimestamp(cfg.last_success_at, timeZone)} ${timeZone.id}` : 'No successful API test recorded yet'}
          </div>
          {cfg?.last_tested_at && (
            <div className="mt-1 text-[11px] dark:text-slate-500 text-slate-400">
              Last checked: {formatTimestamp(cfg.last_tested_at, timeZone)}
            </div>
          )}
        </div>
        <div>
          <div className="font-semibold dark:text-slate-300 text-slate-700">Last API Error</div>
          <div className={`mt-1 ${cfg?.last_error ? 'text-error-400' : 'dark:text-slate-400 text-slate-500'}`}>
            {cfg?.last_error ?? 'None'}
          </div>
        </div>
      </div>
    </div>
  );
}

function ApiVoidConfigTab() {
  const { timeZone } = useApp();
  const [status, setStatus] = useState<ApiVoidConfigStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [testingMode, setTestingMode] = useState<'auth' | 'parked' | null>(null);
  const [testHost, setTestHost] = useState('example.com');
  const [error, setError] = useState<string | null>(null);
  const [testFeedback, setTestFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  const load = useCallback(async () => {
    setError(null);
    setLoading(true);
    try {
      setStatus(await fetchApiVoidConfigStatus());
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load APIVoid configuration');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const runAuthTest = async () => {
    setTestingMode('auth');
    setTestFeedback(null);
    setError(null);
    try {
      const res = await testApiVoidAuth();
      setStatus(res);
      if (res.ok) {
        const creditsNote = typeof res.available_credits === 'number' ? ` Credits remaining: ${res.available_credits}.` : '';
        const planNote = res.plan_name ? ` Plan: ${res.plan_name}.` : '';
        setTestFeedback({
          ok: true,
          text: `APIVoid Authentication Valid (HTTP ${res.last_http_status ?? 200}).${planNote}${creditsNote}`,
        });
      } else {
        setTestFeedback({
          ok: false,
          text: res.last_error ?? `APIVoid authentication test failed (HTTP ${res.last_http_status ?? '—'}).`,
        });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to test APIVoid authentication');
    } finally {
      setTestingMode(null);
    }
  };

  const runParkedTest = async () => {
    setTestingMode('parked');
    setTestFeedback(null);
    setError(null);
    try {
      const res = await testApiVoidParkedDomain(testHost.trim() || 'example.com');
      setStatus(res);
      if (res.ok) {
        const parkedNote = res.parked_sample
          ? ` (${res.parked_sample.host}: parked_domain=${String(res.parked_sample.parked_domain)}, ${res.parked_sample.elapsed_ms ?? '—'}ms)`
          : '';
        setTestFeedback({
          ok: true,
          text: `Parked Domain API v2 succeeded (HTTP ${res.last_http_status ?? 200})${parkedNote}.`,
        });
      } else {
        setTestFeedback({
          ok: false,
          text: res.last_error ?? `Parked Domain API test failed (HTTP ${res.last_http_status ?? '—'}).`,
        });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to test APIVoid Parked Domain API');
    } finally {
      setTestingMode(null);
    }
  };

  if (loading) {
    return <div className="flex items-center justify-center py-16"><Loader2 className="h-7 w-7 animate-spin text-slate-500" /></div>;
  }

  const cfg = status?.config ?? null;
  const connState = status?.connection_status ?? cfg?.connection_status ?? (status?.is_configured ? 'untested' : 'missing');
  const authState = status?.account_auth_status ?? cfg?.account_auth_status ?? (status?.is_configured ? 'unknown' : 'missing');
  const parkedState = status?.parked_api_status ?? cfg?.parked_api_status ?? (status?.is_configured ? 'unknown' : 'missing');
  const credits = status?.available_credits ?? cfg?.available_credits ?? null;
  const planName = status?.plan_name ?? cfg?.plan_name ?? null;
  const lastSuccessAt = status?.last_success_at ?? cfg?.last_success_at ?? null;
  const lastTestedAt = status?.last_tested_at ?? cfg?.last_tested_at ?? null;
  const lastError = status?.last_error ?? cfg?.last_error ?? null;
  const errDetails = (status?.last_error_details ?? cfg?.last_error_details ?? null) as {
    outbound_ip?: string | null;
    last_http_status?: number | null;
    account_info?: { http_status?: number | null; api_message?: string | null; code?: string | null } | null;
    parked_domain?: { http_status?: number | null; api_message?: string | null; code?: string | null } | null;
  } | null;
  const lastHttpStatus =
    status?.last_http_status ??
    errDetails?.last_http_status ??
    cfg?.quota_summary?.parked_domain_status ??
    cfg?.quota_summary?.account_info_status ??
    null;

  const isConnected = status?.is_configured && connState === 'connected';
  const testing = testingMode !== null;
  const authLabel = authState === 'valid' ? 'Valid' : authState === 'invalid' ? 'Invalid' : authState === 'missing' ? 'Missing Key' : 'Untested';
  const parkedLabel =
    parkedState === 'available'
      ? 'Available'
      : parkedState === 'permission_denied'
      ? 'Permission Denied'
      : parkedState === 'insufficient_credits'
      ? 'Insufficient Credits'
      : parkedState === 'ip_restricted'
      ? 'IP Restricted'
      : parkedState === 'error'
      ? 'Failed'
      : parkedState === 'missing'
      ? 'Missing Key'
      : 'Untested';

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-bold dark:text-white text-slate-900">
            <ShieldCheck className="h-5 w-5 text-primary-500" />
            APIVoid v2 Parked Domain Diagnostics
          </h2>
          <p className="mt-1 text-xs dark:text-slate-400 text-slate-500">
            Verify authentication (<code className="font-mono">POST /v2/account-info</code>, 0 credits) and Parked Domain API (<code className="font-mono">POST /v2/parked-domain</code>) independently. API keys remain strictly server-side.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={testHost}
            onChange={(e) => setTestHost(e.target.value)}
            placeholder="example.com"
            aria-label="Test hostname for APIVoid Parked Domain"
            className="w-40 rounded-lg border dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white px-2.5 py-1.5 text-xs focus:border-primary-500 focus:outline-none"
          />
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading || testing}
            className="inline-flex items-center gap-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            type="button"
            onClick={() => void runAuthTest()}
            disabled={testing}
            className="inline-flex items-center gap-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            {testingMode === 'auth' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <KeyRound className="h-3.5 w-3.5" />}
            {testingMode === 'auth' ? 'Testing Auth...' : 'Test Authentication'}
          </button>
          <button
            type="button"
            onClick={() => void runParkedTest()}
            disabled={testing}
            className="inline-flex items-center gap-1.5 rounded-lg bg-primary-600 px-4 py-2 text-xs font-semibold text-white hover:bg-primary-700 disabled:opacity-50"
          >
            {testingMode === 'parked' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />}
            {testingMode === 'parked' ? 'Testing Parked API...' : 'Test Parked Domain API'}
          </button>
        </div>
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded-xl border border-error-500/20 bg-error-500/10 px-4 py-3 text-xs text-error-500">
          <AlertCircle className="h-4 w-4 shrink-0" /> {error}
        </div>
      )}

      {testFeedback && (
        <div
          role="status"
          className={`flex items-start gap-2 rounded-xl border px-4 py-3 text-xs ${
            testFeedback.ok
              ? 'border-accent-500/30 bg-accent-500/10 text-accent-700 dark:text-accent-300'
              : 'border-error-500/30 bg-error-500/10 text-error-600 dark:text-error-400'
          }`}
        >
          {testFeedback.ok ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" /> : <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />}
          <span>{testFeedback.text}</span>
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">APIVoid Configuration</div>
          <div className="mt-1.5">
            {isConnected ? (
              <span className="inline-flex items-center gap-1 rounded-md bg-accent-500/15 px-2.5 py-1 text-xs font-semibold text-accent-500">
                <CheckCircle2 className="h-3.5 w-3.5" /> Connected
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 rounded-md bg-error-500/15 px-2.5 py-1 text-xs font-semibold text-error-400">
                <AlertCircle className="h-3.5 w-3.5" /> {status?.is_configured ? (connState === 'failed' ? 'Failed' : 'Untested') : 'Not Configured'}
              </span>
            )}
          </div>
          <div className="mt-1.5 text-[11px] dark:text-slate-400 text-slate-500">
            Secret: <code className="font-mono text-primary-400">{status?.env_var_name ?? 'APIVOID_API_KEY'}</code>
          </div>
        </div>

        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">Authentication Status</div>
          <div className="mt-1.5">
            <span
              className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-semibold ${
                authState === 'valid'
                  ? 'bg-accent-500/15 text-accent-500'
                  : authState === 'invalid' || authState === 'missing'
                  ? 'bg-error-500/15 text-error-400'
                  : 'bg-amber-500/15 text-amber-400'
              }`}
            >
              {authState === 'valid' ? <CheckCircle2 className="h-3.5 w-3.5" /> : <AlertCircle className="h-3.5 w-3.5" />}
              {authLabel}
            </span>
          </div>
          <div className="mt-1.5 text-[11px] dark:text-slate-400 text-slate-500">
            {planName ? `Plan: ${planName}` : 'Via /v2/account-info'}
          </div>
        </div>

        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">Parked Domain Permission</div>
          <div className="mt-1.5">
            <span
              className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-semibold ${
                parkedState === 'available'
                  ? 'bg-accent-500/15 text-accent-500'
                  : parkedState === 'unknown'
                  ? 'bg-amber-500/15 text-amber-400'
                  : 'bg-error-500/15 text-error-400'
              }`}
            >
              {parkedState === 'available' ? <CheckCircle2 className="h-3.5 w-3.5" /> : <AlertCircle className="h-3.5 w-3.5" />}
              {parkedLabel}
            </span>
          </div>
          <div className="mt-1.5 text-[11px] dark:text-slate-400 text-slate-500">
            POST /v2/parked-domain
          </div>
        </div>

        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">Account Credits</div>
          <div className="mt-1.5 text-base font-bold dark:text-white text-slate-900">
            {credits !== null ? credits.toLocaleString() : '—'}
          </div>
          <div className="mt-1 text-[11px] dark:text-slate-400 text-slate-500">
            {typeof (status?.credits_used ?? cfg?.credits_used) === 'number'
              ? `Used: ${(status?.credits_used ?? cfg?.credits_used)?.toLocaleString()}`
              : 'Returned on live API call'}
          </div>
        </div>

        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">Last API Response Code</div>
          <div className="mt-1.5 text-base font-bold dark:text-white text-slate-900">
            {lastHttpStatus !== null ? `HTTP ${lastHttpStatus}` : '—'}
          </div>
          <div className="mt-1 text-[11px] dark:text-slate-400 text-slate-500">
            {lastHttpStatus === 200 ? 'OK' : lastHttpStatus === 403 ? 'Forbidden' : lastHttpStatus === 401 ? 'Unauthorized' : lastHttpStatus === 429 ? 'Rate Limited' : 'Latest diagnostic'}
          </div>
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-5 text-xs">
        <div>
          <div className="font-semibold dark:text-slate-300 text-slate-700">Last Successful Check</div>
          <div className="mt-1 dark:text-slate-400 text-slate-500">
            {lastSuccessAt ? `${formatTimestamp(lastSuccessAt, timeZone)} ${timeZone.id}` : 'No successful APIVoid check recorded yet'}
          </div>
          {lastTestedAt && (
            <div className="mt-1 text-[11px] dark:text-slate-500 text-slate-400">
              Last tested: {formatTimestamp(lastTestedAt, timeZone)}
            </div>
          )}
        </div>
        <div>
          <div className="font-semibold dark:text-slate-300 text-slate-700">Last Failure Reason</div>
          <div className={`mt-1 ${lastError ? 'text-error-400' : 'dark:text-slate-400 text-slate-500'}`}>
            {lastError ?? 'None'}
          </div>
          {errDetails?.outbound_ip && (
            <div className="mt-1 text-[11px] dark:text-slate-400 text-slate-500">
              Edge Function Outbound IP: <code className="font-mono">{errDetails.outbound_ip}</code>
            </div>
          )}
          {(errDetails?.parked_domain?.api_message || errDetails?.account_info?.api_message) && (
            <div className="mt-1 text-[11px] dark:text-slate-400 text-slate-500">
              API Response: {errDetails?.parked_domain?.api_message ?? errDetails?.account_info?.api_message} (HTTP {errDetails?.parked_domain?.http_status ?? errDetails?.account_info?.http_status ?? '—'})
            </div>
          )}
        </div>
      </div>

      <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/40 border-slate-200 bg-slate-50 p-4 text-xs dark:text-slate-300 text-slate-700 space-y-1.5">
        <div className="font-semibold dark:text-white text-slate-900">Server-Side Secret Configuration</div>
        <div>
          Configure <code className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-amber-300">APIVOID_API_KEY</code> in Supabase Project Settings → <em>Edge Functions → Secrets</em> (used by <code className="font-mono">domain-lookup</code> &amp; <code className="font-mono">admin-apivoid-config</code>).
        </div>
      </div>
    </div>
  );
}

function FounderTab() {
  const { timeZone } = useApp();
  const [draft, setDraft] = useState<FounderProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [ack, setAck] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetchFounderProfile()
      .then((p) => { if (active) setDraft(p); })
      .catch(() => { /* leave null, tab shows a hint */ })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, []);

  if (loading) return <div className="flex items-center justify-center py-16"><Loader2 className="h-7 w-7 animate-spin text-slate-500" /></div>;
  if (!draft) return <p className="text-sm dark:text-slate-400 text-slate-500">Founder profile row missing.</p>;

  const save = async () => {
    setSaving(true);
    setError(null);
    setAck(null);
    try {
      await updateFounderProfile({
        full_name: draft.full_name,
        title: draft.title,
        bio: draft.bio,
        photo_url: draft.photo_url,
        skills: draft.skills,
        focus_areas: draft.focus_areas,
        email: draft.email,
      });
      setAck('Founder profile saved — visible on the About page.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Save failed');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-5">
      {ack && <div className="mb-4 flex items-center gap-2 rounded-lg border border-accent-500/20 bg-accent-500/10 px-3 py-2 text-sm text-accent-700 dark:text-accent-300"><Save className="h-4 w-4" />{ack}</div>}
      {error && <div className="mb-4 flex items-center gap-2 rounded-lg border border-error-500/20 bg-error-500/10 px-3 py-2 text-sm text-error-600 dark:text-error-400"><AlertCircle className="h-4 w-4" />{error}</div>}
      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Full name</label>
          <input value={draft.full_name} onChange={(e) => setDraft({ ...draft, full_name: e.target.value })} className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500" />
        </div>
        <div>
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Title</label>
          <input value={draft.title} onChange={(e) => setDraft({ ...draft, title: e.target.value })} className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500" />
        </div>
        <div className="sm:col-span-2">
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Bio (only real, verifiable background — never invent credentials)</label>
          <textarea value={draft.bio} onChange={(e) => setDraft({ ...draft, bio: e.target.value })} rows={6} className="w-full resize-none rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500" />
        </div>
        <div className="sm:col-span-2">
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Photo URL</label>
          <input value={draft.photo_url ?? ''} onChange={(e) => setDraft({ ...draft, photo_url: e.target.value || null })} placeholder="https://..." className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500 dark:placeholder-slate-600 placeholder-slate-400" />
        </div>
        <div className="sm:col-span-2">
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Skills (comma-separated)</label>
          <input value={draft.skills.join(', ')} onChange={(e) => setDraft({ ...draft, skills: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) })} className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500" />
        </div>
        <div className="sm:col-span-2">
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Focus areas (comma-separated)</label>
          <input value={draft.focus_areas.join(', ')} onChange={(e) => setDraft({ ...draft, focus_areas: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) })} className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500" />
        </div>
        <div>
          <label className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">Contact email</label>
          <input value={draft.email ?? ''} onChange={(e) => setDraft({ ...draft, email: e.target.value || null })} className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-2 text-sm outline-none focus:border-primary-500" />
        </div>
      </div>
      <div className="mt-4 flex items-center justify-between">
        <span className="text-xs dark:text-slate-500 text-slate-400">Last saved {formatRelativeTime(draft.updated_at)} · {formatTimestamp(draft.updated_at, timeZone)}</span>
        <button onClick={save} disabled={saving} className="flex items-center gap-2 rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white hover:bg-primary-700 disabled:opacity-50">
          {saving ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />} Save
        </button>
      </div>
    </div>
  );
}
