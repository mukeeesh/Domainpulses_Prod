import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Users, Loader2, AlertCircle, ShieldCheck, ShieldX, Mail, RefreshCw, Save,
  Trash2, X, ShieldAlert, History, Crown, UserCheck, Camera, CheckCircle2, KeyRound,
  GitBranch, ArrowUpRight, Send, Search, RotateCcw, Eye,
} from 'lucide-react';
import {
  fetchProfiles, setMembership, adminDeleteUser, adminSendVerificationLinks, fetchAdminAuditLogs,
  updateFounderProfile, fetchFounderProfile,
  fetchScreenshotConfigStatus, testScreenshotProviderConnection, captureTestScreenshot, setScreenshotFallbackEnabled, type ScreenshotConfigStatusResponse,
  fetchApiVoidConfigStatus, testApiVoidAuth, testApiVoidParkedDomain, type ApiVoidConfigStatusResponse,
} from '@/lib/api';
import { bulkUpdateUserPermissions, sortAdminUsers, type AdminUserSortMode } from '@/lib/adminMonitoringApi';
import type { AdminAuditLog, Profile, MembershipStatus, FounderProfile } from '@/lib/supabase';
import { isActivePaidProfile, getMembershipBadgeLabel } from '@/lib/membership';
import { useApp } from '@/lib/theme';
import { formatTimestamp, formatTimestampShort, formatRelativeTime } from '@/lib/format';
import { EmailAlertsDashboard } from '@/components/EmailAlertsDashboard';
import { AdminMonitoringTree } from '@/components/AdminMonitoringTree';
import { AdminUserDetailPage } from '@/components/AdminUserDetailPage';
import { AdminPermissionsModal, type SelectableAdminUser } from '@/components/AdminPermissionsModal';
import { getEffectiveDomainLimit } from '@/lib/domainLimit';

export type AdminTab = 'tree' | 'members' | 'alerts' | 'screenshot' | 'apivoid' | 'founder';

interface AdminPageProps {
  initialTab?: AdminTab;
  selectedUserId?: string | null;
  selectedDomainId?: string | null;
  onNavigateHash?: (hash: string) => void;
}

export function AdminPage({
  initialTab = 'tree',
  selectedUserId = null,
  selectedDomainId = null,
  onNavigateHash,
}: AdminPageProps) {
  const { isAdmin } = useApp();
  const [tab, setTab] = useState<AdminTab>(initialTab);

  useEffect(() => {
    if (initialTab) setTab(initialTab);
  }, [initialTab]);

  const navigateHash = (hash: string) => {
    if (onNavigateHash) {
      onNavigateHash(hash);
    } else {
      window.location.hash = hash;
    }
  };

  // Defence-in-depth guard: backend RPCs and RLS strictly enforce is_admin() independently.
  if (!isAdmin) {
    return (
      <div className="mx-auto max-w-2xl px-4 py-16 sm:px-6">
        <div className="flex items-start gap-3 rounded-2xl border border-error-500/25 bg-error-500/10 p-6 text-sm text-error-600 dark:text-error-400">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0" />
          <div>
            <h1 className="font-bold">Administrator Access Required</h1>
            <p className="mt-1 text-xs">
              You do not have permission to view the administration tree or other users&apos; monitoring data.
            </p>
          </div>
        </div>
      </div>
    );
  }

  if (selectedUserId) {
    return (
      <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6">
        <AdminUserDetailPage
          userId={selectedUserId}
          initialDomainId={selectedDomainId}
          onBack={() => navigateHash('admin')}
          onSelectDomain={(domainId) =>
            navigateHash(
              domainId
                ? `admin/users/${encodeURIComponent(selectedUserId)}/domains/${encodeURIComponent(domainId)}`
                : `admin/users/${encodeURIComponent(selectedUserId)}`,
            )
          }
        />
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6">
      <h1 className="text-2xl font-bold dark:text-white text-slate-900">Admin Panel</h1>
      <div className="mt-5 flex flex-wrap gap-2">
        {(['tree', 'members', 'alerts', 'screenshot', 'apivoid', 'founder'] as const).map((t) => (
          <button
            key={t}
            onClick={() => {
              setTab(t);
              navigateHash(t === 'tree' ? 'admin' : `admin?tab=${t}`);
            }}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${tab === t
              ? 'bg-primary-600 text-white'
              : 'dark:text-slate-400 dark:hover:bg-slate-800 text-slate-600 hover:bg-slate-100'
              }`}
          >
            {t === 'tree' && <GitBranch className="h-3.5 w-3.5" />}
            {t === 'tree'
              ? 'User Tree'
              : t === 'members'
                ? 'User Management'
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
        {tab === 'tree' && (
          <AdminMonitoringTree
            onOpenUser={(uid) => navigateHash(`admin/users/${encodeURIComponent(uid)}`)}
            onOpenDomain={(uid, did) =>
              navigateHash(`admin/users/${encodeURIComponent(uid)}/domains/${encodeURIComponent(did)}`)
            }
          />
        )}
        {tab === 'members' && (
          <MembersTab onInspectUser={(uid) => navigateHash(`admin/users/${encodeURIComponent(uid)}`)} />
        )}
        {tab === 'alerts' && <AlertsTab />}
        {tab === 'screenshot' && <ScreenshotConfigTab />}
        {tab === 'apivoid' && <ApiVoidConfigTab />}
        {tab === 'founder' && <FounderTab />}
      </div>
    </div>
  );
}

function MembersTab({ onInspectUser }: { onInspectUser: (userId: string) => void }) {
  const { timeZone, user } = useApp();
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [auditLogs, setAuditLogs] = useState<AdminAuditLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [savingId, setSavingId] = useState<string | null>(null);
  const [sendingVerifyId, setSendingVerifyId] = useState<string | null>(null);
  const [bulkSendingVerify, setBulkSendingVerify] = useState(false);
  const [deletingTarget, setDeletingTarget] = useState<Profile | null>(null);
  const [deletingBusy, setDeletingBusy] = useState(false);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [permissionTargets, setPermissionTargets] = useState<SelectableAdminUser[] | null>(null);
  const [verifyFilter, setVerifyFilter] = useState<'all' | 'admins' | 'email_verified' | 'unverified' | 'paid_verified' | 'free_expired'>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [sortMode, setSortMode] = useState<AdminUserSortMode>('paid_first');
  const [pendingBulkAction, setPendingBulkAction] = useState<null | 'FREE' | 'PAID' | 'EXPIRED' | 'RESET_LIMIT'>(null);
  const [bulkMutating, setBulkMutating] = useState(false);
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
    const paid = profiles.filter((p) => isActivePaidProfile(p)).length;
    const emailVerified = profiles.filter((p) => p.email_verified === true).length;
    const unverified = profiles.length - emailVerified;
    const freeOrExpired = profiles.length - paid;
    return { total: profiles.length, admins, paid, emailVerified, unverified, freeOrExpired };
  }, [profiles]);

  const filteredProfiles = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return sortAdminUsers(
      profiles.filter((p) => {
        if (verifyFilter === 'admins' && p.role !== 'admin') return false;
        if (verifyFilter === 'email_verified' && p.email_verified !== true) return false;
        if (verifyFilter === 'unverified' && p.email_verified === true) return false;
        if (verifyFilter === 'paid_verified' && !isActivePaidProfile(p)) return false;
        if (verifyFilter === 'free_expired' && isActivePaidProfile(p)) return false;
        if (q) {
          const hay = `${p.full_name ?? ''} ${p.email ?? ''} ${p.id}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      }),
      sortMode,
    );
  }, [profiles, verifyFilter, searchQuery, sortMode]);

  const allSelected =
    filteredProfiles.length > 0 && filteredProfiles.every((p) => selectedIds.has(p.id));

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectAll = () => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (filteredProfiles.length > 0 && filteredProfiles.every((p) => next.has(p.id))) {
        filteredProfiles.forEach((p) => next.delete(p.id));
      } else {
        filteredProfiles.forEach((p) => next.add(p.id));
      }
      return next;
    });
  };

  const executeBulkAction = async (action: 'FREE' | 'PAID' | 'EXPIRED' | 'RESET_LIMIT') => {
    const targetIds = Array.from(selectedIds);
    if (targetIds.length === 0) return;
    setBulkMutating(true);
    setError(null);
    setAck(null);
    try {
      const paidUntilIso = (() => {
        const d = new Date();
        d.setFullYear(d.getFullYear() + 1);
        return d.toISOString();
      })();
      const res = await bulkUpdateUserPermissions(
        action === 'RESET_LIMIT'
          ? {
            userIds: targetIds,
            setDomainLimit: true,
            domainLimitOverride: null,
          }
          : action === 'PAID'
            ? {
              userIds: targetIds,
              membership: 'PAID',
              paidUntil: paidUntilIso,
            }
            : {
              userIds: targetIds,
              membership: action,
              setDomainLimit: true,
              domainLimitOverride: null,
            },
      );
      const actionLabel =
        action === 'RESET_LIMIT'
          ? 'reset domain limit to tier default (5 Unverified/Expired · 10 Verified Free · 50 Paid)'
          : action === 'PAID'
            ? 'set to PAID (50 domains max)'
            : `set to ${action} (domain limit reset to 5 unverified/expired · 10 verified free)`;
      const msg = `${res.updated_count} user${res.updated_count === 1 ? '' : 's'} ${actionLabel}${res.skipped_count > 0 ? ` · ${res.skipped_count} skipped` : ''
        }.`;
      setAck(msg);
      if (res.skipped.length > 0) {
        setError(
          `Skipped: ${res.skipped.map((s) => `${s.email ?? s.user_id.slice(0, 8)} (${s.reason})`).join('; ')}`,
        );
      }
      setPendingBulkAction(null);
      setSelectedIds(new Set());
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Bulk user update failed');
      setPendingBulkAction(null);
    } finally {
      setBulkMutating(false);
    }
  };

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
      setAck(
        status === 'FREE' || status === 'EXPIRED'
          ? `${p.email} membership updated to ${status} (domain limit resets to ${status === 'EXPIRED' || !p.email_verified ? 5 : 10}).`
          : `${p.email} membership updated to ${status} (up to 50 domains when verified).`,
      );
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update membership');
    } finally {
      setSavingId(null);
    }
  };

  const handleSendVerifyLinks = async (targets: Profile[], singleUserId?: string) => {
    if (targets.length === 0) return;
    if (singleUserId) setSendingVerifyId(singleUserId);
    else setBulkSendingVerify(true);
    setError(null);
    setAck(null);
    try {
      const res = await adminSendVerificationLinks(
        targets.map((t) => t.id),
        { requireReverifyFree: true },
      );
      const parts: string[] = [];
      if (res.sent_count > 0) parts.push(`${res.sent_count} verification link${res.sent_count === 1 ? '' : 's'} sent`);
      if (res.skipped_count > 0) parts.push(`${res.skipped_count} skipped`);
      if (res.failed_count > 0) {
        const failedDetail = res.results
          .filter((r) => r.status === 'failed')
          .map((r) => `${r.email ?? r.user_id.slice(0, 8)}: ${r.message}`)
          .join('; ');
        parts.push(`${res.failed_count} failed`);
        setError(`Verification dispatch issues: ${failedDetail}`);
      }
      if (parts.length > 0) {
        setAck(parts.join(' · ') + '. Free members are also prompted to verify on next login.');
      }
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to send verification link(s)');
    } finally {
      if (singleUserId) setSendingVerifyId(null);
      else setBulkSendingVerify(false);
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
      {/* Clickable Admin Membership Filter Cards */}
      <div className="grid gap-3 sm:grid-cols-4">
        <AdminStatCard
          label="Total Members"
          value={stats.total}
          icon={<Users className="h-4 w-4 text-primary-400" />}
          active={verifyFilter === 'all'}
          tone="primary"
          onClick={() => { setVerifyFilter('all'); setPendingBulkAction(null); }}
        />
        <AdminStatCard
          label="Active Admins"
          value={stats.admins}
          icon={<ShieldCheck className="h-4 w-4 text-primary-400" />}
          active={verifyFilter === 'admins'}
          tone="primary"
          onClick={() => {
            setVerifyFilter((prev) => (prev === 'admins' ? 'all' : 'admins'));
            setPendingBulkAction(null);
          }}
        />
        <AdminStatCard
          label="Paid Members"
          value={stats.paid}
          icon={<Crown className="h-4 w-4 text-accent-500" />}
          active={verifyFilter === 'paid_verified'}
          tone="accent"
          onClick={() => {
            setVerifyFilter((prev) => (prev === 'paid_verified' ? 'all' : 'paid_verified'));
            setPendingBulkAction(null);
          }}
        />
        <AdminStatCard
          label="Free / Expired"
          value={stats.freeOrExpired}
          icon={<UserCheck className="h-4 w-4 text-slate-400" />}
          active={verifyFilter === 'free_expired'}
          tone="warning"
          onClick={() => {
            setVerifyFilter((prev) => (prev === 'free_expired' ? 'all' : 'free_expired'));
            setPendingBulkAction(null);
          }}
        />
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

      {/* Verified Users Filter & Search Bar */}
      <div className="flex flex-col gap-3 rounded-xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white px-4 py-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter users by verification status">
          {(
            [
              { id: 'all', label: `All (${stats.total})` },
              { id: 'admins', label: `Admins (${stats.admins})` },
              { id: 'email_verified', label: `Email Verified (${stats.emailVerified})` },
              { id: 'unverified', label: `Needs Verification (${stats.unverified})` },
              { id: 'paid_verified', label: `Paid Verified (${stats.paid})` },
              { id: 'free_expired', label: `Free / Expired (${stats.freeOrExpired})` },
            ] as const
          ).map((opt) => (
            <button
              key={opt.id}
              type="button"
              onClick={() => {
                setVerifyFilter(opt.id);
                setPendingBulkAction(null);
              }}
              aria-pressed={verifyFilter === opt.id}
              className={`rounded-lg border px-2.5 py-1.5 text-xs font-semibold transition-colors ${verifyFilter === opt.id
                ? opt.id === 'email_verified' || opt.id === 'paid_verified'
                  ? 'border-accent-500/40 bg-accent-500/15 text-accent-700 dark:text-accent-300'
                  : opt.id === 'unverified'
                    ? 'border-warning-500/40 bg-warning-500/15 text-warning-700 dark:text-warning-300'
                    : 'border-primary-500/40 bg-primary-500/15 text-primary-700 dark:text-primary-300'
                : 'border-slate-200 bg-slate-50 text-slate-600 hover:bg-slate-100 dark:border-slate-700/80 dark:bg-slate-800/60 dark:text-slate-300 dark:hover:bg-slate-800'
                }`}
            >
              {opt.label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2 w-full lg:w-auto">
          <select
            aria-label="Sort members"
            value={sortMode}
            onChange={(e) => setSortMode(e.target.value as AdminUserSortMode)}
            className="rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-700 outline-none focus:border-primary-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
          >
            <option value="paid_first">Sort: Paid First</option>
            <option value="admin_first">Sort: Admins First</option>
            <option value="permission_desc">Sort: Permissions / Limit</option>
            <option value="created_desc">Sort: Created (Newest)</option>
            <option value="verified_desc">Sort: Verified (Newest)</option>
          </select>
          <div className="relative flex-1 lg:w-60">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search name, email, or ID..."
            aria-label="Search members"
            className="w-full rounded-lg border border-slate-300 bg-slate-50 py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder-slate-400 outline-none focus:border-primary-500 dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder-slate-500"
          />
          </div>
        </div>
      </div>

      {/* Multi-select Bulk Operations Bar */}
      <div className="space-y-2 rounded-xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white px-4 py-2.5 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2 font-semibold dark:text-slate-200 text-slate-700">
            <span>{selectedIds.size} user{selectedIds.size === 1 ? '' : 's'} selected</span>
            <span className="font-normal text-slate-400 dark:text-slate-500">
              · showing {filteredProfiles.length} of {profiles.length}
            </span>
            {selectedIds.size > 0 && (
              <button
                type="button"
                onClick={() => {
                  setSelectedIds(new Set());
                  setPendingBulkAction(null);
                }}
                className="text-primary-600 hover:underline dark:text-primary-400"
              >
                Clear selection
              </button>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              disabled={selectedIds.size === 0 || bulkMutating}
              onClick={() => setPendingBulkAction('FREE')}
              className="rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-xs font-semibold text-slate-700 transition-colors hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-45 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
            >
              Set FREE
            </button>
            <button
              type="button"
              disabled={selectedIds.size === 0 || bulkMutating}
              onClick={() => setPendingBulkAction('PAID')}
              className="rounded-lg border border-gold-500/40 bg-gold-500/10 px-2.5 py-1.5 text-xs font-semibold text-gold-800 transition-colors hover:bg-gold-500/20 disabled:cursor-not-allowed disabled:opacity-45 dark:text-gold-300"
            >
              Set PAID
            </button>
            <button
              type="button"
              disabled={selectedIds.size === 0 || bulkMutating}
              onClick={() => setPendingBulkAction('EXPIRED')}
              className="rounded-lg border border-error-500/35 bg-error-500/10 px-2.5 py-1.5 text-xs font-semibold text-error-600 transition-colors hover:bg-error-500/20 disabled:cursor-not-allowed disabled:opacity-45 dark:text-error-400"
            >
              Set EXPIRED
            </button>
            <button
              type="button"
              disabled={selectedIds.size === 0 || bulkMutating}
              onClick={() => setPendingBulkAction('RESET_LIMIT')}
              title="Reset custom domain limit override back to tier default (5 Unverified/Expired · 10 Verified Free · 50 Active Paid)"
              className="inline-flex items-center gap-1 rounded-lg border border-warning-500/35 bg-warning-500/10 px-2.5 py-1.5 text-xs font-semibold text-warning-800 transition-colors hover:bg-warning-500/20 disabled:cursor-not-allowed disabled:opacity-45 dark:text-warning-300"
            >
              <RotateCcw className="h-3 w-3" />
              Reset Limit (5/10)
            </button>
            <button
              type="button"
              disabled={selectedIds.size === 0 || bulkSendingVerify || bulkMutating}
              onClick={() => {
                const targets = profiles.filter((p) => selectedIds.has(p.id));
                if (targets.length > 0) void handleSendVerifyLinks(targets);
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-accent-500/35 bg-accent-500/10 px-3 py-1.5 text-xs font-semibold text-accent-700 transition-colors hover:bg-accent-500/20 disabled:cursor-not-allowed disabled:opacity-45 dark:text-accent-300"
            >
              {bulkSendingVerify ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Send className="h-3.5 w-3.5" />}
              Send Verify Link{selectedIds.size > 0 ? ` (${selectedIds.size})` : ''}
            </button>
            <button
              type="button"
              disabled={selectedIds.size === 0 || bulkMutating}
              onClick={() => {
                const targets = profiles.filter((p) => selectedIds.has(p.id));
                if (targets.length > 0) setPermissionTargets(targets);
              }}
              className="inline-flex items-center gap-1.5 rounded-lg bg-primary-600 px-3.5 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-45"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              Grant / Manage Permissions{selectedIds.size > 0 ? ` (${selectedIds.size})` : ''}
            </button>
          </div>
        </div>

        {pendingBulkAction && selectedIds.size > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-warning-500/30 bg-warning-500/10 px-3 py-2 text-xs text-warning-900 dark:text-warning-200">
            <span>
              Confirm bulk action:{' '}
              <strong>
                {pendingBulkAction === 'RESET_LIMIT'
                  ? 'Reset domain limit override to tier default (5 Unverified/Expired · 10 Verified Free · 50 Active Paid)'
                  : pendingBulkAction === 'PAID'
                  ? 'Set membership to PAID (up to 50 domains; unverified accounts skipped)'
                  : `Set membership to ${pendingBulkAction} and reset domain limit to ${pendingBulkAction === 'EXPIRED' ? '5' : '5 unverified / 10 verified'}`}
              </strong>{' '}
              for <strong>{selectedIds.size}</strong> selected user{selectedIds.size === 1 ? '' : 's'}?
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={bulkMutating}
                onClick={() => setPendingBulkAction(null)}
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1 font-semibold text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={bulkMutating}
                onClick={() => void executeBulkAction(pendingBulkAction)}
                className="inline-flex items-center gap-1 rounded-md bg-primary-600 px-3 py-1 font-semibold text-white hover:bg-primary-700 disabled:opacity-50"
              >
                {bulkMutating && <Loader2 className="h-3 w-3 animate-spin" />}
                Apply to {selectedIds.size}
              </button>
            </div>
          </div>
        )}
      </div>

      <div className="overflow-x-auto rounded-2xl border dark:border-slate-800 border-slate-200">
        <table className="w-full text-sm">
          <thead className="dark:bg-slate-900 bg-slate-50 text-left text-xs font-semibold uppercase tracking-wide dark:text-slate-500 text-slate-400">
            <tr>
              <th className="w-10 px-4 py-3">
                <input
                  type="checkbox"
                  checked={allSelected}
                  onChange={toggleSelectAll}
                  aria-label="Select all members"
                  className="h-4 w-4 cursor-pointer rounded border-slate-500 accent-primary-600"
                />
              </th>
              <th className="px-4 py-3">Member</th>
              <th className="px-4 py-3">Role</th>
              <th className="px-4 py-3">Membership</th>
              <th className="px-4 py-3">Limit &amp; Perms</th>
              <th className="px-4 py-3">Verified</th>
              <th className="px-4 py-3">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y dark:divide-slate-800 divide-slate-200">
            {filteredProfiles.length === 0 && (
              <tr>
                <td colSpan={7} className="px-4 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
                  No members match the selected filter or search query.
                </td>
              </tr>
            )}
            {filteredProfiles.map((p) => {
              const isSelf = p.id === user?.id;
              const isLastAdmin = p.role === 'admin' && stats.admins <= 1;
              const deleteDisabled = isSelf || isLastAdmin || savingId === p.id;
              const deleteReason = isSelf
                ? 'Cannot delete your own active admin account'
                : isLastAdmin
                  ? 'Cannot delete the last active administrator'
                  : `Delete user ${p.email}`;
              const isChecked = selectedIds.has(p.id);
              const effLimit = getEffectiveDomainLimit(p);

              return (
                <tr
                  key={p.id}
                  className={isChecked ? 'bg-primary-500/5' : 'dark:bg-slate-900/50 bg-white'}
                >
                  <td className="px-4 py-3">
                    <input
                      type="checkbox"
                      checked={isChecked}
                      onChange={() => toggleSelect(p.id)}
                      aria-label={`Select member ${p.email}`}
                      className="h-4 w-4 cursor-pointer rounded border-slate-500 accent-primary-600"
                    />
                  </td>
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
                        <p className="mt-0.5 text-[10px] dark:text-slate-500 text-slate-400">Created: {formatTimestampShort(p.created_at, timeZone)}</p>
                      </div>
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <span className={`rounded px-1.5 py-0.5 text-xs font-semibold ${p.role === 'admin' ? 'bg-primary-500/15 text-primary-400' : 'dark:bg-slate-800 text-slate-400 bg-slate-100 text-slate-600'}`}>
                      {p.role}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    {(() => {
                      const activePaid = isActivePaidProfile(p);
                      const label = getMembershipBadgeLabel(p);
                      return (
                        <span
                          className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs font-semibold ${activePaid
                            ? 'border border-gold-500/45 bg-gold-100 text-gold-800 dark:bg-gold-900/50 dark:text-gold-200'
                            : label === 'EXPIRED'
                              ? 'bg-error-500/15 text-error-600 dark:text-error-400'
                              : 'dark:bg-slate-800 text-slate-400 bg-slate-100 text-slate-600'
                            }`}
                        >
                          {activePaid && <Crown className="h-3 w-3" />}
                          {label}
                        </span>
                      );
                    })()}
                    {p.paid_until && <p className="mt-0.5 text-xs dark:text-slate-500 text-slate-400">until {formatTimestamp(p.paid_until, timeZone)}</p>}
                  </td>
                  <td className="px-4 py-3 text-xs">
                    <div className="flex flex-wrap gap-1">
                      <span
                        className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${effLimit >= 50
                          ? 'bg-gold-500/15 text-gold-700 dark:text-gold-300'
                          : effLimit > 5
                            ? 'bg-accent-500/15 text-accent-700 dark:text-accent-400'
                            : 'bg-slate-500/15 text-slate-600 dark:text-slate-300'
                          }`}
                      >
                        Limit: {effLimit}
                      </span>
                      {p.can_bulk_import === false && (
                        <span className="rounded bg-error-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-error-600 dark:text-error-400">No Bulk</span>
                      )}
                      {p.can_cve_scan === false && (
                        <span className="rounded bg-error-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-error-600 dark:text-error-400">No CVE</span>
                      )}
                      {p.can_export_reports === false && (
                        <span className="rounded bg-error-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-error-600 dark:text-error-400">No Export</span>
                      )}
                      {p.can_brand_watch === false && (
                        <span className="rounded bg-error-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-error-600 dark:text-error-400">No Watch</span>
                      )}
                    </div>
                  </td>
                  <td className="px-4 py-3 text-xs">
                    <div className="flex flex-col gap-1">
                      <span
                        className={`inline-flex w-fit items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold ${p.email_verified
                          ? 'bg-accent-500/15 text-accent-700 dark:text-accent-400'
                          : 'bg-warning-500/15 text-warning-700 dark:text-warning-300'
                          }`}
                      >
                        {p.email_verified ? (
                          <CheckCircle2 className="h-3 w-3" />
                        ) : (
                          <AlertCircle className="h-3 w-3" />
                        )}
                        {p.email_verified ? 'Email Verified' : 'Needs Verify'}
                      </span>
                      {p.email_verified && p.email_verified_at && (
                        <span className="text-[10px] text-accent-600 dark:text-accent-400">
                          Verified: {formatTimestampShort(p.email_verified_at, timeZone)}
                        </span>
                      )}
                      <span className="inline-flex items-center gap-1 text-[10px] text-slate-500 dark:text-slate-400">
                        {p.verified_by_admin ? (
                          <>
                            <ShieldCheck className="h-3 w-3 text-accent-500" /> Admin Verified
                          </>
                        ) : (
                          <>
                            <ShieldX className="h-3 w-3 text-slate-400" /> No Paid Approval
                          </>
                        )}
                      </span>
                    </div>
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
                            className={`rounded px-2 py-1 text-xs font-semibold transition-colors ${p.membership_status === s
                              ? 'cursor-default bg-slate-800 text-slate-400'
                              : 'dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700 bg-slate-100 text-slate-600 hover:bg-slate-200'
                              }`}
                          >
                            {s}
                          </button>
                        ))}
                        <button
                          type="button"
                          onClick={() => void handleSendVerifyLinks([p], p.id)}
                          disabled={sendingVerifyId === p.id || (p.role === 'admin' && p.email_verified === true)}
                          title={
                            p.role === 'admin' && p.email_verified
                              ? 'Admin account is already verified'
                              : p.membership_status === 'FREE' && p.email_verified
                                ? 'Send verification link and ask this FREE member to re-verify on next login'
                                : `Send email verification link to ${p.email}`
                          }
                          aria-label={`Send Verify Link to ${p.email}`}
                          className="ml-1 inline-flex items-center gap-1 rounded border border-accent-500/35 bg-accent-500/10 px-2.5 py-1 text-xs font-semibold text-accent-700 transition-colors hover:bg-accent-500/20 disabled:cursor-not-allowed disabled:opacity-40 dark:text-accent-300"
                        >
                          {sendingVerifyId === p.id ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Send className="h-3.5 w-3.5" />
                          )}
                          Send Verify
                        </button>
                        <button
                          type="button"
                          onClick={() => setPermissionTargets([p])}
                          className="ml-1 inline-flex items-center gap-1 rounded border border-gold-500/35 bg-gold-500/10 px-2.5 py-1 text-xs font-semibold text-gold-800 transition-colors hover:bg-gold-500/20 dark:text-gold-300"
                        >
                          <ShieldCheck className="h-3.5 w-3.5" />
                          Permissions
                        </button>
                        <button
                          type="button"
                          onClick={() => onInspectUser(p.id)}
                          className="ml-1 inline-flex items-center gap-1 rounded border border-primary-500/30 bg-primary-500/10 px-2.5 py-1 text-xs font-semibold text-primary-600 transition-colors hover:bg-primary-500/20 dark:text-primary-400"
                        >
                          Inspect
                          <ArrowUpRight className="h-3.5 w-3.5" />
                        </button>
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
          <p className="text-xs dark:text-slate-500 text-slate-400">No administrative actions recorded yet.</p>
        ) : (
          <div className="divide-y dark:divide-slate-800 divide-slate-200">
            {auditLogs.map((log) => (
              <div key={log.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2">
                    <span
                      className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${log.action === 'user_deleted' || log.action === 'expired_account_auto_deleted'
                        ? 'bg-error-500/15 text-error-600 dark:text-error-400'
                        : log.action === 'admin_permissions_updated'
                          ? 'bg-gold-500/15 text-gold-800 dark:text-gold-300'
                          : log.action === 'verification_link_sent'
                            ? 'bg-accent-500/15 text-accent-700 dark:text-accent-300'
                            : log.action.startsWith('admin_viewed_')
                              ? 'bg-primary-500/15 text-primary-600 dark:text-primary-400'
                              : 'bg-accent-500/15 text-accent-700 dark:text-accent-400'
                        }`}
                    >
                      {log.action}
                    </span>
                    <span className="font-medium dark:text-white text-slate-900">{log.target_email ?? log.target_user_id ?? 'All users'}</span>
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
      {permissionTargets && (
        <AdminPermissionsModal
          users={permissionTargets}
          onClose={() => setPermissionTargets(null)}
          onApplied={async (res) => {
            setAck(
              `Permissions updated for ${res.updated_count} user${res.updated_count === 1 ? '' : 's'}${res.skipped_count > 0 ? ` (${res.skipped_count} skipped)` : ''}.`,
            );
            await load();
          }}
        />
      )}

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

function AdminStatCard({
  label,
  value,
  icon,
  active = false,
  tone = 'primary',
  onClick,
}: {
  label: string;
  value: number;
  icon: React.ReactNode;
  active?: boolean;
  tone?: 'primary' | 'accent' | 'warning';
  onClick?: () => void;
}) {
  const activeStyle =
    tone === 'accent'
      ? 'border-accent-500/60 bg-accent-500/10 ring-2 ring-accent-500/20 dark:border-accent-400/60 dark:bg-accent-500/10'
      : tone === 'warning'
        ? 'border-warning-500/60 bg-warning-500/10 ring-2 ring-warning-500/20 dark:border-warning-400/60 dark:bg-warning-500/10'
        : 'border-primary-500/60 bg-primary-500/10 ring-2 ring-primary-500/20 dark:border-primary-400/60 dark:bg-primary-500/10';

  const inactiveStyle =
    tone === 'accent'
      ? 'border-accent-500/40 bg-accent-500/10 hover:border-accent-500/60 hover:bg-accent-500/15 dark:border-accent-500/40 dark:bg-accent-500/10 dark:hover:border-accent-400/60'
      : 'dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white hover:border-slate-300 dark:hover:border-slate-700';

  const baseClass = `w-full rounded-2xl border p-4 text-left transition-all ${active
    ? activeStyle
    : inactiveStyle
    }`;

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        aria-pressed={active}
        className={`${baseClass} cursor-pointer hover:-translate-y-0.5`}
      >
        <div
          className={`flex items-center justify-between text-xs font-semibold ${
            tone === 'accent'
              ? 'text-accent-700 dark:text-accent-400'
              : 'dark:text-slate-400 text-slate-500'
          }`}
        >
          <span>{label}</span>
          {icon}
        </div>
        <div className="mt-1.5 flex items-baseline justify-between gap-2">
          <span className="text-2xl font-bold dark:text-white text-slate-900">{value}</span>
          {active && (
            <span
              className={`text-[10px] font-semibold uppercase tracking-wide ${tone === 'accent'
                ? 'text-accent-600 dark:text-accent-400'
                : tone === 'warning'
                  ? 'text-warning-700 dark:text-warning-400'
                  : 'text-primary-600 dark:text-primary-400'
                }`}
            >
              Filtering
            </span>
          )}
        </div>
      </button>
    );
  }

  return (
    <div className={baseClass}>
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

function formatBytes(bytes: number | null | undefined): string {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function ScreenshotConfigTab() {
  const { timeZone } = useApp();
  const [status, setStatus] = useState<ScreenshotConfigStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [testing, setTesting] = useState(false);
  const [capturing, setCapturing] = useState(false);
  const [togglingFallback, setTogglingFallback] = useState(false);
  const [testUrl, setTestUrl] = useState('https://example.com');
  const [testFormat, setTestFormat] = useState<'png' | 'jpeg'>('png');
  const [testFullPage, setTestFullPage] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [testFeedback, setTestFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  const load = useCallback(async () => {
    setError(null);
    setLoading(true);
    try {
      setStatus(await fetchScreenshotConfigStatus());
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load screenshot service status');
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
          text: `${res.provider} /health check succeeded — Chromium is available and ready.`,
        });
      } else {
        setTestFeedback({
          ok: false,
          text: res.test_error ?? 'Primary Playwright connection check did not succeed.',
        });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to test screenshot service connection');
    } finally {
      setTesting(false);
    }
  };

  const runCaptureTest = async () => {
    setCapturing(true);
    setTestFeedback(null);
    setError(null);
    try {
      const rawInput = testUrl.trim() || 'https://example.com';
      const normalizedUrl = /^https?:\/\//i.test(rawInput) ? rawInput : `https://${rawInput}`;
      const res = await captureTestScreenshot({
        url: normalizedUrl,
        format: testFormat,
        fullPage: testFullPage,
      });
      setStatus(res);
      const cap = res.test_capture;
      if (!cap) {
        setTestFeedback({
          ok: false,
          text: 'The deployed admin-screenshot-config Edge Function does not support capture_test yet. Redeploy admin-screenshot-config and apply migration 20261219190000_playwright_primary_screenshot_provider.sql in Supabase.',
        });
        return;
      }
      if (res.ok && cap.captured) {
        setTestFeedback({
          ok: true,
          text: `Captured test screenshot via ${cap.provider} (${cap.format.toUpperCase()}${cap.full_page ? ', full page' : ''}, ${cap.duration_ms} ms, ${formatBytes(cap.size_bytes)}).`,
        });
      } else {
        setTestFeedback({
          ok: false,
          text: cap.error ?? res.test_error ?? 'Test screenshot capture failed.',
        });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to capture test screenshot');
    } finally {
      setCapturing(false);
    }
  };

  const toggleFallback = async () => {
    const currentEnabled = status?.fallback_enabled ?? status?.config?.fallback_enabled ?? true;
    setTogglingFallback(true);
    setError(null);
    setTestFeedback(null);
    try {
      const res = await setScreenshotFallbackEnabled(!currentEnabled);
      setStatus(res);
      if (typeof res.fallback_enabled !== 'boolean') {
        setTestFeedback({
          ok: false,
          text: 'The deployed admin-screenshot-config Edge Function does not support set_fallback_enabled yet. Redeploy admin-screenshot-config in Supabase.',
        });
        return;
      }
      setTestFeedback({
        ok: true,
        text: `Optional ScreenshotOne fallback ${res.fallback_enabled ? 'enabled' : 'disabled'}.`,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update fallback setting');
    } finally {
      setTogglingFallback(false);
    }
  };

  if (loading) {
    return <div className="flex items-center justify-center py-16"><Loader2 className="h-7 w-7 animate-spin text-slate-500" /></div>;
  }

  const cfg = status?.config ?? null;
  const stats = status?.capture_stats ?? {
    total_incidents: 0,
    captured_count: 0,
    failed_count: 0,
    last_30d_captured: 0,
    playwright_captured_count: 0,
    screenshotone_captured_count: 0,
    avg_capture_duration_ms: null,
    storage_bytes_used: null,
  };
  const fallbackEnabled = status?.fallback_enabled ?? cfg?.fallback_enabled ?? true;
  const lastTestState = status?.test_status ?? cfg?.last_test_status ?? (status?.is_configured ? null : 'missing');
  const isConnected = Boolean(status?.is_configured && lastTestState === 'valid');
  const browserAvailable =
    typeof status?.browser_available === 'boolean'
      ? status.browser_available
      : typeof cfg?.browser_available === 'boolean'
      ? cfg.browser_available
      : null;
  const fallbackHealthy =
    typeof status?.fallback_healthy === 'boolean'
      ? status.fallback_healthy
      : typeof cfg?.usage_summary?.fallback_healthy === 'boolean'
      ? cfg.usage_summary.fallback_healthy
      : null;
  const fallbackError = status?.fallback_error ?? cfg?.usage_summary?.fallback_error ?? null;
  const avgDurationMs = stats.avg_capture_duration_ms ?? cfg?.avg_capture_duration_ms ?? cfg?.usage_summary?.avg_capture_duration_ms ?? null;
  const storageBytes = stats.storage_bytes_used ?? cfg?.storage_bytes_used ?? cfg?.usage_summary?.storage_bytes_used ?? null;
  const busy = loading || testing || capturing || togglingFallback;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-bold dark:text-white text-slate-900">
            <Camera className="h-5 w-5 text-primary-500" />
            Screenshot Capture Configuration (DP-025)
          </h2>
          <p className="mt-1 text-xs dark:text-slate-400 text-slate-500">
            Primary engine: <strong>Self-Hosted Playwright</strong> (Chromium, SSRF-guarded). Optional fallback: <strong>ScreenshotOne</strong>. All keys remain strictly server-side.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void load()}
            disabled={busy}
            className="inline-flex items-center gap-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh Status
          </button>
          <button
            type="button"
            onClick={() => void toggleFallback()}
            disabled={busy}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-semibold transition-colors disabled:opacity-50 ${
              fallbackEnabled
                ? 'border-warning-500/40 bg-warning-500/10 text-warning-800 hover:bg-warning-500/20 dark:text-warning-300'
                : 'border-accent-500/40 bg-accent-500/10 text-accent-700 hover:bg-accent-500/20 dark:text-accent-300'
            }`}
          >
            {togglingFallback && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            {fallbackEnabled ? 'Disable Fallback' : 'Enable Fallback'}
          </button>
          <button
            type="button"
            onClick={() => void runTest()}
            disabled={busy}
            className="inline-flex items-center gap-1.5 rounded-lg bg-primary-600 px-4 py-2 text-xs font-semibold text-white hover:bg-primary-700 disabled:opacity-50"
          >
            {testing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <KeyRound className="h-3.5 w-3.5" />}
            {testing ? 'Testing...' : 'Test Connection'}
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

      {!isConnected && fallbackHealthy !== true && (
        <div className="rounded-2xl border border-amber-500/30 bg-amber-500/10 p-5 text-xs space-y-2.5">
          <div className="flex items-center gap-2 font-semibold text-amber-600 dark:text-amber-400">
            <AlertCircle className="h-4 w-4 shrink-0" />
            {status?.is_configured
              ? 'Self-hosted Playwright service has not passed a live connection test yet'
              : 'Self-hosted Playwright service is not configured in Supabase Secrets'}
          </div>
          <p className="dark:text-slate-300 text-slate-700">
            Deploy <code className="font-mono">services/screenshot-service</code> (Docker + non-root Chromium), then set{' '}
            <code className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-amber-300">SCREENSHOT_SERVICE_URL</code> and{' '}
            <code className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-amber-300">SCREENSHOT_API_KEY</code> in{' '}
            <strong>Supabase Edge Function Secrets</strong>. Never place provider keys in frontend <code className="font-mono">.env</code> files.
            ScreenshotOne quota errors never disable Playwright.
          </p>
        </div>
      )}

      {/* Telemetry Cards */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">Primary Provider</div>
          <div className="mt-1.5 text-base font-bold dark:text-white text-slate-900">Self-Hosted Playwright</div>
          <div className="mt-1 text-[11px] dark:text-slate-400 text-slate-500">
            Env: <code className="font-mono text-primary-500">SCREENSHOT_SERVICE_URL</code>
          </div>
        </div>

        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">Service Connection</div>
          <div className="mt-1.5">
            {isConnected ? (
              <span className="inline-flex items-center gap-1 rounded-md bg-accent-500/15 px-2.5 py-1 text-xs font-semibold text-accent-600 dark:text-accent-400">
                <CheckCircle2 className="h-3.5 w-3.5" /> Connected
              </span>
            ) : status?.is_configured ? (
              <span className="inline-flex items-center gap-1 rounded-md bg-amber-500/15 px-2.5 py-1 text-xs font-semibold text-amber-600 dark:text-amber-400">
                <AlertCircle className="h-3.5 w-3.5" /> {lastTestState === 'error' ? 'Unreachable / Error' : 'Configured (Untested)'}
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 rounded-md bg-error-500/15 px-2.5 py-1 text-xs font-semibold text-error-600 dark:text-error-400">
                <AlertCircle className="h-3.5 w-3.5" /> Not Configured
              </span>
            )}
          </div>
          <div className="mt-1.5 text-[11px] dark:text-slate-400 text-slate-500">
            Browser:{' '}
            <strong className={browserAvailable === true ? 'text-accent-600 dark:text-accent-400' : browserAvailable === false ? 'text-error-500' : ''}>
              {browserAvailable === true ? 'Available' : browserAvailable === false ? 'Unavailable' : 'Untested'}
            </strong>
          </div>
        </div>

        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">Captures &amp; Failures</div>
          <div className="mt-1.5 text-base font-bold dark:text-white text-slate-900 tabular-nums">
            {stats.captured_count} ok / {stats.failed_count} failed
          </div>
          <div className="mt-1 text-[11px] dark:text-slate-400 text-slate-500 tabular-nums">
            30d: {stats.last_30d_captured} · PW: {stats.playwright_captured_count ?? 0} · S1: {stats.screenshotone_captured_count ?? 0}
          </div>
        </div>

        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">Latency &amp; Storage</div>
          <div className="mt-1.5 text-base font-bold dark:text-white text-slate-900 tabular-nums">
            {avgDurationMs !== null ? `${avgDurationMs} ms` : '—'}
          </div>
          <div className="mt-1 text-[11px] dark:text-slate-400 text-slate-500 tabular-nums">
            Avg duration · Storage: {formatBytes(storageBytes)}
          </div>
        </div>
      </div>

      {/* Fallback Status + Last Success / Error */}
      <div className="grid gap-3 sm:grid-cols-3 rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-5 text-xs">
        <div>
          <div className="font-semibold dark:text-slate-300 text-slate-700">Optional Fallback (ScreenshotOne)</div>
          <div className="mt-1 flex flex-wrap items-center gap-1.5">
            <span className={`rounded px-2 py-0.5 text-[10px] font-bold uppercase ${fallbackEnabled ? 'bg-accent-500/15 text-accent-600 dark:text-accent-400' : 'bg-slate-500/20 text-slate-500 dark:text-slate-400'}`}>
              {fallbackEnabled ? 'Enabled' : 'Disabled'}
            </span>
            <span className="dark:text-slate-400 text-slate-600">
              {status?.fallback_configured ? 'Key set' : 'Key missing'}
              {status?.fallback_has_secret_key ? ' · Signed HMAC' : ''}
            </span>
          </div>
          {fallbackHealthy === true && (
            <div className="mt-1 text-[11px] text-accent-600 dark:text-accent-400">
              Fallback healthy
            </div>
          )}
          {cfg?.usage_summary?.provider_quota_remaining && (
            <div className="mt-0.5 text-[11px] dark:text-slate-500 text-slate-400">
              Quota remaining: {cfg.usage_summary.provider_quota_remaining}
            </div>
          )}
        </div>

        <div>
          <div className="font-semibold dark:text-slate-300 text-slate-700">Last Successful Screenshot</div>
          <div className="mt-1 dark:text-slate-400 text-slate-500">
            {cfg?.last_success_at ? `${formatTimestamp(cfg.last_success_at, timeZone)} ${timeZone.id}` : 'No successful test capture recorded yet'}
          </div>
          {cfg?.last_tested_at && (
            <div className="mt-1 text-[11px] dark:text-slate-500 text-slate-400">
              Last checked: {formatTimestamp(cfg.last_tested_at, timeZone)}
            </div>
          )}
        </div>

        <div>
          <div className="font-semibold dark:text-slate-300 text-slate-700">Last Error</div>
          <div className="mt-1 dark:text-slate-400 text-slate-500">None</div>
        </div>
      </div>

      {/* Live Test Capture Control */}
      <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-5 space-y-4">
        <div>
          <h3 className="text-sm font-semibold dark:text-white text-slate-900">Capture Test Screenshot</h3>
          <p className="mt-0.5 text-xs dark:text-slate-400 text-slate-500">
            Runs an SSRF-guarded capture through Playwright (or ScreenshotOne fallback if enabled). Does not modify any customer incident.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <input
            type="text"
            value={testUrl}
            onChange={(e) => setTestUrl(e.target.value)}
            placeholder="https://example.com"
            aria-label="Test screenshot URL"
            className="min-w-[220px] flex-1 rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 text-xs text-slate-900 outline-none focus:border-primary-500 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
          />
          <select
            aria-label="Test screenshot format"
            value={testFormat}
            onChange={(e) => setTestFormat(e.target.value as 'png' | 'jpeg')}
            className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 text-xs font-medium text-slate-700 outline-none focus:border-primary-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
          >
            <option value="png">PNG</option>
            <option value="jpeg">JPEG</option>
          </select>
          <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 text-xs font-medium text-slate-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200">
            <input
              type="checkbox"
              checked={testFullPage}
              onChange={(e) => setTestFullPage(e.target.checked)}
              className="h-3.5 w-3.5 accent-primary-600"
            />
            Full page
          </label>
          <button
            type="button"
            onClick={() => void runCaptureTest()}
            disabled={busy}
            className="inline-flex items-center gap-1.5 rounded-lg bg-accent-600 px-4 py-2 text-xs font-semibold text-white hover:bg-accent-700 disabled:opacity-50"
          >
            {capturing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Camera className="h-3.5 w-3.5" />}
            {capturing ? 'Capturing...' : 'Capture Test Screenshot'}
          </button>
        </div>

        {status?.test_capture?.image_data_url && (
          <div className="overflow-hidden rounded-xl border border-slate-200 bg-slate-950/60 dark:border-slate-700">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-3 py-2 text-[11px] dark:border-slate-800 dark:bg-slate-900">
              <span className="font-semibold dark:text-slate-200 text-slate-700">
                Captured via <strong className="uppercase">{status.test_capture.provider}</strong> · {status.test_capture.format.toUpperCase()}
                {status.test_capture.full_page ? ' (full page)' : ''}
              </span>
              <div className="flex items-center gap-2">
                <span className="font-mono text-slate-500 dark:text-slate-400">
                  {status.test_capture.duration_ms} ms · {formatBytes(status.test_capture.size_bytes)}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    const win = window.open('', '_blank');
                    if (win && status.test_capture?.image_data_url) {
                      win.document.write(`<html><head><title>${status.test_capture.url}</title><style>body{margin:0;background:#020617;display:flex;justify-content:center;align-items:flex-start;min-height:100vh}img{max-width:100%;height:auto}</style></head><body><img src="${status.test_capture.image_data_url}" /></body></html>`);
                      win.document.close();
                    }
                  }}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-0.5 text-[10px] font-semibold text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                  title="Open full view screenshot"
                >
                  <Eye className="h-3 w-3" />
                  Full View
                </button>
              </div>
            </div>
            <img
              src={status.test_capture.image_data_url}
              alt={`Test capture of ${status.test_capture.url}`}
              className="max-h-96 w-full object-contain bg-slate-950"
            />
          </div>
        )}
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
          className={`flex items-start gap-2 rounded-xl border px-4 py-3 text-xs ${testFeedback.ok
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
              className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-semibold ${authState === 'valid'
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
              className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-semibold ${parkedState === 'available'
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
