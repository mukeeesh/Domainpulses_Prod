import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ChevronRight,
  ChevronDown,
  Radar,
  Users,
  User as UserIcon,
  CreditCard,
  Globe,
  Wifi,
  WifiOff,
  Server,
  ShieldCheck,
  ShieldAlert,
  ShieldOff,
  Activity,
  History,
  AlertTriangle,
  Camera,
  Mail,
  FileSearch,
  Clock,
  SlidersHorizontal,
  Search,
  Loader2,
  AlertCircle,
  Crown,
  CheckCircle2,
  PauseCircle,
  RefreshCw,
  ArrowUpRight,
  Shield,
  Download,
  FileSpreadsheet,
  FileText,
} from 'lucide-react';
import { downloadFile } from '@/lib/cveExport';
import { adminTreeUsersToCsv, adminTreeUsersToXlsx } from '@/lib/adminTreeExport';
import {
  fetchAdminDomainDetails,
  fetchAdminMonitoringUsers,
  fetchAdminUserDomains,
  logAdminAccess,
  sortAdminUsers,
  type AdminDomainDetailData,
  type AdminDomainStatusFilter,
  type AdminMonitoringStatusFilter,
  type AdminSubscriptionFilter,
  type AdminTreeFilters,
  type AdminUserDomainSummary,
  type AdminUserMonitoringSummary,
  type AdminUserSortMode,
} from '@/lib/adminMonitoringApi';
import { getEffectiveMembershipState, getMembershipBadgeLabel } from '@/lib/membership';
import { deriveDomainMonitorPresentation } from '@/lib/domainStatus';
import { formatRelativeTime, formatResponseTime, formatTimestampShort } from '@/lib/format';
import { useApp } from '@/lib/theme';
import { AdminPermissionsModal, type SelectableAdminUser } from '@/components/AdminPermissionsModal';

interface AdminMonitoringTreeProps {
  onOpenUser: (userId: string) => void;
  onOpenDomain: (userId: string, domainId: string) => void;
}

interface UserDomainCacheEntry {
  loading: boolean;
  error: string | null;
  page: number;
  pageSize: number;
  totalCount: number;
  domains: AdminUserDomainSummary[];
}

interface DomainDetailCacheEntry {
  loading: boolean;
  error: string | null;
  data: AdminDomainDetailData | null;
}

const DEFAULT_FILTERS: AdminTreeFilters = {
  search: '',
  subscription: 'all',
  domainStatus: 'all',
  monitoringStatus: 'all',
};

function matchesUserSearch(
  user: Pick<AdminUserMonitoringSummary, 'id' | 'email' | 'full_name'>,
  rawSearch: string,
): boolean {
  const q = rawSearch.trim().toLowerCase();
  if (!q) return false;
  return (
    user.email.toLowerCase().includes(q) ||
    (user.full_name ?? '').toLowerCase().includes(q) ||
    user.id.toLowerCase().includes(q)
  );
}

export function AdminMonitoringTree({ onOpenUser, onOpenDomain }: AdminMonitoringTreeProps) {
  const { timeZone } = useApp();
  const [searchDraft, setSearchDraft] = useState('');
  const [filters, setFilters] = useState<AdminTreeFilters>(DEFAULT_FILTERS);
  const [sortMode, setSortMode] = useState<AdminUserSortMode>('permission_desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [users, setUsers] = useState<AdminUserMonitoringSummary[]>([]);
  const [totalCount, setTotalCount] = useState(0);
  const [dataSource, setDataSource] = useState<'rpc' | 'rls_fallback' | null>(null);
  const [summary, setSummary] = useState({
    total_users: 0,
    paid_users: 0,
    total_domains: 0,
    online_domains: 0,
    offline_domains: 0,
    open_incidents: 0,
  });

  const [rootExpanded, setRootExpanded] = useState(true);
  const [usersGroupExpanded, setUsersGroupExpanded] = useState(true);
  const [expandedUserIds, setExpandedUserIds] = useState<Set<string>>(new Set());
  const [expandedUserSections, setExpandedUserSections] = useState<Set<string>>(new Set());
  const [expandedDomainIds, setExpandedDomainIds] = useState<Set<string>>(new Set());

  const [userDomainsCache, setUserDomainsCache] = useState<Record<string, UserDomainCacheEntry>>({});
  const [domainDetailsCache, setDomainDetailsCache] = useState<Record<string, DomainDetailCacheEntry>>({});
  const [selectedUserIds, setSelectedUserIds] = useState<Set<string>>(new Set());
  const [permissionTargets, setPermissionTargets] = useState<SelectableAdminUser[] | null>(null);
  const [exportOpen, setExportOpen] = useState(false);
  const exportMenuRef = useRef<HTMLDivElement>(null);
  const loggedTreeViewRef = useRef(false);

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

  // Debounce search input
  useEffect(() => {
    const id = setTimeout(() => {
      setPage(1);
      setFilters((prev) => (prev.search === searchDraft ? prev : { ...prev, search: searchDraft }));
    }, 300);
    return () => clearTimeout(id);
  }, [searchDraft]);

  const loadUsers = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchAdminMonitoringUsers(filters, page, pageSize);
      setUsers(res.users);
      setTotalCount(res.total_count);
      setSummary(res.summary);
      setDataSource(res.source);
      if (!loggedTreeViewRef.current) {
        loggedTreeViewRef.current = true;
        void logAdminAccess('admin_viewed_monitoring_tree', null, { page, page_size: pageSize });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load user monitoring tree.');
    } finally {
      setLoading(false);
    }
  }, [filters, page, pageSize]);

  useEffect(() => {
    void loadUsers();
  }, [loadUsers]);

  // Reset cached expanded nodes when filters change so lazy loads never get stuck spinning or show stale results
  useEffect(() => {
    setExpandedUserIds(new Set());
    setExpandedDomainIds(new Set());
    setUserDomainsCache({});
  }, [filters.search, filters.domainStatus, filters.monitoringStatus]);

  const loadDomainsForUser = useCallback(
    async (userId: string, targetPage = 1, overrideSearch?: string) => {
      const targetUser = users.find((u) => u.id === userId);
      const effectiveSearch =
        overrideSearch !== undefined
          ? overrideSearch
          : targetUser && matchesUserSearch(targetUser, filters.search)
          ? ''
          : filters.search;
      setUserDomainsCache((prev) => ({
        ...prev,
        [userId]: {
          loading: true,
          error: null,
          page: targetPage,
          pageSize: 15,
          totalCount: prev[userId]?.totalCount ?? 0,
          domains: targetPage === 1 ? [] : (prev[userId]?.domains ?? []),
        },
      }));
      try {
        const res = await fetchAdminUserDomains(
          userId,
          {
            search: effectiveSearch,
            domainStatus: overrideSearch !== undefined ? 'all' : filters.domainStatus,
            monitoringStatus: overrideSearch !== undefined ? 'all' : filters.monitoringStatus,
          },
          targetPage,
          15,
        );
        setUserDomainsCache((prev) => ({
          ...prev,
          [userId]: {
            loading: false,
            error: null,
            page: res.page,
            pageSize: res.page_size,
            totalCount: res.total_count,
            domains: res.domains,
          },
        }));
      } catch (err) {
        setUserDomainsCache((prev) => ({
          ...prev,
          [userId]: {
            loading: false,
            error: err instanceof Error ? err.message : 'Failed to load domains.',
            page: targetPage,
            pageSize: 15,
            totalCount: 0,
            domains: [],
          },
        }));
      }
    },
    [users, filters.search, filters.domainStatus, filters.monitoringStatus],
  );

  const loadDetailsForDomain = useCallback(async (userId: string, domainId: string) => {
    setDomainDetailsCache((prev) => ({
      ...prev,
      [domainId]: { loading: true, error: null, data: null },
    }));
    try {
      const data = await fetchAdminDomainDetails(userId, domainId);
      setDomainDetailsCache((prev) => ({
        ...prev,
        [domainId]: { loading: false, error: null, data },
      }));
    } catch (err) {
      setDomainDetailsCache((prev) => ({
        ...prev,
        [domainId]: {
          loading: false,
          error: err instanceof Error ? err.message : 'Failed to load domain details.',
          data: null,
        },
      }));
    }
  }, []);

  const toggleUser = (userId: string) => {
    setExpandedUserIds((prev) => {
      const next = new Set(prev);
      if (next.has(userId)) {
        next.delete(userId);
      } else {
        next.add(userId);
        // Auto-expand Monitored domains section on first expand and lazy load domains
        setExpandedUserSections((sec) => {
          const updated = new Set(sec);
          updated.add(`${userId}:domains`);
          return updated;
        });
        if (!userDomainsCache[userId] || userDomainsCache[userId].error) {
          void loadDomainsForUser(userId, 1);
        }
      }
      return next;
    });
  };

  const toggleSection = (key: string, userId: string, isDomains: boolean) => {
    setExpandedUserSections((prev) => {
      const next = new Set(prev);
      if (next.has(key)) {
        next.delete(key);
      } else {
        next.add(key);
        if (isDomains && !userDomainsCache[userId]) {
          void loadDomainsForUser(userId, 1);
        }
      }
      return next;
    });
  };

  const toggleDomain = (userId: string, domainId: string) => {
    setExpandedDomainIds((prev) => {
      const next = new Set(prev);
      if (next.has(domainId)) {
        next.delete(domainId);
      } else {
        next.add(domainId);
        if (!domainDetailsCache[domainId] || domainDetailsCache[domainId].error) {
          void loadDetailsForDomain(userId, domainId);
        }
      }
      return next;
    });
  };

  const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));
  const allPageSelected = users.length > 0 && users.every((u) => selectedUserIds.has(u.id));

  const toggleSelectUser = (userId: string) => {
    setSelectedUserIds((prev) => {
      const next = new Set(prev);
      if (next.has(userId)) next.delete(userId);
      else next.add(userId);
      return next;
    });
  };

  const toggleSelectAllOnPage = () => {
    setSelectedUserIds((prev) => {
      const next = new Set(prev);
      if (users.every((u) => next.has(u.id))) {
        for (const u of users) next.delete(u.id);
      } else {
        for (const u of users) next.add(u.id);
      }
      return next;
    });
  };

  const openBulkPermissionsModal = () => {
    const targets = users.filter((u) => selectedUserIds.has(u.id));
    if (targets.length > 0) setPermissionTargets(targets);
  };

  const sortedUsers = useMemo(() => sortAdminUsers(users, sortMode), [users, sortMode]);

  const exportTargets =
    selectedUserIds.size > 0
      ? sortedUsers.filter((u) => selectedUserIds.has(u.id))
      : sortedUsers;

  const handleExportTree = (format: 'csv' | 'xlsx') => {
    setExportOpen(false);
    if (exportTargets.length === 0) return;
    const stamp = new Date().toISOString().slice(0, 10);
    const scope = selectedUserIds.size > 0 ? 'selected' : 'view';
    if (format === 'csv') {
      downloadFile(
        adminTreeUsersToCsv(exportTargets),
        `domainpulses-admin-tree-${scope}-${stamp}.csv`,
        'text/csv;charset=utf-8;',
      );
    } else {
      downloadFile(
        adminTreeUsersToXlsx(exportTargets),
        `domainpulses-admin-tree-${scope}-${stamp}.xls`,
        'application/vnd.ms-excel',
      );
    }
  };

  return (
    <div className="space-y-5">
      {/* Breadcrumb bar */}
      <nav aria-label="Admin Monitoring Tree Breadcrumbs" className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-1.5 dark:text-slate-400 text-slate-600">
          <span className="inline-flex items-center gap-1 font-semibold dark:text-white text-slate-900">
            <Radar className="h-3.5 w-3.5 text-primary-500" />
            DomainPulses
          </span>
          <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
          <span>Admin</span>
          <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
          <span className="font-semibold text-primary-600 dark:text-primary-400">Users Monitoring Tree</span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div ref={exportMenuRef} className="relative">
            <button
              type="button"
              onClick={() => setExportOpen((v) => !v)}
              disabled={exportTargets.length === 0 || loading}
              aria-haspopup="menu"
              aria-expanded={exportOpen}
              className="inline-flex items-center gap-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" />
              <span>
                Export{selectedUserIds.size > 0 ? ` (${selectedUserIds.size})` : ''}
              </span>
              <ChevronDown className="h-3.5 w-3.5" />
            </button>
            {exportOpen && (
              <div
                role="menu"
                aria-label="Export tree options"
                className="absolute right-0 top-9 z-40 w-48 rounded-xl border dark:border-slate-700 dark:bg-slate-900 border-slate-200 bg-white py-1 shadow-2xl"
              >
                <div className="border-b px-3 py-1.5 text-[10px] font-semibold uppercase tracking-wide dark:border-slate-800 dark:text-slate-500 border-slate-200 text-slate-400">
                  {selectedUserIds.size > 0
                    ? `Selected (${exportTargets.length} users)`
                    : `Current View (${exportTargets.length} users)`}
                </div>
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => handleExportTree('csv')}
                  className="flex w-full items-center gap-2 px-3 py-2 text-xs font-semibold dark:text-slate-200 text-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <FileText className="h-3.5 w-3.5" />
                  Export CSV
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => handleExportTree('xlsx')}
                  className="flex w-full items-center gap-2 px-3 py-2 text-xs font-semibold dark:text-slate-200 text-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <FileSpreadsheet className="h-3.5 w-3.5" />
                  Export XLSX
                </button>
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={() => {
              setUserDomainsCache({});
              setDomainDetailsCache({});
              void loadUsers();
            }}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh Tree
          </button>
        </div>
      </nav>

      {/* Clickable Summary Filter Tiles */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        <SummaryTile
          label="Total Users"
          value={summary.total_users}
          icon={<Users className="h-3.5 w-3.5 text-primary-500" />}
          active={
            filters.subscription === 'all' &&
            filters.domainStatus === 'all' &&
            filters.monitoringStatus === 'all'
          }
          tone="primary"
          onClick={() => {
            setPage(1);
            setFilters((f) => ({
              ...f,
              subscription: 'all',
              domainStatus: 'all',
              monitoringStatus: 'all',
            }));
          }}
        />
        <SummaryTile
          label="Active Paid"
          value={summary.paid_users}
          icon={<Crown className="h-3.5 w-3.5 text-gold-600 dark:text-gold-400" />}
          active={filters.subscription === 'paid'}
          tone="gold"
          onClick={() => {
            setPage(1);
            setFilters((f) => ({
              ...f,
              subscription: f.subscription === 'paid' ? 'all' : 'paid',
            }));
          }}
        />
        <SummaryTile
          label="Total Domains"
          value={summary.total_domains}
          icon={<Globe className="h-3.5 w-3.5 text-primary-500" />}
          active={filters.domainStatus === 'has_domains'}
          tone="primary"
          onClick={() => {
            setPage(1);
            setFilters((f) => ({
              ...f,
              domainStatus: f.domainStatus === 'has_domains' ? 'all' : 'has_domains',
            }));
          }}
        />
        <SummaryTile
          label="Online"
          value={summary.online_domains}
          icon={<Wifi className="h-3.5 w-3.5 text-accent-500" />}
          active={filters.domainStatus === 'online'}
          tone="accent"
          onClick={() => {
            setPage(1);
            setFilters((f) => ({
              ...f,
              domainStatus: f.domainStatus === 'online' ? 'all' : 'online',
            }));
          }}
        />
        <SummaryTile
          label="Offline"
          value={summary.offline_domains}
          icon={<WifiOff className="h-3.5 w-3.5 text-error-500" />}
          active={filters.domainStatus === 'offline'}
          tone="error"
          onClick={() => {
            setPage(1);
            setFilters((f) => ({
              ...f,
              domainStatus: f.domainStatus === 'offline' ? 'all' : 'offline',
            }));
          }}
        />
        <SummaryTile
          label="Open Incidents"
          value={summary.open_incidents}
          icon={<AlertTriangle className="h-3.5 w-3.5 text-warning-500" />}
          active={filters.monitoringStatus === 'open_incidents'}
          tone="warning"
          onClick={() => {
            setPage(1);
            setFilters((f) => ({
              ...f,
              monitoringStatus:
                f.monitoringStatus === 'open_incidents' ? 'all' : 'open_incidents',
            }));
          }}
        />
      </div>

      {/* Search & Filters */}
      <div className="flex flex-col gap-3 rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 dark:text-slate-500 text-slate-400" />
            <input
              type="text"
              value={searchDraft}
              onChange={(e) => setSearchDraft(e.target.value)}
              placeholder="Search by user email, account ID, name, or domain name..."
              aria-label="Search users and domains"
              className="w-full rounded-xl border dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder-slate-500 border-slate-300 bg-slate-50 py-2 pl-9 pr-3 text-sm text-slate-900 placeholder-slate-400 outline-none focus:border-primary-500 focus:ring-2 focus:ring-primary-500/20"
            />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter by subscription status"
              value={filters.subscription}
              onChange={(e) => {
                setPage(1);
                setFilters((f) => ({ ...f, subscription: e.target.value as AdminSubscriptionFilter }));
              }}
              className="rounded-xl border dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200 border-slate-300 bg-slate-50 px-3 py-2 text-xs font-medium text-slate-700 outline-none focus:border-primary-500"
            >
              <option value="all">All Subscriptions</option>
              <option value="paid">Active Paid</option>
              <option value="free">Free</option>
              <option value="expired">Expired / Inactive Paid</option>
            </select>
            <select
              aria-label="Filter by domain status"
              value={filters.domainStatus}
              onChange={(e) => {
                setPage(1);
                setFilters((f) => ({ ...f, domainStatus: e.target.value as AdminDomainStatusFilter }));
              }}
              className="rounded-xl border dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200 border-slate-300 bg-slate-50 px-3 py-2 text-xs font-medium text-slate-700 outline-none focus:border-primary-500"
            >
              <option value="all">All Domain States</option>
              <option value="has_domains">Has Domains</option>
              <option value="no_domains">No Domains</option>
              <option value="online">Online / Reachable</option>
              <option value="offline">Offline</option>
              <option value="warning">Warning / Restricted</option>
              <option value="pending">Pending</option>
            </select>
            <select
              aria-label="Filter by monitoring status"
              value={filters.monitoringStatus}
              onChange={(e) => {
                setPage(1);
                setFilters((f) => ({ ...f, monitoringStatus: e.target.value as AdminMonitoringStatusFilter }));
              }}
              className="rounded-xl border dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200 border-slate-300 bg-slate-50 px-3 py-2 text-xs font-medium text-slate-700 outline-none focus:border-primary-500"
            >
              <option value="all">All Monitoring States</option>
              <option value="active">Active Monitoring</option>
              <option value="paused">Paused Monitoring</option>
              <option value="open_incidents">Open Incidents</option>
              <option value="ssl_issues">SSL Issues</option>
            </select>
            <select
              aria-label="Sort users"
              value={sortMode}
              onChange={(e) => setSortMode(e.target.value as AdminUserSortMode)}
              className="rounded-xl border dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200 border-slate-300 bg-slate-50 px-3 py-2 text-xs font-medium text-slate-700 outline-none focus:border-primary-500"
            >
              <option value="paid_first">Sort: Paid First</option>
              <option value="admin_first">Sort: Admins First</option>
              <option value="permission_desc">Sort: Permissions / Limit</option>
              <option value="created_desc">Sort: Created (Newest)</option>
              <option value="verified_desc">Sort: Verified (Newest)</option>
            </select>
            {(searchDraft ||
              filters.subscription !== 'all' ||
              filters.domainStatus !== 'all' ||
              filters.monitoringStatus !== 'all' ||
              sortMode !== 'permission_desc') && (
              <button
                type="button"
                onClick={() => {
                  setSearchDraft('');
                  setFilters(DEFAULT_FILTERS);
                  setSortMode('permission_desc');
                  setPage(1);
                }}
                className="rounded-xl px-2.5 py-2 text-xs font-semibold text-primary-600 hover:bg-primary-500/10 dark:text-primary-400"
              >
                Reset
              </button>
            )}
          </div>
        </div>
        {dataSource === 'rls_fallback' && (
          <p className="text-[11px] dark:text-amber-300/90 text-amber-700">
            Running via RLS-protected fallback queries. Apply migration{' '}
            <code className="font-mono">20261219120000_admin_monitoring_tree_and_audit.sql</code> in Supabase for server-side SQL pagination &amp; automatic access audit logging.
          </p>
        )}
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded-xl border border-error-500/25 bg-error-500/10 px-4 py-3 text-sm text-error-600 dark:text-error-400">
          <AlertCircle className="h-4 w-4 shrink-0" />
          {error}
        </div>
      )}

      {/* Multi-select User Management Bar */}
      {users.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border dark:border-slate-800 dark:bg-slate-900/70 border-slate-200 bg-white px-4 py-2.5 text-xs">
          <label className="flex cursor-pointer items-center gap-2 font-semibold dark:text-slate-200 text-slate-700 select-none">
            <input
              type="checkbox"
              checked={allPageSelected}
              onChange={toggleSelectAllOnPage}
              aria-label="Select all users on page"
              className="h-4 w-4 cursor-pointer rounded border-slate-500 accent-primary-600"
            />
            Select all on page ({users.length})
            {selectedUserIds.size > 0 && (
              <span className="rounded bg-primary-500/15 px-2 py-0.5 font-semibold text-primary-600 dark:text-primary-400">
                {selectedUserIds.size} selected
              </span>
            )}
          </label>
          <div className="flex flex-wrap items-center gap-2">
            {selectedUserIds.size > 0 && (
              <button
                type="button"
                onClick={() => setSelectedUserIds(new Set())}
                className="rounded-lg border dark:border-slate-700 dark:text-slate-300 border-slate-300 px-2.5 py-1.5 font-semibold text-slate-600 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Clear
              </button>
            )}
            <button
              type="button"
              disabled={selectedUserIds.size === 0}
              onClick={openBulkPermissionsModal}
              className="inline-flex items-center gap-1.5 rounded-lg bg-primary-600 px-3 py-1.5 font-semibold text-white transition-colors hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-45"
            >
              <Shield className="h-3.5 w-3.5" />
              Manage Permissions{selectedUserIds.size > 0 ? ` (${selectedUserIds.size})` : ''}
            </button>
          </div>
        </div>
      )}

      {/* Hierarchical Tree View */}
      <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white p-4 sm:p-5">
        {/* Root Node: DomainPulses */}
        <button
          type="button"
          onClick={() => setRootExpanded((v) => !v)}
          className="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-sm font-bold dark:text-white text-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800/70"
        >
          {rootExpanded ? <ChevronDown className="h-4 w-4 text-slate-400" /> : <ChevronRight className="h-4 w-4 text-slate-400" />}
          <Radar className="h-4 w-4 text-primary-500" />
          <span>DomainPulses</span>
          <span className="ml-2 rounded bg-primary-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-primary-600 dark:text-primary-400">
            Admin Root
          </span>
        </button>

        {rootExpanded && (
          <div className="ml-3 mt-1 border-l dark:border-slate-800 border-slate-200 pl-3 sm:ml-5 sm:pl-4">
            {/* Users Node */}
            <button
              type="button"
              onClick={() => setUsersGroupExpanded((v) => !v)}
              className="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-sm font-semibold dark:text-slate-200 text-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800/70"
            >
              {usersGroupExpanded ? <ChevronDown className="h-4 w-4 text-slate-400" /> : <ChevronRight className="h-4 w-4 text-slate-400" />}
              <Users className="h-4 w-4 text-primary-500" />
              <span>Users</span>
              <span className="rounded bg-slate-500/15 px-1.5 py-0.5 text-[11px] font-mono font-semibold dark:text-slate-300 text-slate-600">
                {totalCount}
              </span>
            </button>

            {usersGroupExpanded && (
              <div className="ml-3 mt-1 space-y-2 border-l dark:border-slate-800 border-slate-200 pl-3 sm:ml-5 sm:pl-4">
                {loading ? (
                  <div className="flex items-center gap-2 py-8 text-xs dark:text-slate-400 text-slate-500">
                    <Loader2 className="h-4 w-4 animate-spin text-primary-500" />
                    Loading users...
                  </div>
                ) : users.length === 0 ? (
                  <div className="rounded-xl border border-dashed dark:border-slate-800 border-slate-300 py-8 text-center text-xs dark:text-slate-400 text-slate-500">
                    No users match the current search and filter criteria.
                  </div>
                ) : (
                  sortedUsers.map((u) => {
                    const isExpanded = expandedUserIds.has(u.id);
                    const accountSecOpen = expandedUserSections.has(`${u.id}:account`);
                    const subSecOpen = expandedUserSections.has(`${u.id}:subscription`);
                    const domainsSecOpen = expandedUserSections.has(`${u.id}:domains`);
                    const domEntry = userDomainsCache[u.id];
                    const subState = getEffectiveMembershipState(u);
                    const subLabel = getMembershipBadgeLabel(u);
                    const isPaid = u.is_active_paid;
                    const sslIssues = u.ssl_expiring_count + u.ssl_expired_count + u.ssl_missing_or_failed_count;
                    const isSelected = selectedUserIds.has(u.id);

                    return (
                      <div
                        key={u.id}
                        className={`rounded-xl border transition-colors ${
                          isSelected
                            ? 'border-primary-500/60 bg-primary-500/5 ring-1 ring-primary-500/25'
                            : 'dark:border-slate-800/80 dark:bg-slate-950/30 border-slate-200 bg-slate-50/50'
                        }`}
                      >
                        {/* User Account Row */}
                        <div className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-2">
                          <div className="flex min-w-0 flex-1 items-center gap-2">
                            <input
                              type="checkbox"
                              checked={isSelected}
                              onChange={() => toggleSelectUser(u.id)}
                              aria-label={`Select user ${u.email}`}
                              className="h-4 w-4 shrink-0 cursor-pointer rounded border-slate-500 accent-primary-600"
                            />
                            <button
                              type="button"
                              onClick={() => toggleUser(u.id)}
                              aria-label={`${isExpanded ? 'Collapse' : 'Expand'} ${u.email}`}
                              className="flex h-6 w-6 shrink-0 items-center justify-center rounded hover:bg-slate-200 dark:hover:bg-slate-800"
                            >
                              {isExpanded ? <ChevronDown className="h-4 w-4 text-slate-400" /> : <ChevronRight className="h-4 w-4 text-slate-400" />}
                            </button>
                            <div
                              className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg ${
                                isPaid
                                  ? 'border border-emerald-500/45 bg-emerald-100 text-emerald-700 dark:bg-emerald-950/70 dark:text-emerald-300'
                                  : 'bg-primary-500/10 text-primary-500'
                              }`}
                            >
                              {isPaid ? <Crown className="h-3.5 w-3.5" /> : <UserIcon className="h-3.5 w-3.5" />}
                            </div>
                            <button
                              type="button"
                              onClick={() => onOpenUser(u.id)}
                              className="group min-w-0 text-left"
                            >
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="truncate text-sm font-semibold dark:text-white text-slate-900 group-hover:text-primary-600 dark:group-hover:text-primary-400 group-hover:underline">
                                  {u.full_name || u.email}
                                </span>
                                <span
                                  className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
                                    isPaid
                                      ? 'border border-emerald-500/40 bg-emerald-100 text-emerald-800 dark:bg-emerald-900/50 dark:text-emerald-200'
                                      : subState === 'EXPIRED'
                                      ? 'bg-error-500/15 text-error-600 dark:text-error-400'
                                      : 'bg-slate-500/15 text-slate-600 dark:text-slate-300'
                                  }`}
                                >
                                  {subLabel}
                                </span>
                                {u.role === 'admin' && (
                                  <span className="rounded border border-gold-500/45 bg-gold-100 px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase tracking-wider text-gold-800 dark:bg-gold-900/50 dark:text-gold-200">
                                    admin
                                  </span>
                                )}
                                {!u.email_verified && (
                                  <span className="rounded bg-warning-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-warning-700 dark:text-warning-300">
                                    Unverified
                                  </span>
                                )}
                              </div>
                              <p className="truncate font-mono text-[11px] dark:text-slate-400 text-slate-500">
                                {u.email} · {u.id.slice(0, 8)}…
                              </p>
                              <p className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10px] dark:text-slate-400 text-slate-500">
                                <span>Created: {formatTimestampShort(u.created_at, timeZone)}</span>
                                <span>·</span>
                                <span className={u.email_verified ? 'text-accent-600 dark:text-accent-400' : 'text-warning-700 dark:text-warning-300'}>
                                  {u.email_verified
                                    ? u.email_verified_at
                                      ? `Verified: ${formatTimestampShort(u.email_verified_at, timeZone)}`
                                      : 'Verified'
                                    : 'Unverified'}
                                </span>
                              </p>
                            </button>
                          </div>

                          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                            <span className="rounded-md bg-slate-500/10 px-2 py-0.5 font-semibold dark:text-slate-300 text-slate-700">
                              {u.total_domains} domain{u.total_domains === 1 ? '' : 's'}
                            </span>
                            {u.online_domains > 0 && (
                              <span className="inline-flex items-center gap-1 rounded-md bg-accent-500/15 px-1.5 py-0.5 font-semibold text-accent-700 dark:text-accent-400">
                                {u.online_domains === u.total_domains && (
                                  <CheckCircle2 className="h-3 w-3 shrink-0" />
                                )}
                                {u.online_domains} online
                              </span>
                            )}
                            {u.offline_domains > 0 && (
                              <span className="rounded-md bg-error-500/15 px-1.5 py-0.5 font-semibold text-error-600 dark:text-error-400">
                                {u.offline_domains} offline
                              </span>
                            )}
                            {u.warning_domains > 0 && (
                              <span className="rounded-md bg-warning-500/15 px-1.5 py-0.5 font-semibold text-warning-700 dark:text-warning-300">
                                {u.warning_domains} warn
                              </span>
                            )}
                            {u.open_incidents_count > 0 && (
                              <span className="rounded-md bg-error-500/15 px-1.5 py-0.5 font-semibold text-error-600 dark:text-error-400">
                                {u.open_incidents_count} open inc
                              </span>
                            )}
                            {sslIssues > 0 && (
                              <span className="rounded-md bg-amber-500/15 px-1.5 py-0.5 font-semibold text-amber-700 dark:text-amber-300">
                                {sslIssues} SSL issue{sslIssues === 1 ? '' : 's'}
                              </span>
                            )}
                            <button
                              type="button"
                              onClick={() => setPermissionTargets([u])}
                              className="inline-flex items-center gap-1 rounded-lg border border-primary-500/30 bg-primary-500/10 px-2 py-1 text-[11px] font-semibold text-primary-600 hover:bg-primary-500/20 dark:text-primary-400"
                              title={`Grant or revoke permissions for ${u.email}`}
                            >
                              <Shield className="h-3 w-3" /> Permissions
                            </button>
                            <button
                              type="button"
                              onClick={() => onOpenUser(u.id)}
                              className="inline-flex items-center gap-0.5 rounded-lg border dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white px-2 py-1 text-[11px] font-semibold text-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                            >
                              Details <ArrowUpRight className="h-3 w-3" />
                            </button>
                          </div>
                        </div>

                        {/* Expanded User Child Nodes */}
                        {isExpanded && (
                          <div className="ml-5 space-y-1.5 border-l dark:border-slate-800 border-slate-200 pb-3 pl-3 pr-3 sm:ml-7 sm:pl-4">
                            {/* Account information node */}
                            <div>
                              <button
                                type="button"
                                onClick={() => toggleSection(`${u.id}:account`, u.id, false)}
                                className="flex w-full items-center gap-2 rounded-lg px-2 py-1 text-left text-xs font-semibold dark:text-slate-300 text-slate-700 hover:bg-slate-200/60 dark:hover:bg-slate-800/60"
                              >
                                {accountSecOpen ? <ChevronDown className="h-3.5 w-3.5 text-slate-400" /> : <ChevronRight className="h-3.5 w-3.5 text-slate-400" />}
                                <UserIcon className="h-3.5 w-3.5 text-slate-400" />
                                <span>Account information</span>
                              </button>
                              {accountSecOpen && (
                                <div className="ml-7 mt-1 grid gap-x-6 gap-y-1 rounded-lg border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-3 text-xs sm:grid-cols-2">
                                  <div><span className="dark:text-slate-500 text-slate-500">Email:</span> <span className="font-mono dark:text-slate-200 text-slate-800">{u.email}</span></div>
                                  <div><span className="dark:text-slate-500 text-slate-500">Account ID:</span> <span className="font-mono dark:text-slate-200 text-slate-800 break-all">{u.id}</span></div>
                                  <div><span className="dark:text-slate-500 text-slate-500">Created:</span> <span className="dark:text-slate-200 text-slate-800">{formatTimestampShort(u.created_at, timeZone)}</span></div>
                                  <div><span className="dark:text-slate-500 text-slate-500">Email Verified:</span> <span className="dark:text-slate-200 text-slate-800">{u.email_verified ? 'Verified' : u.verification_status || 'Pending'}</span></div>
                                  <div><span className="dark:text-slate-500 text-slate-500">Verified At:</span> <span className="dark:text-slate-200 text-slate-800">{u.email_verified_at ? formatTimestampShort(u.email_verified_at, timeZone) : '—'}</span></div>
                                  <div><span className="dark:text-slate-500 text-slate-500">Org Verification:</span> <span className="dark:text-slate-200 text-slate-800">{u.org_domain_verified ? `Verified (${u.org_domain})` : u.org_verification_status || 'Unverified'}</span></div>
                                  <div><span className="dark:text-slate-500 text-slate-500">Last Check Activity:</span> <span className="dark:text-slate-200 text-slate-800">{u.last_checked_at ? formatRelativeTime(u.last_checked_at) : 'Never'}</span></div>
                                </div>
                              )}
                            </div>

                            {/* Subscription information node */}
                            <div>
                              <button
                                type="button"
                                onClick={() => toggleSection(`${u.id}:subscription`, u.id, false)}
                                className="flex w-full items-center gap-2 rounded-lg px-2 py-1 text-left text-xs font-semibold dark:text-slate-300 text-slate-700 hover:bg-slate-200/60 dark:hover:bg-slate-800/60"
                              >
                                {subSecOpen ? <ChevronDown className="h-3.5 w-3.5 text-slate-400" /> : <ChevronRight className="h-3.5 w-3.5 text-slate-400" />}
                                <CreditCard className={`h-3.5 w-3.5 ${isPaid ? 'text-gold-600 dark:text-gold-400' : 'text-slate-400'}`} />
                                <span>Subscription information</span>
                                <span
                                  className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
                                    isPaid
                                      ? 'bg-gold-100 text-gold-800 dark:bg-gold-900/50 dark:text-gold-200'
                                      : subState === 'EXPIRED'
                                      ? 'bg-error-500/15 text-error-600 dark:text-error-400'
                                      : 'bg-slate-500/15 text-slate-600 dark:text-slate-300'
                                  }`}
                                >
                                  {subLabel}
                                </span>
                              </button>
                              {subSecOpen && (
                                <div className="ml-7 mt-1 grid gap-x-6 gap-y-1 rounded-lg border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-3 text-xs sm:grid-cols-2">
                                  <div><span className="dark:text-slate-500 text-slate-500">Plan Status:</span> <span className="font-semibold dark:text-slate-200 text-slate-800">{u.membership_status}</span></div>
                                  <div><span className="dark:text-slate-500 text-slate-500">Confirmed Active Paid:</span> <span className="font-semibold dark:text-slate-200 text-slate-800">{isPaid ? 'Yes (Verified)' : 'No'}</span></div>
                                  <div><span className="dark:text-slate-500 text-slate-500">Verified / Activated:</span> <span className="dark:text-slate-200 text-slate-800">{u.verified_at ? formatTimestampShort(u.verified_at, timeZone) : '—'}</span></div>
                                  <div><span className="dark:text-slate-500 text-slate-500">Renewal / Expiry:</span> <span className="dark:text-slate-200 text-slate-800">{u.paid_until ? formatTimestampShort(u.paid_until, timeZone) : '—'}</span></div>
                                </div>
                              )}
                            </div>

                            {/* Monitored domains node */}
                            <div>
                              <button
                                type="button"
                                onClick={() => toggleSection(`${u.id}:domains`, u.id, true)}
                                className="flex w-full items-center gap-2 rounded-lg px-2 py-1 text-left text-xs font-semibold dark:text-slate-300 text-slate-700 hover:bg-slate-200/60 dark:hover:bg-slate-800/60"
                              >
                                {domainsSecOpen ? <ChevronDown className="h-3.5 w-3.5 text-slate-400" /> : <ChevronRight className="h-3.5 w-3.5 text-slate-400" />}
                                <Globe className="h-3.5 w-3.5 text-primary-500" />
                                <span>Monitored domains</span>
                                <span
                                  className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                                    domEntry && !domEntry.loading && domEntry.totalCount === u.total_domains && u.total_domains > 0
                                      ? 'bg-accent-500/15 text-accent-700 dark:text-accent-400'
                                      : 'bg-slate-500/15 dark:text-slate-300 text-slate-600'
                                  }`}
                                >
                                  {domEntry && !domEntry.loading
                                    ? domEntry.totalCount !== u.total_domains
                                      ? `${domEntry.totalCount} of ${u.total_domains}`
                                      : domEntry.totalCount
                                    : u.total_domains}
                                </span>
                              </button>

                              {domainsSecOpen && (
                                <div className="ml-4 mt-1 space-y-1.5 border-l dark:border-slate-800 border-slate-200 pl-3 sm:ml-6">
                                  {!domEntry || domEntry.loading ? (
                                    <div className="flex items-center gap-2 py-2 text-xs dark:text-slate-400 text-slate-500">
                                      <Loader2 className="h-3.5 w-3.5 animate-spin text-primary-500" />
                                      Loading monitored domains...
                                    </div>
                                  ) : domEntry.error ? (
                                    <div className="flex items-center justify-between gap-2 rounded-lg border border-error-500/25 bg-error-500/10 px-3 py-2 text-xs text-error-600 dark:text-error-400">
                                      <span>{domEntry.error}</span>
                                      <button type="button" onClick={() => void loadDomainsForUser(u.id, 1)} className="font-semibold underline">
                                        Retry
                                      </button>
                                    </div>
                                  ) : domEntry.domains.length === 0 ? (
                                    <div className="flex flex-wrap items-center gap-2 py-1.5 text-xs dark:text-slate-400 text-slate-500">
                                      <span>
                                        {u.total_domains > 0
                                          ? 'No monitored domains match the current filter for this user.'
                                          : 'No monitored domains registered for this user yet.'}
                                      </span>
                                      {u.total_domains > 0 && (
                                        <button
                                          type="button"
                                          onClick={() => void loadDomainsForUser(u.id, 1, '')}
                                          className="rounded-md bg-accent-500/15 px-2 py-0.5 font-semibold text-accent-700 hover:bg-accent-500/25 dark:text-accent-400"
                                        >
                                          Show all {u.total_domains} domain{u.total_domains === 1 ? '' : 's'}
                                        </button>
                                      )}
                                    </div>
                                  ) : (
                                    <>
                                      {domEntry.domains.map((d) => {
                                        const domExpanded = expandedDomainIds.has(d.id);
                                        const mon = deriveDomainMonitorPresentation(d);
                                        const detailEntry = domainDetailsCache[d.id];
                                        return (
                                          <div key={d.id} className="rounded-lg border dark:border-slate-800 dark:bg-slate-900/70 border-slate-200 bg-white">
                                            <div className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-2">
                                              <div className="flex min-w-0 flex-1 items-center gap-2">
                                                <button
                                                  type="button"
                                                  onClick={() => toggleDomain(u.id, d.id)}
                                                  aria-label={`${domExpanded ? 'Collapse' : 'Expand'} domain ${d.name}`}
                                                  className="flex h-5 w-5 shrink-0 items-center justify-center rounded hover:bg-slate-100 dark:hover:bg-slate-800"
                                                >
                                                  {domExpanded ? <ChevronDown className="h-3.5 w-3.5 text-slate-400" /> : <ChevronRight className="h-3.5 w-3.5 text-slate-400" />}
                                                </button>
                                                <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${mon.dot}`} />
                                                <button
                                                  type="button"
                                                  onClick={() => onOpenDomain(u.id, d.id)}
                                                  className="truncate text-xs font-semibold dark:text-white text-slate-900 hover:text-primary-600 dark:hover:text-primary-400 hover:underline"
                                                >
                                                  {d.name}
                                                </button>
                                                {!d.enabled && (
                                                  <span className="inline-flex items-center gap-0.5 rounded bg-slate-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-slate-500 dark:text-slate-400">
                                                    <PauseCircle className="h-2.5 w-2.5" /> Paused
                                                  </span>
                                                )}
                                              </div>
                                              <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
                                                <span className={`rounded px-1.5 py-0.5 font-semibold ${mon.bg} ${mon.text}`}>
                                                  {mon.networkStatus}
                                                </span>
                                                {d.last_status_code !== null && (
                                                  <span className="rounded bg-slate-500/10 px-1.5 py-0.5 font-mono font-semibold dark:text-slate-300 text-slate-700">
                                                    HTTP {d.last_status_code}
                                                  </span>
                                                )}
                                                {d.open_incidents_count > 0 && (
                                                  <span className="rounded bg-error-500/15 px-1.5 py-0.5 font-semibold text-error-600 dark:text-error-400">
                                                    {d.open_incidents_count} open incident{d.open_incidents_count === 1 ? '' : 's'}
                                                  </span>
                                                )}
                                                <button
                                                  type="button"
                                                  onClick={() => onOpenDomain(u.id, d.id)}
                                                  className="inline-flex items-center gap-0.5 rounded border dark:border-slate-700 border-slate-300 px-1.5 py-0.5 font-semibold dark:text-slate-300 text-slate-600 hover:bg-slate-100 dark:hover:bg-slate-800"
                                                >
                                                  Inspect <ArrowUpRight className="h-2.5 w-2.5" />
                                                </button>
                                              </div>
                                            </div>

                                            {/* 12 Domain Child Nodes */}
                                            {domExpanded && (
                                              <DomainTreeLeafNodes
                                                domain={d}
                                                detailEntry={detailEntry}
                                                onOpenFull={() => onOpenDomain(u.id, d.id)}
                                                onRetry={() => void loadDetailsForDomain(u.id, d.id)}
                                              />
                                            )}
                                          </div>
                                        );
                                      })}

                                      {/* Per-user domain pagination */}
                                      {domEntry.totalCount > domEntry.pageSize && (
                                        <div className="flex items-center justify-between gap-2 pt-1 text-[11px] dark:text-slate-400 text-slate-500">
                                          <span>
                                            Domains page {domEntry.page} of {Math.ceil(domEntry.totalCount / domEntry.pageSize)} ({domEntry.totalCount} total)
                                          </span>
                                          <div className="flex gap-1.5">
                                            <button
                                              type="button"
                                              disabled={domEntry.page <= 1}
                                              onClick={() => void loadDomainsForUser(u.id, domEntry.page - 1)}
                                              className="rounded border dark:border-slate-700 border-slate-300 px-2 py-0.5 disabled:opacity-40"
                                            >
                                              Prev
                                            </button>
                                            <button
                                              type="button"
                                              disabled={domEntry.page * domEntry.pageSize >= domEntry.totalCount}
                                              onClick={() => void loadDomainsForUser(u.id, domEntry.page + 1)}
                                              className="rounded border dark:border-slate-700 border-slate-300 px-2 py-0.5 disabled:opacity-40"
                                            >
                                              Next
                                            </button>
                                          </div>
                                        </div>
                                      )}
                                    </>
                                  )}
                                </div>
                              )}
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            )}
          </div>
        )}

        {/* Users Pagination */}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t dark:border-slate-800 border-slate-200 pt-3 text-xs dark:text-slate-400 text-slate-500">
          <div className="flex items-center gap-2">
            <span>
              Page <strong className="dark:text-white text-slate-900">{page}</strong> of{' '}
              <strong className="dark:text-white text-slate-900">{totalPages}</strong> ({totalCount} user{totalCount === 1 ? '' : 's'})
            </span>
            <select
              aria-label="Users per page"
              value={pageSize}
              onChange={(e) => {
                setPage(1);
                setPageSize(Number(e.target.value));
              }}
              className="rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200 border-slate-300 bg-white px-2 py-1 text-xs"
            >
              <option value={10}>10 / page</option>
              <option value={20}>20 / page</option>
              <option value={50}>50 / page</option>
            </select>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={page <= 1 || loading}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="rounded-lg border dark:border-slate-700 dark:bg-slate-900 border-slate-300 bg-white px-3 py-1 font-semibold dark:text-slate-200 text-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-40"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={page >= totalPages || loading}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="rounded-lg border dark:border-slate-700 dark:bg-slate-900 border-slate-300 bg-white px-3 py-1 font-semibold dark:text-slate-200 text-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>
      </div>

      {permissionTargets && (
        <AdminPermissionsModal
          users={permissionTargets}
          onClose={() => setPermissionTargets(null)}
          onApplied={async () => {
            await loadUsers();
          }}
        />
      )}
    </div>
  );
}

function DomainTreeLeafNodes({
  domain,
  detailEntry,
  onOpenFull,
  onRetry,
}: {
  domain: AdminUserDomainSummary;
  detailEntry: DomainDetailCacheEntry | undefined;
  onOpenFull: () => void;
  onRetry: () => void;
}) {
  const { timeZone } = useApp();
  const mon = deriveDomainMonitorPresentation(domain);
  const details = detailEntry?.data;
  const totalChecks = details?.checks.length ?? 0;
  const onlineChecks = details
    ? details.checks.filter(
        (c) =>
          c.transport_availability === 'REACHABLE' ||
          c.network_status === 'ONLINE' ||
          (c.status_code !== null && c.status_code >= 200 && c.status_code < 600) ||
          c.status === 'up',
      ).length
    : 0;
  const uptimeText =
    details && totalChecks > 0
      ? `${Math.round((onlineChecks / totalChecks) * 100)}% (${totalChecks} checks)`
      : detailEntry?.loading
      ? 'Loading...'
      : 'No checks yet';

  const sslText =
    domain.ssl_bucket === 'active'
      ? 'Active'
      : domain.ssl_bucket === 'expiring'
      ? 'Expiring soon'
      : domain.ssl_bucket === 'expired'
      ? 'Expired'
      : domain.ssl_bucket === 'failed'
      ? 'Check failed'
      : domain.ssl_bucket === 'missing'
      ? 'Not issued'
      : 'Pending';

  const shotCount =
    (domain.recovery_screenshot_path ? 1 : 0) +
    (domain.outage_screenshot_path ? 1 : 0) +
    (!domain.recovery_screenshot_path && !domain.outage_screenshot_path && domain.latest_screenshot_path ? 1 : 0);

  const items: Array<{ icon: React.ReactNode; label: string; value: string }> = [
    {
      icon: mon.networkStatus === 'OFFLINE' ? <WifiOff className="h-3.5 w-3.5 text-error-500" /> : <Wifi className="h-3.5 w-3.5 text-accent-500" />,
      label: 'Network monitoring status',
      value: `${mon.networkStatus} (${mon.transportAvailability})`,
    },
    {
      icon: <Server className="h-3.5 w-3.5 text-primary-500" />,
      label: 'HTTP monitoring status',
      value: `${mon.httpStatusLabel}${domain.last_status_code !== null ? ` · HTTP ${domain.last_status_code}` : ''} · ${formatResponseTime(domain.last_response_time_ms)}`,
    },
    {
      icon:
        domain.ssl_bucket === 'expired' || domain.ssl_bucket === 'failed' ? (
          <ShieldOff className="h-3.5 w-3.5 text-error-500" />
        ) : domain.ssl_bucket === 'expiring' ? (
          <ShieldAlert className="h-3.5 w-3.5 text-warning-500" />
        ) : (
          <ShieldCheck className="h-3.5 w-3.5 text-accent-500" />
        ),
      label: 'SSL certificate status',
      value: `${sslText}${domain.ssl_expires_at ? ` · exp ${formatTimestampShort(domain.ssl_expires_at, timeZone)}` : ''}`,
    },
    {
      icon: mon.networkStatus === 'OFFLINE'
        ? <WifiOff className="h-3.5 w-3.5 text-error-500" />
        : <CheckCircle2 className="h-3.5 w-3.5 text-accent-500" />,
      label: 'Website availability',
      value: `${domain.enabled ? 'Monitoring active' : 'Paused'}${domain.is_parked ? ' · Parked' : ''}${domain.reputation_badge ? ` · ${domain.reputation_badge}` : ''}`,
    },
    {
      icon: <Activity className="h-3.5 w-3.5 text-accent-500" />,
      label: 'Uptime information',
      value: uptimeText,
    },
    {
      icon: <History className="h-3.5 w-3.5 text-slate-400" />,
      label: 'Downtime and recovery history',
      value: details
        ? `${details.transitions.length} transition${details.transitions.length === 1 ? '' : 's'}${domain.downtime_started_at ? ' · Ongoing downtime' : ''}`
        : detailEntry?.loading
        ? 'Loading...'
        : 'Expand to inspect',
    },
    {
      icon: <AlertTriangle className="h-3.5 w-3.5 text-warning-500" />,
      label: 'Incident history',
      value: `${domain.total_incidents_count} total · ${domain.open_incidents_count} open`,
    },
    {
      icon: <Camera className="h-3.5 w-3.5 text-primary-500" />,
      label: 'Screenshot evidence',
      value: shotCount > 0 ? `${shotCount} stored screenshot${shotCount === 1 ? '' : 's'}` : 'None stored',
    },
    {
      icon: <Mail className="h-3.5 w-3.5 text-primary-500" />,
      label: 'Email alert history',
      value: `${domain.email_alerts_count} total · ${domain.failed_alerts_count} failed`,
    },
    {
      icon: <FileSearch className="h-3.5 w-3.5 text-primary-500" />,
      label: 'Domain intelligence information',
      value: domain.intel_updated_at
        ? `Updated ${formatTimestampShort(domain.intel_updated_at, timeZone)}`
        : 'Not cached yet',
    },
    {
      icon: <Clock className="h-3.5 w-3.5 text-slate-400" />,
      label: 'Last monitoring check',
      value: domain.last_checked_at
        ? `${formatRelativeTime(domain.last_checked_at)} (${formatTimestampShort(domain.last_checked_at, timeZone)})`
        : 'Never checked',
    },
    {
      icon: <SlidersHorizontal className="h-3.5 w-3.5 text-slate-400" />,
      label: 'Monitoring configuration',
      value: `Interval ${domain.check_interval_seconds}s · Threshold ${domain.failure_threshold ?? 2}${domain.alert_email ? ' · Custom alert email' : ''}`,
    },
  ];

  return (
    <div className="ml-5 border-l dark:border-slate-800 border-slate-200 px-3 pb-3 pt-1 sm:ml-7">
      {detailEntry?.error && (
        <div className="mb-2 flex items-center justify-between rounded-lg border border-error-500/25 bg-error-500/10 px-2.5 py-1.5 text-[11px] text-error-600 dark:text-error-400">
          <span>{detailEntry.error}</span>
          <button type="button" onClick={onRetry} className="font-semibold underline">
            Retry
          </button>
        </div>
      )}
      <ul className="space-y-1 text-xs">
        {items.map((item) => (
          <li
            key={item.label}
            className="flex flex-wrap items-center justify-between gap-2 rounded-md px-2 py-1 hover:bg-slate-100 dark:hover:bg-slate-800/50"
          >
            <span className="flex items-center gap-2 font-medium dark:text-slate-300 text-slate-700">
              {item.icon}
              {item.label}
            </span>
            <span className="font-mono text-[11px] dark:text-slate-400 text-slate-600">{item.value}</span>
          </li>
        ))}
      </ul>
      <div className="mt-2.5 flex justify-end">
        <button
          type="button"
          onClick={onOpenFull}
          className="inline-flex items-center gap-1 rounded-lg bg-primary-600 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-primary-700"
        >
          Open Full Domain Monitoring Details
          <ArrowUpRight className="h-3 w-3" />
        </button>
      </div>
    </div>
  );
}

function SummaryTile({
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
  tone?: 'primary' | 'gold' | 'accent' | 'error' | 'warning';
  onClick?: () => void;
}) {
  const activeStyle =
    tone === 'gold'
      ? 'border-gold-500/60 bg-gold-500/10 ring-2 ring-gold-500/20 dark:border-gold-400/60'
      : tone === 'accent'
      ? 'border-accent-500/60 bg-accent-500/10 ring-2 ring-accent-500/20 dark:border-accent-400/60'
      : tone === 'error'
      ? 'border-error-500/60 bg-error-500/10 ring-2 ring-error-500/20 dark:border-error-400/60'
      : tone === 'warning'
      ? 'border-warning-500/60 bg-warning-500/10 ring-2 ring-warning-500/20 dark:border-warning-400/60'
      : 'border-primary-500/60 bg-primary-500/10 ring-2 ring-primary-500/20 dark:border-primary-400/60';

  const activeText =
    tone === 'gold'
      ? 'text-gold-700 dark:text-gold-300'
      : tone === 'accent'
      ? 'text-accent-700 dark:text-accent-400'
      : tone === 'error'
      ? 'text-error-600 dark:text-error-400'
      : tone === 'warning'
      ? 'text-warning-700 dark:text-warning-400'
      : 'text-primary-600 dark:text-primary-400';

  const baseClass = `w-full rounded-xl border p-3.5 text-left transition-all ${
    active
      ? activeStyle
      : 'dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white hover:border-slate-300 dark:hover:border-slate-700'
  }`;

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        aria-pressed={active}
        className={`${baseClass} cursor-pointer hover:-translate-y-0.5`}
      >
        <div className="flex items-center justify-between gap-1 text-[11px] font-medium dark:text-slate-400 text-slate-500">
          <span className="truncate">{label}</span>
          {icon}
        </div>
        <div className="mt-1 flex items-baseline justify-between gap-1">
          <span className="text-xl font-bold tabular-nums dark:text-white text-slate-900">{value}</span>
          {active && (
            <span className={`text-[9px] font-bold uppercase tracking-wide ${activeText}`}>
              Filter
            </span>
          )}
        </div>
      </button>
    );
  }

  return (
    <div className={baseClass}>
      <div className="flex items-center justify-between text-[11px] font-medium dark:text-slate-400 text-slate-500">
        <span>{label}</span>
        {icon}
      </div>
      <div className="mt-1 text-xl font-bold tabular-nums dark:text-white text-slate-900">{value}</div>
    </div>
  );
}
