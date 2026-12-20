import {
  supabase,
  type Check,
  type Domain,
  type DomainIntel,
  type DomainStatusTransition,
  type EmailAlert,
  type IncidentEvent,
  type MonitoringIncident,
  type Profile,
} from '@/lib/supabase';
import { getIncidentScreenshotSignedUrl } from '@/lib/api';
import { getEffectiveDomainLimit } from '@/lib/domainLimit';
import { isActivePaidProfile } from '@/lib/membership';
import { isConfirmedOffline, isTransportReachable } from '@/lib/domainStatus';

export type AdminSubscriptionFilter = 'all' | 'paid' | 'free' | 'expired';
export type AdminDomainStatusFilter =
  | 'all'
  | 'has_domains'
  | 'no_domains'
  | 'online'
  | 'offline'
  | 'warning'
  | 'pending';
export type AdminMonitoringStatusFilter =
  | 'all'
  | 'active'
  | 'paused'
  | 'open_incidents'
  | 'ssl_issues';

export interface AdminTreeFilters {
  search: string;
  subscription: AdminSubscriptionFilter;
  domainStatus: AdminDomainStatusFilter;
  monitoringStatus: AdminMonitoringStatusFilter;
}

export interface AdminUserProfileSummary extends Profile {
  is_active_paid: boolean;
}

export interface AdminUserMonitoringSummary extends AdminUserProfileSummary {
  total_domains: number;
  online_domains: number;
  offline_domains: number;
  warning_domains: number;
  pending_domains: number;
  paused_domains: number;
  active_monitoring_domains: number;
  ssl_active_count: number;
  ssl_expiring_count: number;
  ssl_expired_count: number;
  ssl_missing_or_failed_count: number;
  open_incidents_count: number;
  total_incidents_count: number;
  last_checked_at: string | null;
}

export interface AdminUsersTreeResponse {
  page: number;
  page_size: number;
  total_count: number;
  source: 'rpc' | 'rls_fallback';
  summary: {
    total_users: number;
    paid_users: number;
    total_domains: number;
    online_domains: number;
    offline_domains: number;
    open_incidents: number;
  };
  users: AdminUserMonitoringSummary[];
}

export interface AdminUserDomainSummary extends Domain {
  custom_header_keys?: string[];
  ssl_info?: DomainIntel['ssl_info'];
  parked_check?: DomainIntel['parked_check'];
  intel_updated_at?: string | null;
  ssl_bucket?: 'active' | 'expiring' | 'expired' | 'missing' | 'failed' | 'pending';
  total_incidents_count: number;
  open_incidents_count: number;
  email_alerts_count: number;
  failed_alerts_count: number;
}

export interface AdminUserDomainsResponse {
  page: number;
  page_size: number;
  total_count: number;
  source: 'rpc' | 'rls_fallback';
  domains: AdminUserDomainSummary[];
}

export interface OrgDomainVerificationRecord {
  id: string;
  domain: string;
  status: string;
  verified_at: string | null;
  last_checked_at: string | null;
  last_error: string | null;
  expires_at: string;
  created_at: string;
  updated_at: string;
}

export interface AdminUserOverviewStats {
  total_domains: number;
  online_domains: number;
  offline_domains: number;
  warning_domains: number;
  pending_domains: number;
  paused_domains: number;
  http_2xx: number;
  http_3xx: number;
  http_4xx: number;
  http_5xx: number;
  ssl_active: number;
  ssl_expiring: number;
  ssl_expired: number;
  ssl_missing_or_failed: number;
  latest_checked_at: string | null;
  total_incidents: number;
  open_incidents: number;
  email_alerts_total: number;
  email_alerts_delivered: number;
  email_alerts_failed: number;
}

export interface AdminUserOverviewResponse {
  source: 'rpc' | 'rls_fallback';
  profile: AdminUserProfileSummary;
  org_verifications: OrgDomainVerificationRecord[];
  stats: AdminUserOverviewStats;
  recent_incidents: MonitoringIncident[];
  recent_alerts: EmailAlert[];
}

export interface AdminDomainDetailData {
  domain: Domain;
  customHeaderKeys: string[];
  checks: Check[];
  intel: DomainIntel | null;
  incidents: MonitoringIncident[];
  transitions: DomainStatusTransition[];
  events: IncidentEvent[];
  emailAlerts: EmailAlert[];
  screenshots: {
    latestUrl: string | null;
    outageUrl: string | null;
    recoveryUrl: string | null;
  };
}

function isMissingRpcError(err: unknown): boolean {
  const e = err as { code?: unknown; message?: unknown; status?: unknown } | null;
  const code = typeof e?.code === 'string' ? e.code : '';
  const msg = typeof e?.message === 'string' ? e.message.toLowerCase() : '';
  if (code === '42501' || msg.includes('not authorized') || msg.includes('permission denied')) {
    return false;
  }
  return (
    code === '42883' ||
    code === 'PGRST202' ||
    (msg.includes('could not find the function') && msg.includes('schema cache')) ||
    (msg.includes('function') && msg.includes('does not exist'))
  );
}

function isMissingTableError(err: unknown): boolean {
  const e = err as { code?: unknown; message?: unknown } | null;
  const code = typeof e?.code === 'string' ? e.code : '';
  const msg = typeof e?.message === 'string' ? e.message.toLowerCase() : '';
  return code === '42P01' || code === 'PGRST205' || msg.includes('does not exist');
}

function classifyDomainSslBucket(
  domain: Pick<Domain, 'ssl_expires_at'>,
  sslInfo?: DomainIntel['ssl_info'],
): 'active' | 'expiring' | 'expired' | 'missing' | 'failed' | 'pending' {
  if (sslInfo?.expired || sslInfo?.status === 'EXPIRED') return 'expired';
  if (domain.ssl_expires_at) {
    const expMs = new Date(domain.ssl_expires_at).getTime();
    if (!Number.isNaN(expMs)) {
      if (expMs < Date.now()) return 'expired';
      if (expMs < Date.now() + 14 * 24 * 60 * 60 * 1000) return 'expiring';
      return 'active';
    }
  }
  if (sslInfo?.status === 'ERROR') return 'failed';
  if (sslInfo?.found) return 'active';
  if (sslInfo?.status === 'UNAVAILABLE') return 'missing';
  return 'pending';
}

function isDomainWarning(domain: Domain): boolean {
  const code = domain.last_status_code;
  return (
    (code !== null && code >= 300 && code <= 499) ||
    domain.health_status === 'RESTRICTED' ||
    domain.health_status === 'DEGRADED' ||
    domain.is_parked === true
  );
}

function sanitizeCustomHeaderKeys(headers: Domain['custom_headers']): string[] {
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) return [];
  return Object.keys(headers).sort();
}

const unavailableRpcs = new Set<string>();
const ADMIN_TREE_RPCS = [
  'admin_log_access',
  'admin_list_monitoring_users',
  'admin_list_user_domains',
  'admin_get_user_monitoring_overview',
] as const;

function markMigrationRpcsUnavailable(rpcName: string): void {
  unavailableRpcs.add(rpcName);
  if (
    rpcName === 'admin_list_monitoring_users' ||
    rpcName === 'admin_list_user_domains' ||
    rpcName === 'admin_get_user_monitoring_overview' ||
    rpcName === 'admin_log_access'
  ) {
    for (const fn of ADMIN_TREE_RPCS) unavailableRpcs.add(fn);
  }
}

export async function logAdminAccess(
  action: 'admin_viewed_monitoring_tree' | 'admin_viewed_user_detail' | 'admin_viewed_domain_detail',
  targetUserId?: string | null,
  details?: Record<string, unknown>,
): Promise<void> {
  if (unavailableRpcs.has('admin_log_access')) return;
  try {
    const { error } = await supabase.rpc('admin_log_access', {
      p_action: action,
      p_target_user_id: targetUserId ?? null,
      p_details: details ?? null,
    });
    if (error) {
      if (isMissingRpcError(error)) {
        markMigrationRpcsUnavailable('admin_log_access');
      } else {
        console.warn('Admin access audit log skipped:', error.message);
      }
    }
  } catch {
    // Non-fatal if migration is not applied yet
  }
}

export type AdminUserSortMode =
  | 'paid_first'
  | 'admin_first'
  | 'permission_desc'
  | 'created_desc'
  | 'verified_desc';

export function countGrantedFeaturePermissions(
  u: Partial<Pick<Profile, 'can_bulk_import' | 'can_cve_scan' | 'can_export_reports' | 'can_brand_watch'>>,
): number {
  return (
    (u.can_bulk_import !== false ? 1 : 0) +
    (u.can_cve_scan !== false ? 1 : 0) +
    (u.can_export_reports !== false ? 1 : 0) +
    (u.can_brand_watch !== false ? 1 : 0)
  );
}

export function sortAdminUsers<
  T extends Partial<Profile> & { is_active_paid?: boolean },
>(rows: T[], mode: AdminUserSortMode = 'permission_desc'): T[] {
  return [...rows].sort((a, b) => {
    const aPaid = (typeof a.is_active_paid === 'boolean' ? a.is_active_paid : isActivePaidProfile(a as Profile)) ? 1 : 0;
    const bPaid = (typeof b.is_active_paid === 'boolean' ? b.is_active_paid : isActivePaidProfile(b as Profile)) ? 1 : 0;
    const aAdmin = a.role === 'admin' ? 1 : 0;
    const bAdmin = b.role === 'admin' ? 1 : 0;
    const aCreated = a.created_at ?? '';
    const bCreated = b.created_at ?? '';
    const aEmail = a.email ?? '';
    const bEmail = b.email ?? '';

    if (mode === 'admin_first') {
      if (aAdmin !== bAdmin) return bAdmin - aAdmin;
      if (aPaid !== bPaid) return bPaid - aPaid;
    } else if (mode === 'permission_desc') {
      if (aAdmin !== bAdmin) return bAdmin - aAdmin;
      if (aPaid !== bPaid) return bPaid - aPaid;
      const aLimit = getEffectiveDomainLimit(a);
      const bLimit = getEffectiveDomainLimit(b);
      if (aLimit !== bLimit) return bLimit - aLimit;
      const aPerms = countGrantedFeaturePermissions(a);
      const bPerms = countGrantedFeaturePermissions(b);
      if (aPerms !== bPerms) return bPerms - aPerms;
    } else if (mode === 'verified_desc') {
      const aVer = a.email_verified === true ? 1 : 0;
      const bVer = b.email_verified === true ? 1 : 0;
      if (aVer !== bVer) return bVer - aVer;
      const aVerAt = a.email_verified_at ?? '';
      const bVerAt = b.email_verified_at ?? '';
      if (aVerAt !== bVerAt) return bVerAt.localeCompare(aVerAt);
    } else if (mode === 'paid_first') {
      if (aAdmin !== bAdmin) return bAdmin - aAdmin;
      if (aPaid !== bPaid) return bPaid - aPaid;
    }

    if (aCreated !== bCreated) return bCreated.localeCompare(aCreated);
    return aEmail.localeCompare(bEmail);
  });
}

function sortActivePaidFirst<
  T extends Partial<Profile> & { is_active_paid?: boolean },
>(rows: T[]): T[] {
  return sortAdminUsers(rows, 'permission_desc');
}

export async function fetchAdminMonitoringUsers(
  filters: AdminTreeFilters,
  page = 1,
  pageSize = 20,
): Promise<AdminUsersTreeResponse> {
  if (!unavailableRpcs.has('admin_list_monitoring_users')) {
    const { data, error } = await supabase.rpc('admin_list_monitoring_users', {
      p_search: filters.search.trim() || null,
      p_subscription: filters.subscription,
      p_domain_status: filters.domainStatus,
      p_monitoring_status: filters.monitoringStatus,
      p_page: page,
      p_page_size: pageSize,
    });

    if (!error && data) {
      const payload = data as Omit<AdminUsersTreeResponse, 'source'>;
      return {
        ...payload,
        source: 'rpc',
        users: sortActivePaidFirst(
          (payload.users ?? []).map((u) => ({
            ...u,
            is_active_paid: isActivePaidProfile(u),
          })),
        ),
      };
    }

    if (error && !isMissingRpcError(error)) {
      throw error;
    }
    if (error && isMissingRpcError(error)) {
      markMigrationRpcsUnavailable('admin_list_monitoring_users');
    }
  }

  // Safe RLS-protected fallback ONLY when the new RPC migration has not yet been pushed.
  // Never bypasses RLS; non-admins are blocked by PostgreSQL RLS policies (`is_admin()`).
  const safePage = Math.max(1, page);
  const safeSize = Math.min(100, Math.max(1, pageSize));
  const { data: profilesData, error: profErr } = await supabase
    .from('profiles')
    .select(
      'id, email, full_name, role, membership_status, paid_until, verified_by_admin, verified_at, alert_email, email_alerts_enabled, email_verified, email_verified_at, verification_status, org_domain, org_domain_verified, org_domain_verified_at, org_verification_status, created_at, updated_at',
    )
    .order('created_at', { ascending: false })
    .limit(500);
  if (profErr) throw profErr;

  const profiles = (profilesData ?? []) as Profile[];
  const userIds = profiles.map((p) => p.id);

  const [domainsRes, incidentsRes] = await Promise.all([
    userIds.length > 0
      ? supabase
          .from('domains')
          .select(
            'id, user_id, name, enabled, last_status, last_status_code, transport_availability, health_status, last_checked_at, ssl_expires_at, is_parked',
          )
          .in('user_id', userIds)
          .limit(5000)
      : Promise.resolve({ data: [], error: null }),
    userIds.length > 0
      ? supabase
          .from('monitoring_incidents')
          .select('id, user_id, status')
          .in('user_id', userIds)
          .limit(5000)
      : Promise.resolve({ data: [], error: null }),
  ]);

  if (domainsRes.error) throw domainsRes.error;
  const domainRows = (domainsRes.data ?? []) as Domain[];
  const incidentRows = (incidentsRes.error && isMissingTableError(incidentsRes.error)
    ? []
    : (incidentsRes.data ?? [])) as Array<{ id: string; user_id: string; status: string }>;

  const domainsByUser = new Map<string, Domain[]>();
  for (const d of domainRows) {
    if (!d.user_id) continue;
    const list = domainsByUser.get(d.user_id) ?? [];
    list.push(d);
    domainsByUser.set(d.user_id, list);
  }

  const incidentsByUser = new Map<string, { total: number; open: number }>();
  for (const inc of incidentRows) {
    const cur = incidentsByUser.get(inc.user_id) ?? { total: 0, open: 0 };
    cur.total += 1;
    if (inc.status === 'OPEN') cur.open += 1;
    incidentsByUser.set(inc.user_id, cur);
  }

  const q = filters.search.trim().toLowerCase();
  const matchedDomainUsers = new Set<string>();
  const summaries: AdminUserMonitoringSummary[] = profiles.map((p) => {
    const userDomains = domainsByUser.get(p.id) ?? [];
    let online = 0;
    let offline = 0;
    let warning = 0;
    let pending = 0;
    let paused = 0;
    let activeMon = 0;
    let sslActive = 0;
    let sslExpiring = 0;
    let sslExpired = 0;
    let sslMissingOrFailed = 0;
    let lastChecked: string | null = null;

    for (const d of userDomains) {
      if (q && d.name.toLowerCase().includes(q)) matchedDomainUsers.add(p.id);
      if (isTransportReachable(d)) online += 1;
      else if (isConfirmedOffline(d)) offline += 1;
      else pending += 1;
      if (isDomainWarning(d)) warning += 1;
      if (d.enabled) activeMon += 1;
      else paused += 1;
      const bucket = classifyDomainSslBucket(d);
      if (bucket === 'active') sslActive += 1;
      else if (bucket === 'expiring') sslExpiring += 1;
      else if (bucket === 'expired') sslExpired += 1;
      else if (bucket === 'missing' || bucket === 'failed') sslMissingOrFailed += 1;
      if (d.last_checked_at && (!lastChecked || d.last_checked_at > lastChecked)) {
        lastChecked = d.last_checked_at;
      }
    }

    const incStats = incidentsByUser.get(p.id) ?? { total: 0, open: 0 };
    return {
      ...p,
      is_active_paid: isActivePaidProfile(p),
      total_domains: userDomains.length,
      online_domains: online,
      offline_domains: offline,
      warning_domains: warning,
      pending_domains: pending,
      paused_domains: paused,
      active_monitoring_domains: activeMon,
      ssl_active_count: sslActive,
      ssl_expiring_count: sslExpiring,
      ssl_expired_count: sslExpired,
      ssl_missing_or_failed_count: sslMissingOrFailed,
      open_incidents_count: incStats.open,
      total_incidents_count: incStats.total,
      last_checked_at: lastChecked,
    };
  });

  const summary = {
    total_users: summaries.length,
    paid_users: summaries.filter((u) => u.is_active_paid).length,
    total_domains: summaries.reduce((s, u) => s + u.total_domains, 0),
    online_domains: summaries.reduce((s, u) => s + u.online_domains, 0),
    offline_domains: summaries.reduce((s, u) => s + u.offline_domains, 0),
    open_incidents: summaries.reduce((s, u) => s + u.open_incidents_count, 0),
  };

  const filtered = summaries.filter((u) => {
    if (q) {
      const hay = `${u.email} ${u.full_name ?? ''} ${u.id}`.toLowerCase();
      if (!hay.includes(q) && !matchedDomainUsers.has(u.id)) return false;
    }
    if (filters.subscription === 'paid' && !u.is_active_paid) return false;
    if (filters.subscription === 'free' && u.membership_status !== 'FREE') return false;
    if (
      filters.subscription === 'expired' &&
      u.membership_status !== 'EXPIRED' &&
      !(u.membership_status === 'PAID' && !u.is_active_paid)
    ) {
      return false;
    }
    if (filters.domainStatus === 'has_domains' && u.total_domains === 0) return false;
    if (filters.domainStatus === 'no_domains' && u.total_domains > 0) return false;
    if (filters.domainStatus === 'online' && u.online_domains === 0) return false;
    if (filters.domainStatus === 'offline' && u.offline_domains === 0) return false;
    if (filters.domainStatus === 'warning' && u.warning_domains === 0) return false;
    if (filters.domainStatus === 'pending' && u.pending_domains === 0) return false;
    if (filters.monitoringStatus === 'active' && u.active_monitoring_domains === 0) return false;
    if (filters.monitoringStatus === 'paused' && u.paused_domains === 0) return false;
    if (filters.monitoringStatus === 'open_incidents' && u.open_incidents_count === 0) return false;
    if (
      filters.monitoringStatus === 'ssl_issues' &&
      u.ssl_expiring_count === 0 &&
      u.ssl_expired_count === 0 &&
      u.ssl_missing_or_failed_count === 0
    ) {
      return false;
    }
    return true;
  });

  const sortedFiltered = sortActivePaidFirst(filtered);
  const from = (safePage - 1) * safeSize;
  const paged = sortedFiltered.slice(from, from + safeSize);

  return {
    page: safePage,
    page_size: safeSize,
    total_count: sortedFiltered.length,
    source: 'rls_fallback',
    summary,
    users: paged,
  };
}

export async function fetchAdminUserDomains(
  userId: string,
  filters: Pick<AdminTreeFilters, 'search' | 'domainStatus' | 'monitoringStatus'>,
  page = 1,
  pageSize = 20,
): Promise<AdminUserDomainsResponse> {
  if (!unavailableRpcs.has('admin_list_user_domains')) {
    const { data, error } = await supabase.rpc('admin_list_user_domains', {
      p_user_id: userId,
      p_search: filters.search.trim() || null,
      p_domain_status: filters.domainStatus,
      p_monitoring_status: filters.monitoringStatus,
      p_page: page,
      p_page_size: pageSize,
    });

    if (!error && data) {
      const payload = data as Omit<AdminUserDomainsResponse, 'source'>;
      return {
        ...payload,
        source: 'rpc',
        domains: payload.domains ?? [],
      };
    }

    if (error && !isMissingRpcError(error)) {
      throw error;
    }
    if (error && isMissingRpcError(error)) {
      markMigrationRpcsUnavailable('admin_list_user_domains');
    }
  }

  // Safe RLS-protected fallback strictly scoped by user_id
  const safePage = Math.max(1, page);
  const safeSize = Math.min(100, Math.max(1, pageSize));
  const { data: domData, error: domErr } = await supabase
    .from('domains')
    .select('*')
    .eq('user_id', userId)
    .order('created_at', { ascending: false })
    .limit(500);
  if (domErr) throw domErr;

  const rawDomains = (domData ?? []) as Domain[];
  const domainIds = rawDomains.map((d) => d.id);

  const [intelRes, incRes, alertRes] = await Promise.all([
    domainIds.length > 0
      ? supabase.from('domain_intel').select('domain_id, ssl_info, parked_check, updated_at').in('domain_id', domainIds)
      : Promise.resolve({ data: [], error: null }),
    domainIds.length > 0
      ? supabase.from('monitoring_incidents').select('domain_id, status').in('domain_id', domainIds)
      : Promise.resolve({ data: [], error: null }),
    domainIds.length > 0
      ? supabase.from('email_alerts').select('domain_id, delivery_status').in('domain_id', domainIds)
      : Promise.resolve({ data: [], error: null }),
  ]);

  const intelByDomain = new Map<string, Pick<DomainIntel, 'ssl_info' | 'parked_check' | 'updated_at'>>();
  if (!intelRes.error) {
    for (const row of (intelRes.data ?? []) as Array<{ domain_id: string; ssl_info: DomainIntel['ssl_info']; parked_check: DomainIntel['parked_check']; updated_at: string }>) {
      intelByDomain.set(row.domain_id, row);
    }
  }

  const incByDomain = new Map<string, { total: number; open: number }>();
  if (!incRes.error) {
    for (const row of (incRes.data ?? []) as Array<{ domain_id: string; status: string }>) {
      if (!row.domain_id) continue;
      const cur = incByDomain.get(row.domain_id) ?? { total: 0, open: 0 };
      cur.total += 1;
      if (row.status === 'OPEN') cur.open += 1;
      incByDomain.set(row.domain_id, cur);
    }
  }

  const alertsByDomain = new Map<string, { total: number; failed: number }>();
  if (!alertRes.error) {
    for (const row of (alertRes.data ?? []) as Array<{ domain_id: string; delivery_status: string }>) {
      if (!row.domain_id) continue;
      const cur = alertsByDomain.get(row.domain_id) ?? { total: 0, failed: 0 };
      cur.total += 1;
      if (row.delivery_status === 'failed' || row.delivery_status === 'bounced') cur.failed += 1;
      alertsByDomain.set(row.domain_id, cur);
    }
  }

  const enriched: AdminUserDomainSummary[] = rawDomains.map((d) => {
    const intel = intelByDomain.get(d.id);
    const inc = incByDomain.get(d.id) ?? { total: 0, open: 0 };
    const alerts = alertsByDomain.get(d.id) ?? { total: 0, failed: 0 };
    const { custom_headers: rawHeaders, ...safeDomain } = d;
    return {
      ...safeDomain,
      custom_headers: null,
      custom_header_keys: sanitizeCustomHeaderKeys(rawHeaders),
      ssl_info: intel?.ssl_info ?? null,
      parked_check: intel?.parked_check ?? null,
      intel_updated_at: intel?.updated_at ?? null,
      ssl_bucket: classifyDomainSslBucket(d, intel?.ssl_info),
      total_incidents_count: inc.total,
      open_incidents_count: inc.open,
      email_alerts_count: alerts.total,
      failed_alerts_count: alerts.failed,
    };
  });

  const q = filters.search.trim().toLowerCase();
  let userMatchesSearch = false;
  if (q) {
    if (userId.toLowerCase().includes(q)) {
      userMatchesSearch = true;
    } else {
      const { data: ownerProf } = await supabase
        .from('profiles')
        .select('email, full_name')
        .eq('id', userId)
        .maybeSingle();
      const owner = ownerProf as { email?: string | null; full_name?: string | null } | null;
      userMatchesSearch = Boolean(
        owner &&
          ((owner.email ?? '').toLowerCase().includes(q) ||
            (owner.full_name ?? '').toLowerCase().includes(q)),
      );
    }
  }
  const filtered = enriched.filter((d) => {
    if (q && !userMatchesSearch && !d.name.toLowerCase().includes(q) && !d.url.toLowerCase().includes(q)) return false;
    if (filters.domainStatus === 'online' && !isTransportReachable(d)) return false;
    if (filters.domainStatus === 'offline' && !isConfirmedOffline(d)) return false;
    if (filters.domainStatus === 'warning' && !isDomainWarning(d)) return false;
    if (filters.domainStatus === 'pending' && (isTransportReachable(d) || isConfirmedOffline(d))) return false;
    if (filters.monitoringStatus === 'active' && !d.enabled) return false;
    if (filters.monitoringStatus === 'paused' && d.enabled) return false;
    if (filters.monitoringStatus === 'open_incidents' && d.open_incidents_count === 0) return false;
    if (
      filters.monitoringStatus === 'ssl_issues' &&
      !['expiring', 'expired', 'missing', 'failed'].includes(d.ssl_bucket ?? '')
    ) {
      return false;
    }
    return true;
  });

  const from = (safePage - 1) * safeSize;
  return {
    page: safePage,
    page_size: safeSize,
    total_count: filtered.length,
    source: 'rls_fallback',
    domains: filtered.slice(from, from + safeSize),
  };
}

export async function fetchAdminUserOverview(userId: string): Promise<AdminUserOverviewResponse> {
  if (!unavailableRpcs.has('admin_get_user_monitoring_overview')) {
    const { data, error } = await supabase.rpc('admin_get_user_monitoring_overview', {
      p_user_id: userId,
    });

    if (!error && data) {
      const payload = data as Omit<AdminUserOverviewResponse, 'source'>;
      return {
        ...payload,
        source: 'rpc',
        profile: {
          ...payload.profile,
          is_active_paid: isActivePaidProfile(payload.profile),
        },
        org_verifications: payload.org_verifications ?? [],
        recent_incidents: payload.recent_incidents ?? [],
        recent_alerts: payload.recent_alerts ?? [],
      };
    }

    if (error && !isMissingRpcError(error)) {
      throw error;
    }
    if (error && isMissingRpcError(error)) {
      markMigrationRpcsUnavailable('admin_get_user_monitoring_overview');
    }
  }

  // Safe RLS-protected fallback strictly scoped by user_id
  const { data: profileData, error: profErr } = await supabase
    .from('profiles')
    .select(
      'id, email, full_name, role, membership_status, paid_until, verified_by_admin, verified_at, alert_email, email_alerts_enabled, email_verified, email_verified_at, verification_status, org_domain, org_domain_verified, org_domain_verified_at, org_verification_status, created_at, updated_at',
    )
    .eq('id', userId)
    .maybeSingle();
  if (profErr) throw profErr;
  if (!profileData) throw new Error('User profile not found or access denied.');
  const profile = profileData as Profile;

  const [orgRes, domRes, intelRes, incRes, alertRes] = await Promise.all([
    supabase
      .from('organization_domain_verifications')
      .select('id, domain, status, verified_at, last_checked_at, last_error, expires_at, created_at, updated_at')
      .eq('user_id', userId)
      .order('updated_at', { ascending: false })
      .limit(20),
    supabase.from('domains').select('*').eq('user_id', userId).limit(1000),
    supabase.from('domain_intel').select('domain_id, ssl_info').eq('user_id', userId).limit(1000),
    supabase
      .from('monitoring_incidents')
      .select('*')
      .eq('user_id', userId)
      .order('detected_at', { ascending: false })
      .limit(100),
    supabase
      .from('email_alerts')
      .select('*')
      .eq('user_id', userId)
      .order('created_at', { ascending: false })
      .limit(100),
  ]);

  const domains = (domRes.data ?? []) as Domain[];
  const sslByDomain = new Map<string, DomainIntel['ssl_info']>();
  if (!intelRes.error) {
    for (const row of (intelRes.data ?? []) as Array<{ domain_id: string; ssl_info: DomainIntel['ssl_info'] }>) {
      sslByDomain.set(row.domain_id, row.ssl_info);
    }
  }
  const incidents = (incRes.error && isMissingTableError(incRes.error) ? [] : (incRes.data ?? [])) as MonitoringIncident[];
  const alerts = (alertRes.error && isMissingTableError(alertRes.error) ? [] : (alertRes.data ?? [])) as EmailAlert[];

  const stats: AdminUserOverviewStats = {
    total_domains: domains.length,
    online_domains: 0,
    offline_domains: 0,
    warning_domains: 0,
    pending_domains: 0,
    paused_domains: 0,
    http_2xx: 0,
    http_3xx: 0,
    http_4xx: 0,
    http_5xx: 0,
    ssl_active: 0,
    ssl_expiring: 0,
    ssl_expired: 0,
    ssl_missing_or_failed: 0,
    latest_checked_at: null,
    total_incidents: incidents.length,
    open_incidents: incidents.filter((i) => i.status === 'OPEN').length,
    email_alerts_total: alerts.length,
    email_alerts_delivered: alerts.filter((a) => a.delivery_status === 'delivered' || a.delivery_status === 'accepted').length,
    email_alerts_failed: alerts.filter((a) => a.delivery_status === 'failed' || a.delivery_status === 'bounced').length,
  };

  for (const d of domains) {
    if (isTransportReachable(d)) stats.online_domains += 1;
    else if (isConfirmedOffline(d)) stats.offline_domains += 1;
    else stats.pending_domains += 1;
    if (isDomainWarning(d)) stats.warning_domains += 1;
    if (!d.enabled) stats.paused_domains += 1;
    const code = d.last_status_code;
    if (code !== null && code >= 200 && code <= 299) stats.http_2xx += 1;
    else if (code !== null && code >= 300 && code <= 399) stats.http_3xx += 1;
    else if (code !== null && code >= 400 && code <= 499) stats.http_4xx += 1;
    else if (code !== null && code >= 500 && code <= 599) stats.http_5xx += 1;
    const sslBucket = classifyDomainSslBucket(d, sslByDomain.get(d.id));
    if (sslBucket === 'active') stats.ssl_active += 1;
    else if (sslBucket === 'expiring') stats.ssl_expiring += 1;
    else if (sslBucket === 'expired') stats.ssl_expired += 1;
    else if (sslBucket === 'missing' || sslBucket === 'failed') stats.ssl_missing_or_failed += 1;
    if (d.last_checked_at && (!stats.latest_checked_at || d.last_checked_at > stats.latest_checked_at)) {
      stats.latest_checked_at = d.last_checked_at;
    }
  }

  return {
    source: 'rls_fallback',
    profile: {
      ...profile,
      is_active_paid: isActivePaidProfile(profile),
    },
    org_verifications: orgRes.error ? [] : ((orgRes.data ?? []) as OrgDomainVerificationRecord[]),
    stats,
    recent_incidents: incidents.slice(0, 20),
    recent_alerts: alerts.slice(0, 30),
  };
}

export async function fetchAdminDomainDetails(
  userId: string,
  domainId: string,
): Promise<AdminDomainDetailData> {
  const { data: domainRow, error: domErr } = await supabase
    .from('domains')
    .select('*')
    .eq('id', domainId)
    .eq('user_id', userId)
    .maybeSingle();

  if (domErr) throw domErr;
  if (!domainRow) throw new Error('Domain not found for this user or access denied.');

  const rawDomain = domainRow as Domain;
  const customHeaderKeys = sanitizeCustomHeaderKeys(rawDomain.custom_headers);
  const safeDomain: Domain = { ...rawDomain, custom_headers: null };

  void logAdminAccess('admin_viewed_domain_detail', userId, {
    domain_id: domainId,
    domain_name: safeDomain.name,
  });

  const [checksRes, intelRes, incidentsRes, transitionsRes, eventsRes, alertsRes] = await Promise.all([
    supabase
      .from('checks')
      .select('*')
      .eq('domain_id', domainId)
      .order('checked_at', { ascending: false })
      .limit(100),
    supabase
      .from('domain_intel')
      .select('*')
      .eq('domain_id', domainId)
      .maybeSingle(),
    supabase
      .from('monitoring_incidents')
      .select('*')
      .eq('domain_id', domainId)
      .eq('user_id', userId)
      .order('detected_at', { ascending: false })
      .limit(50),
    supabase
      .from('domain_status_transitions')
      .select('*')
      .eq('domain_id', domainId)
      .eq('user_id', userId)
      .order('transitioned_at', { ascending: false })
      .limit(50),
    supabase
      .from('incident_events')
      .select('*')
      .eq('domain_id', domainId)
      .eq('user_id', userId)
      .order('created_at', { ascending: false })
      .limit(50),
    supabase
      .from('email_alerts')
      .select('*')
      .eq('domain_id', domainId)
      .eq('user_id', userId)
      .order('created_at', { ascending: false })
      .limit(50),
  ]);

  const [latestUrl, outageUrl, recoveryUrl] = await Promise.all([
    safeDomain.latest_screenshot_path ? getIncidentScreenshotSignedUrl(safeDomain.latest_screenshot_path) : Promise.resolve(null),
    safeDomain.outage_screenshot_path ? getIncidentScreenshotSignedUrl(safeDomain.outage_screenshot_path) : Promise.resolve(null),
    safeDomain.recovery_screenshot_path ? getIncidentScreenshotSignedUrl(safeDomain.recovery_screenshot_path) : Promise.resolve(null),
  ]);

  return {
    domain: safeDomain,
    customHeaderKeys,
    checks: checksRes.error ? [] : ((checksRes.data ?? []) as Check[]),
    intel: intelRes.error ? null : ((intelRes.data as DomainIntel | null) ?? null),
    incidents: incidentsRes.error ? [] : ((incidentsRes.data ?? []) as MonitoringIncident[]),
    transitions: transitionsRes.error ? [] : ((transitionsRes.data ?? []) as DomainStatusTransition[]),
    events: eventsRes.error ? [] : ((eventsRes.data ?? []) as IncidentEvent[]),
    emailAlerts: alertsRes.error ? [] : ((alertsRes.data ?? []) as EmailAlert[]),
    screenshots: { latestUrl, outageUrl, recoveryUrl },
  };
}

export interface BulkUserPermissionsInput {
  userIds: string[];
  role?: 'admin' | 'customer' | null;
  membership?: 'FREE' | 'PAID' | 'EXPIRED' | null;
  paidUntil?: string | null;
  setDomainLimit?: boolean;
  domainLimitOverride?: number | null;
  canBulkImport?: boolean | null;
  canCveScan?: boolean | null;
  canExportReports?: boolean | null;
  canBrandWatch?: boolean | null;
}

export interface BulkUserPermissionsResult {
  updated_count: number;
  skipped_count: number;
  updated_user_ids: string[];
  skipped: Array<{ user_id: string; email: string | null; reason: string }>;
}

/**
 * Backend-authorized bulk role, subscription, domain limit, and feature permission update.
 * Fails closed on any missing migration or authorization error — never bypasses DB RPC guards.
 */
export async function bulkUpdateUserPermissions(
  input: BulkUserPermissionsInput,
): Promise<BulkUserPermissionsResult> {
  const { data, error } = await supabase.rpc('admin_bulk_update_user_permissions', {
    p_user_ids: input.userIds,
    p_set_role: input.role ?? null,
    p_set_membership: input.membership ?? null,
    p_paid_until: input.paidUntil ?? null,
    p_set_domain_limit: Boolean(input.setDomainLimit),
    p_domain_limit_override: input.setDomainLimit ? (input.domainLimitOverride ?? null) : null,
    p_can_bulk_import: input.canBulkImport ?? null,
    p_can_cve_scan: input.canCveScan ?? null,
    p_can_export_reports: input.canExportReports ?? null,
    p_can_brand_watch: input.canBrandWatch ?? null,
  });

  if (error) {
    if (isMissingRpcError(error)) {
      throw new Error(
        'Permissions RPC not deployed yet. Apply migration supabase/migrations/20261219150000_admin_user_permissions_and_bulk_management.sql in Supabase SQL Editor.',
      );
    }
    throw error;
  }

  return data as BulkUserPermissionsResult;
}
