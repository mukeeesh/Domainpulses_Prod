import { useEffect, useMemo, useState } from 'react';
import { X, Trash2, ExternalLink, Clock, Server, ShieldCheck, Activity, Bug, Loader2, RefreshCw, FileSpreadsheet, FileText as FileTextIcon, ShieldOff, Tag, Mail, CheckCircle2, AlertCircle, Wifi, WifiOff, Camera, SlidersHorizontal, Lock, Download, ChevronDown } from 'lucide-react';
import type { Domain, Check, CveFinding, CveScanRun, DomainIntel } from '@/lib/supabase';
import { fetchDomainChecks, fetchCveFindings, fetchCveScanRuns, scanCves, type CveScanResult, fetchDomainIntel, getCachedDomainIntel, getCachedSignedUrl, lookupDomainIntel, updateDomainAlertEmail, updateDomainMonitorConfig, getAlertEmail, sendTestAlertEmail, getIncidentScreenshotSignedUrl, userFacingError } from '@/lib/api';
import { buildCveRows, rowsToCsv, rowsToXlsx, downloadFile } from '@/lib/cveExport';
import { DomainIntelPanel } from '@/components/DomainIntelPanel';
import { ReputationBadgeBadge, ReputationReportModal } from '@/components/ReputationBadge';
import { FullScreenScreenshotModal } from './FullScreenScreenshotModal';
import { deriveReputationBadge } from '@/lib/reputation';
import { formatRelativeTime, formatResponseTime, formatTimestampShort, computeDowntimePeriods, formatDuration } from '@/lib/format';
import { deriveSslDisplayState } from '@/lib/sslDisplay';
import { computeLayerUptimeMetrics, deriveDomainMonitorPresentation, getHttpStatusBadgeStyle } from '@/lib/domainStatus';
import { useApp } from '@/lib/theme';

interface DomainDetailProps {
  domain: Domain;
  onClose: () => void;
  onDelete: (id: string) => void;
  onIntelUpdated?: (domainId: string, intel: DomainIntel) => void;
  onDomainUpdated?: (domain: Domain) => void;
  alertsLocked?: boolean;
  onUpgradeLimit?: () => void;
  onOpenAuth?: (mode?: 'login' | 'signup') => void;
}

export function DomainDetail({
  domain,
  onClose,
  onDelete,
  onIntelUpdated,
  onDomainUpdated,
  alertsLocked = false,
  onUpgradeLimit,
  onOpenAuth,
}: DomainDetailProps) {
  const isGuestDomain = domain.id.startsWith('guest-');
  const [checks, setChecks] = useState<Check[]>([]);
  const [loading, setLoading] = useState(true);
  const [cves, setCves] = useState<CveFinding[]>([]);
  const [cveRuns, setCveRuns] = useState<CveScanRun[]>([]);
  const [cveLoading, setCveLoading] = useState(true);
  const [cveScanning, setCveScanning] = useState(false);
  const [cveError, setCveError] = useState<string | null>(null);
  const [cveScanResult, setCveScanResult] = useState<CveScanResult | null>(null);
  const [cveSearch, setCveSearch] = useState('');
  const [cveSeverityFilter, setCveSeverityFilter] = useState<'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'>('ALL');
  const [cveDateFilter, setCveDateFilter] = useState<'all' | '30d' | '90d' | '365d'>('all');
  const [cveViewFilter, setCveViewFilter] = useState<'all' | 'recent' | 'stored' | 'kev'>('all');
  const [headerIntel, setHeaderIntel] = useState<DomainIntel | null>(() => getCachedDomainIntel(domain.id) ?? null);
  const [repScanning, setRepScanning] = useState(false);
  const [repScanError, setRepScanError] = useState<string | null>(null);
  const [showRepModal, setShowRepModal] = useState(false);
  const [domainEmailDraft, setDomainEmailDraft] = useState(domain.alert_email ?? '');
  const [consoleAlertEmail, setConsoleAlertEmail] = useState<string | null>(null);
  const [emailSaving, setEmailSaving] = useState(false);
  const [emailSaved, setEmailSaved] = useState(false);
  const [emailDirty, setEmailDirty] = useState(false);
  const [emailAck, setEmailAck] = useState<{ ok: boolean; text: string } | null>(null);
  const [latestShotUrl, setLatestShotUrl] = useState<string | null>(() =>
    domain.latest_screenshot_path ? getCachedSignedUrl(domain.latest_screenshot_path) : null,
  );
  const [showMonitorCfg, setShowMonitorCfg] = useState(false);
  const [healthCheckUrlDraft, setHealthCheckUrlDraft] = useState(domain.health_check_url ?? '');
  const [customHeadersDraft, setCustomHeadersDraft] = useState(() =>
    domain.custom_headers ? JSON.stringify(domain.custom_headers, null, 2) : '',
  );
  const [cfgSaving, setCfgSaving] = useState(false);
  const [cfgAck, setCfgAck] = useState<{ ok: boolean; text: string } | null>(null);
  const [fullScreenShot, setFullScreenShot] = useState<{
    url: string;
    label: string;
    timestamp: string | null;
  } | null>(null);
  const { timeZone, profile } = useApp();

  useEffect(() => {
    setDomainEmailDraft(domain.alert_email ?? '');
    setEmailDirty(false);
    setEmailAck(null);
    setHealthCheckUrlDraft(domain.health_check_url ?? '');
    setCustomHeadersDraft(domain.custom_headers ? JSON.stringify(domain.custom_headers, null, 2) : '');
    setCfgAck(null);
  }, [domain.id, domain.alert_email, domain.health_check_url, domain.custom_headers]);

  useEffect(() => {
    if (domain.id.startsWith('guest-')) {
      setCves([]);
      setCveRuns([]);
      setCveError(null);
      setCveScanResult(null);
      setCveLoading(false);
      return;
    }
    let active = true;
    const p = domain.latest_screenshot_path?.trim();
    if (!p) {
      setLatestShotUrl(null);
      return;
    }
    (async () => {
      try {
        const url = await getIncidentScreenshotSignedUrl(p);
        if (active) setLatestShotUrl(url);
      } catch {
        if (active) setLatestShotUrl(null);
      }
    })();
    return () => { active = false; };
  }, [domain.id, domain.latest_screenshot_path]);

  const handleSaveMonitorConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    setCfgSaving(true);
    setCfgAck(null);
    try {
      let parsedHeaders: Record<string, string> | null = null;
      const rawHeaders = customHeadersDraft.trim();
      if (rawHeaders) {
        const obj = JSON.parse(rawHeaders);
        if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
          throw new Error('Custom headers must be a JSON object, e.g. {"Accept": "text/html"}');
        }
        parsedHeaders = obj as Record<string, string>;
      }
      const updated = await updateDomainMonitorConfig(domain.id, {
        health_check_url: healthCheckUrlDraft.trim() || null,
        custom_headers: parsedHeaders,
      });
      onDomainUpdated?.(updated);
      setCfgAck({ ok: true, text: 'Health-check URL and request headers saved.' });
    } catch (err) {
      setCfgAck({ ok: false, text: err instanceof Error ? err.message : 'Failed to save monitoring configuration' });
    } finally {
      setCfgSaving(false);
    }
  };

  useEffect(() => {
    if (domain.id.startsWith('guest-')) {
      setCves([]);
      setCveRuns([]);
      setCveError(null);
      setCveScanResult(null);
      setCveLoading(false);
      return;
    }
    let active = true;
    (async () => {
      try {
        const email = await getAlertEmail();
        if (active) setConsoleAlertEmail(email);
      } catch { /* ignore */ }
    })();
    return () => { active = false; };
  }, [domain.id]);

  const handleSaveDomainEmail = async (e: React.FormEvent) => {
    e.preventDefault();
    if (alertsLocked) {
      onUpgradeLimit?.();
      return;
    }
    const trimmed = domainEmailDraft.trim();
    if (trimmed && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
      setEmailAck({ ok: false, text: 'Enter a valid alert email address.' });
      return;
    }
    setEmailSaving(true);
    setEmailAck(null);
    try {
      const updated = await updateDomainAlertEmail(domain.id, trimmed || null);
      onDomainUpdated?.(updated);
      setEmailSaved(true);
      setEmailDirty(false);
      setTimeout(() => setEmailSaved(false), 2000);
      if (trimmed) {
        const test = await sendTestAlertEmail({ email: trimmed, domainId: domain.id });
        setEmailAck(
          test.sent
            ? { ok: true, text: `Saved and confirmation sent to ${test.recipient ?? trimmed}.` }
            : { ok: false, text: `Saved for ${domain.name}, but confirmation delivery failed: ${test.error ?? 'unknown reason'}` },
        );
      } else {
        setEmailAck({ ok: true, text: `Cleared custom email — ${domain.name} now uses your console default.` });
      }
    } catch (err) {
      setEmailAck({ ok: false, text: userFacingError(err, err instanceof Error ? err.message : 'Failed to save domain alert email.') });
    } finally {
      setEmailSaving(false);
    }
  };

  useEffect(() => {
    if (domain.id.startsWith('guest-')) {
      setCves([]);
      setCveRuns([]);
      setCveError(null);
      setCveScanResult(null);
      setCveLoading(false);
      return;
    }
    let active = true;
    (async () => {
      try {
        const data = await fetchDomainIntel(domain.id);
        if (active) setHeaderIntel(data);
      } catch { /* ignore */ }
    })();
    return () => { active = false; };
  }, [domain.id]);

  const handleHeaderRescan = async () => {
    setRepScanning(true);
    setRepScanError(null);
    try {
      const data = await lookupDomainIntel(domain, { force: true });
      setHeaderIntel(data);
      onIntelUpdated?.(domain.id, data);
    } catch (err) {
      setRepScanError(err instanceof Error ? err.message : 'Reputation scan failed');
    } finally {
      setRepScanning(false);
    }
  };

  const headerBadge = deriveReputationBadge(headerIntel, domain.reputation_badge, repScanning);
  const headerParked = headerIntel?.parked_check?.is_parked === true || (domain.is_parked === true && headerIntel?.parked_check?.is_parked !== false);
  const headerForSale =
    headerIntel?.parked_check?.is_for_sale === true ||
    /for sale|marketplace|dan\.com|afternic|sedo|hugedomains/i.test(headerIntel?.parked_check?.reason ?? domain.parked_reason ?? '');

  useEffect(() => {
    if (domain.id.startsWith('guest-')) {
      setCves([]);
      setCveRuns([]);
      setCveError(null);
      setCveScanResult(null);
      setCveLoading(false);
      return;
    }
    let active = true;
    (async () => {
      setLoading(true);
      const data = await fetchDomainChecks(domain.id, 50);
      if (active) {
        setChecks(data as Check[]);
        setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [domain.id]);

  useEffect(() => {
    if (domain.id.startsWith('guest-')) {
      setCves([]);
      setCveRuns([]);
      setCveError(null);
      setCveScanResult(null);
      setCveLoading(false);
      return;
    }
    let active = true;
    (async () => {
      setCveLoading(true);
      setCveError(null);
      setCveScanResult(null);
      try {
        const [data, runs] = await Promise.all([
          fetchCveFindings([domain.id]),
          fetchCveScanRuns(domain.id, 5).catch(() => [] as CveScanRun[]),
        ]);
        if (active) {
          setCves(data);
          setCveRuns(runs);
        }
      } catch (err) {
        if (active) setCveError(err instanceof Error ? err.message : 'Failed to load CVE findings');
      } finally {
        if (active) setCveLoading(false);
      }
    })();
    return () => { active = false; };
  }, [domain.id]);

  const handleCveScan = async () => {
    if (isGuestDomain) {
      setCveError('Create an account to scan for CVEs.');
      return;
    }
    setCveScanning(true);
    setCveError(null);
    setCveScanResult(null);
    try {
      const res = await scanCves(domain);
      setCveScanResult(res);
      const [data, runs] = await Promise.all([
        fetchCveFindings([domain.id]),
        fetchCveScanRuns(domain.id, 5).catch(() => [] as CveScanRun[]),
      ]);
      setCves(data);
      setCveRuns(runs);
    } catch (err) {
      setCveError(err instanceof Error ? err.message : 'CVE scan failed');
    } finally {
      setCveScanning(false);
    }
  };

  const cveSummary = useMemo(() => {
    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;
    let latestScanIso: string | null = null;
    const sourcesSet = new Set<string>();
    for (const c of cves) {
      const sev = (c.severity ?? '').toUpperCase();
      if (sev === 'CRITICAL') critical += 1;
      else if (sev === 'HIGH') high += 1;
      else if (sev === 'MEDIUM') medium += 1;
      else if (sev === 'LOW') low += 1;
      const scanTs = c.last_scanned_at ?? c.scanned_at;
      if (scanTs && (!latestScanIso || scanTs > latestScanIso)) latestScanIso = scanTs;
      if (c.data_source) sourcesSet.add(c.data_source);
    }
    const lastCompletedRun = cveRuns.find((r) => r.status === 'completed') ?? null;
    const lastScan = lastCompletedRun?.finished_at ?? lastCompletedRun?.started_at ?? latestScanIso;
    let freshnessLabel = 'Not scanned';
    let freshnessClass = 'bg-slate-800 text-slate-400';
    if (lastScan) {
      const ageHours = (Date.now() - new Date(lastScan).getTime()) / (1000 * 3600);
      if (ageHours <= 24) {
        freshnessLabel = 'Fresh (<24h)';
        freshnessClass = 'bg-accent-500/15 text-accent-400';
      } else if (ageHours <= 24 * 7) {
        freshnessLabel = 'Aging (1–7d)';
        freshnessClass = 'bg-amber-500/15 text-amber-400';
      } else {
        freshnessLabel = 'Stale (>7d)';
        freshnessClass = 'bg-error-500/15 text-error-400';
      }
    }
    return {
      total: cves.length,
      critical,
      high,
      medium,
      low,
      lastScan,
      freshnessLabel,
      freshnessClass,
      sources: sourcesSet.size > 0 ? [...sourcesSet].join(', ') : 'NIST NVD API v2.0 + CISA KEV',
    };
  }, [cves, cveRuns]);

  const filteredCves = useMemo(() => {
    const q = cveSearch.trim().toLowerCase();
    return cves.filter((c) => {
      if (cveSeverityFilter !== 'ALL' && (c.severity ?? '').toUpperCase() !== cveSeverityFilter) return false;
      if (cveViewFilter === 'recent' && c.scan_change_type !== 'new' && c.scan_change_type !== 'updated') return false;
      if (cveViewFilter === 'stored' && c.scan_change_type !== 'stored' && c.scan_change_type !== 'unchanged') return false;
      if (cveViewFilter === 'kev' && !c.cisa_kev) return false;
      if (cveDateFilter !== 'all') {
        const pub = c.published_date ? new Date(c.published_date).getTime() : NaN;
        if (Number.isNaN(pub)) return false;
        const days = cveDateFilter === '30d' ? 30 : cveDateFilter === '90d' ? 90 : 365;
        if (Date.now() - pub > days * 86400 * 1000) return false;
      }
      if (q) {
        const hay = `${c.cve_id} ${c.description ?? ''} ${c.matched_indicator ?? ''} ${c.source_identifier ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [cves, cveSearch, cveSeverityFilter, cveDateFilter, cveViewFilter]);

  const [selectedCveIds, setSelectedCveIds] = useState<Set<string>>(() => new Set());
  const [cveExportOpen, setCveExportOpen] = useState(false);

  const toggleCveSelection = (id: string) => {
    setSelectedCveIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const allFilteredSelected =
    filteredCves.length > 0 && filteredCves.every((cve) => selectedCveIds.has(cve.id));

  const toggleSelectAllCves = () => {
    if (allFilteredSelected) {
      setSelectedCveIds(new Set());
    } else {
      setSelectedCveIds(new Set(filteredCves.map((cve) => cve.id)));
    }
  };

  const handleCveExport = (format: 'csv' | 'xlsx') => {
    const baseList = filteredCves.length > 0 ? filteredCves : cves;
    const targetCves =
      selectedCveIds.size > 0
        ? baseList.filter((cve) => selectedCveIds.has(cve.id))
        : baseList;
    const rows = buildCveRows(targetCves, [domain]);
    if (rows.length === 0) return;
    const stamp = new Date().toISOString().slice(0, 10);
    setCveExportOpen(false);
    if (format === 'csv') {
      downloadFile(rowsToCsv(rows), `cve-${domain.name}-${stamp}.csv`, 'text/csv;charset=utf-8');
    } else {
      downloadFile(rowsToXlsx(rows), `cve-${domain.name}-${stamp}.xlsx`,
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    }
  };

  const monitor = useMemo(
    () => deriveDomainMonitorPresentation(domain, { showParked: headerParked, showForSale: headerForSale }),
    [domain, headerParked, headerForSale],
  );

  const layerMetrics = useMemo(() => computeLayerUptimeMetrics(checks), [checks]);
  const sslState = useMemo(
    () => deriveSslDisplayState(domain, headerIntel, { loading: repScanning, error: repScanError, timeZone }),
    [domain, headerIntel, repScanning, repScanError, timeZone],
  );

  const avgResponseTime = useMemo(() => {
    const valid = checks.filter((c) => c.response_time_ms !== null);
    if (valid.length === 0) return null;
    return Math.round(valid.reduce((sum, c) => sum + (c.response_time_ms ?? 0), 0) / valid.length);
  }, [checks]);

  const downtimePeriods = useMemo(() => computeDowntimePeriods(checks), [checks]);

  const statusColor = monitor.dot;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm animate-fade-in"
      onClick={onClose}
    >
      <div
        className="w-full max-w-3xl max-h-[90vh] overflow-y-auto rounded-2xl border border-slate-800 bg-slate-900 shadow-2xl animate-slide-up"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3 border-b border-slate-800 p-6">
          <div className="flex min-w-0 items-start gap-3">
            <div className={`mt-2 h-3 w-3 shrink-0 rounded-full ${statusColor} ${domain.last_status === 'down' ? 'animate-pulse-ring' : ''}`} />
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="break-all text-lg font-semibold text-white">{domain.name}</h2>
                <ReputationBadgeBadge badge={headerBadge} size="sm" onClick={() => setShowRepModal(true)} />
                {headerParked && (
                  <span className="inline-flex items-center gap-1 rounded-md bg-warning-500/15 px-1.5 py-0.5 text-[10px] font-bold tracking-wide text-warning-700 dark:text-warning-400 ring-1 ring-warning-500/30">
                    <ShieldOff className="h-3 w-3" />
                    Parked
                  </span>
                )}
                {headerForSale && (
                  <span className="inline-flex items-center gap-1 rounded-md bg-indigo-500/15 px-1.5 py-0.5 text-[10px] font-bold tracking-wide text-indigo-700 dark:text-indigo-300 ring-1 ring-indigo-500/30">
                    <Tag className="h-3 w-3" />
                    On Sale
                  </span>
                )}
              </div>
              <a
                href={domain.url}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-1 text-sm text-slate-400 hover:text-primary-400"
              >
                {domain.url}
                <ExternalLink className="h-3 w-3" />
              </a>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => onDelete(domain.id)}
              className="flex h-9 w-9 items-center justify-center rounded-lg text-slate-400 transition-colors hover:bg-error-500/10 hover:text-error-400"
              title="Delete domain"
            >
              <Trash2 className="h-4 w-4" />
            </button>
            <button
              onClick={onClose}
              className="flex h-9 w-9 items-center justify-center rounded-lg text-slate-400 transition-colors hover:bg-slate-800 hover:text-white"
            >
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>

        <div className="p-6">
          {monitor.diagnosticNote && (
            <div className={`mb-5 flex items-start gap-3 rounded-xl border px-4 py-3 ${
              monitor.isOffline
                ? 'border-error-500/30 bg-error-500/10'
                : 'border-amber-500/30 bg-amber-500/10'
            }`}>
              <AlertCircle className={`mt-0.5 h-5 w-5 shrink-0 ${monitor.isOffline ? 'text-error-400' : 'text-amber-400'}`} />
              <div>
                <p className={`text-sm font-semibold ${monitor.isOffline ? 'text-error-400' : 'text-amber-300'}`}>
                  Network Status: {monitor.networkStatus} · HTTP Status: {monitor.httpStatusLabel}
                  {monitor.httpLabel ? ` (${monitor.httpLabel})` : ''}
                </p>
                <p className="mt-1 text-xs text-slate-300">{monitor.diagnosticNote}</p>
              </div>
            </div>
          )}

          {/* 3-Layer Real-Time Diagnostics Bar */}
          <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <MetricTile
              icon={monitor.transportAvailability === 'UNREACHABLE' ? <WifiOff className="h-4 w-4 text-error-400" /> : <Wifi className="h-4 w-4 text-accent-400" />}
              label="Transport Availability"
              value={monitor.transportAvailability}
              valueColor={
                monitor.transportAvailability === 'REACHABLE'
                  ? 'text-accent-400'
                  : monitor.transportAvailability === 'UNREACHABLE'
                  ? 'text-error-400'
                  : 'text-slate-400'
              }
            />
            <MetricTile
              icon={<Server className="h-4 w-4" />}
              label="HTTP Classification"
              value={domain.last_status_code ? `${monitor.httpClassification} (${domain.last_status_code})` : monitor.httpClassification}
              valueColor={getHttpStatusBadgeStyle(domain.last_status_code).textClass}
            />
            <MetricTile
              icon={<Clock className="h-4 w-4" />}
              label="Response Time"
              value={formatResponseTime(avgResponseTime ?? domain.last_response_time_ms)}
            />
            <MetricTile
              icon={<Clock className="h-4 w-4" />}
              label="Last Checked"
              value={domain.last_checked_at ? formatTimestampShort(domain.last_checked_at, timeZone) : 'Never'}
              valueColor="text-slate-200 text-xs"
            />
          </div>

          {/* 4 Independent Layer Uptime & Health Metrics */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <MetricTile
              icon={<Wifi className="h-4 w-4" />}
              label="Network Availability"
              value={`${layerMetrics.networkAvailabilityPct}%`}
              valueColor={layerMetrics.networkAvailabilityPct >= 95 ? 'text-accent-400' : layerMetrics.networkAvailabilityPct >= 80 ? 'text-warning-400' : 'text-error-400'}
            />
            <MetricTile
              icon={<Activity className="h-4 w-4" />}
              label="HTTP Success Rate"
              value={`${layerMetrics.httpSuccessRatePct}%`}
              valueColor={layerMetrics.httpSuccessRatePct >= 95 ? 'text-accent-400' : layerMetrics.httpSuccessRatePct >= 70 ? 'text-warning-400' : 'text-error-400'}
            />
            <MetricTile
              icon={<AlertCircle className="h-4 w-4" />}
              label="Restricted Rate (401/403/429)"
              value={`${layerMetrics.restrictedResponseRatePct}%`}
              valueColor={layerMetrics.restrictedResponseRatePct === 0 ? 'text-slate-400' : 'text-amber-400'}
            />
            <MetricTile
              icon={<ShieldCheck className="h-4 w-4" />}
              label="SSL Health"
              value={sslState.daysLeft !== null ? `${sslState.badge} (${sslState.subtext})` : sslState.badge}
              valueColor={
                sslState.kind === 'active'
                  ? 'text-accent-400'
                  : sslState.kind === 'expiring_soon' || sslState.kind === 'no_ssl'
                  ? 'text-amber-400'
                  : sslState.kind === 'expired'
                  ? 'text-error-400'
                  : 'text-slate-400'
              }
            />
          </div>

          {/* Latest Transition Screenshot Preview */}
          {(latestShotUrl || domain.latest_screenshot_error) && (
            <div className="mt-5 rounded-xl border border-slate-800 bg-slate-950/50 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-300">
                  <Camera className="h-3.5 w-3.5 text-primary-400" />
                  Latest Transition Screenshot
                  {domain.latest_screenshot_event && (
                    <span className="rounded bg-primary-500/15 px-1.5 py-0.5 text-[10px] uppercase text-primary-300">
                      {domain.latest_screenshot_event}
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  {latestShotUrl && (
                    <button
                      type="button"
                      onClick={() =>
                        setFullScreenShot({
                          url: latestShotUrl,
                          label:
                            domain.latest_screenshot_event === 'recovered'
                              ? 'ONLINE Recovery Screenshot'
                              : domain.latest_screenshot_event === 'offline'
                              ? 'OFFLINE Incident Screenshot'
                              : 'Website Screenshot',
                          timestamp: domain.latest_screenshot_at ?? null,
                        })
                      }
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-semibold text-slate-200 hover:bg-slate-700 hover:text-white"
                    >
                      View Full Screen
                    </button>
                  )}
                  {domain.latest_screenshot_at && (
                    <span className="text-[11px] text-slate-500">
                      {formatTimestampShort(domain.latest_screenshot_at, timeZone)} {timeZone.id}
                    </span>
                  )}
                </div>
              </div>
              {latestShotUrl ? (
                <div
                  onClick={() =>
                    setFullScreenShot({
                      url: latestShotUrl,
                      label:
                        domain.latest_screenshot_event === 'recovered'
                          ? 'ONLINE Recovery Screenshot'
                          : domain.latest_screenshot_event === 'offline'
                          ? 'OFFLINE Incident Screenshot'
                          : 'Website Screenshot',
                      timestamp: domain.latest_screenshot_at ?? null,
                    })
                  }
                  className="mt-3 block overflow-hidden rounded-lg border border-slate-800 cursor-pointer group relative"
                >
                  <img
                    src={latestShotUrl}
                    alt={`Latest snapshot for ${domain.name}`}
                    className="max-h-56 w-full object-cover object-top transition-transform duration-300 group-hover:scale-[1.01]"
                  />
                </div>
              ) : (
                <p className="mt-2 text-xs text-slate-400">
                  Screenshot status: {domain.latest_screenshot_status ?? 'unavailable'} — {domain.latest_screenshot_error}
                </p>
              )}
            </div>
          )}

          {/* Optional Custom Health-Check URL & Request Headers */}
          <div className="mt-4 rounded-xl border border-slate-800 bg-slate-950/40 p-4">
            <button
              type="button"
              onClick={() => setShowMonitorCfg((v) => !v)}
              className="flex w-full items-center justify-between text-xs font-semibold text-slate-300 hover:text-white"
            >
              <span className="flex items-center gap-1.5">
                <SlidersHorizontal className="h-3.5 w-3.5 text-primary-400" />
                Health-Check Endpoint &amp; Custom Headers (Optional)
              </span>
              <span className="text-[11px] text-slate-500">
                {domain.health_check_url ? 'Custom URL configured' : showMonitorCfg ? 'Hide' : 'Configure'}
              </span>
            </button>
            {showMonitorCfg && (
              <form onSubmit={handleSaveMonitorConfig} className="mt-3 space-y-3">
                <div>
                  <label className="mb-1 block text-[11px] font-medium text-slate-400">
                    Custom Health-Check URL (optional, defaults to {domain.url})
                  </label>
                  <input
                    type="url"
                    value={healthCheckUrlDraft}
                    onChange={(e) => setHealthCheckUrlDraft(e.target.value)}
                    placeholder={`https://${domain.name}/health`}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white placeholder-slate-500 outline-none focus:border-primary-500"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] font-medium text-slate-400">
                    Legitimate Custom Request Headers (JSON object, optional)
                  </label>
                  <textarea
                    rows={3}
                    value={customHeadersDraft}
                    onChange={(e) => setCustomHeadersDraft(e.target.value)}
                    placeholder={'{\n  "Accept": "text/html,application/xhtml+xml"\n}'}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-white placeholder-slate-500 outline-none focus:border-primary-500"
                  />
                </div>
                {cfgAck && (
                  <p className={`text-xs ${cfgAck.ok ? 'text-accent-400' : 'text-error-400'}`}>
                    {cfgAck.text}
                  </p>
                )}
                <button
                  type="submit"
                  disabled={cfgSaving}
                  className="rounded-lg bg-primary-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-primary-700 disabled:opacity-50"
                >
                  {cfgSaving ? 'Saving...' : 'Save Monitor Settings'}
                </button>
              </form>
            )}
          </div>

          {/* Domain-specific alert email */}
          <form
            onSubmit={handleSaveDomainEmail}
            className={`mt-5 rounded-xl border p-4 ${
              alertsLocked
                ? 'border-slate-700/70 bg-slate-900/50 opacity-70'
                : 'border-slate-800 bg-slate-950/50'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-300">
                {alertsLocked ? (
                  <Lock className="h-3.5 w-3.5 text-slate-400" />
                ) : (
                  <Mail className="h-3.5 w-3.5 text-primary-400" />
                )}
                Domain Alert Email
                {alertsLocked && (
                  <span className="rounded bg-slate-700 px-1.5 py-0.5 text-[10px] font-semibold text-slate-300">
                    Paused at limit
                  </span>
                )}
              </div>
              <span className="text-[11px] text-slate-500">
                {domain.alert_email
                  ? `Custom override: ${domain.alert_email}`
                  : `Fallback: ${consoleAlertEmail || profile?.email || 'account email'}`}
              </span>
            </div>
            <div className="mt-2.5 flex flex-col gap-2 sm:flex-row">
              <input
                type="email"
                disabled={alertsLocked}
                value={domainEmailDraft}
                onChange={(e) => { setDomainEmailDraft(e.target.value); setEmailDirty(true); }}
                placeholder={consoleAlertEmail || profile?.email || 'alerts@yourcompany.com'}
                aria-label="Domain Alert Email"
                className="min-w-0 flex-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white placeholder-slate-500 outline-none transition-colors focus:border-primary-500 disabled:cursor-not-allowed disabled:opacity-50"
              />
              {alertsLocked ? (
                <button
                  type="button"
                  onClick={() => onUpgradeLimit?.()}
                  className="rounded-lg border border-gold-500/40 bg-gold-500/15 px-3.5 py-2 text-xs font-semibold text-gold-300 transition-colors hover:bg-gold-500/25"
                >
                  Upgrade to Paid (Up to 50)
                </button>
              ) : (
                <button
                  type="submit"
                  disabled={emailSaving || !emailDirty}
                  className="rounded-lg bg-primary-600 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {emailSaving ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : emailSaved ? 'Saved' : domainEmailDraft.trim() ? 'Save & Confirm' : 'Use Default'}
                </button>
              )}
            </div>
            {emailAck && (
              <div
                role="status"
                className={`mt-2 flex items-start gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs ${
                  emailAck.ok
                    ? 'border-accent-500/30 bg-accent-500/10 text-accent-300'
                    : 'border-warning-500/30 bg-warning-500/10 text-warning-300'
                }`}
              >
                {emailAck.ok ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" /> : <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />}
                <span className="break-words">{emailAck.text}</span>
              </div>
            )}
            <p className="mt-1.5 text-[11px] text-slate-500">
              Uptime transitions and brand abuse findings for {domain.name} go here. Leave blank to use your console alert email.
            </p>
          </form>

          <div className="mt-6">
            <div className="mb-3 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">Check History</h3>
              <span className="text-xs text-slate-500">{checks.length} records</span>
            </div>

            {loading ? (
              <div className="flex items-center justify-center py-8">
                <div className="h-6 w-6 animate-spin rounded-full border-2 border-slate-700 border-t-primary-400" />
              </div>
            ) : checks.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-950/50 py-8 text-center text-sm text-slate-500">
                No checks recorded yet. Run a check to see history.
              </div>
            ) : (
              <div className="max-h-72 space-y-1.5 overflow-y-auto pr-1">
                {checks.map((check) => {
                  const hasHttp = check.status_code !== null && check.status_code !== undefined;
                  const isReachable =
                    check.transport_availability === 'REACHABLE' ||
                    check.network_status === 'ONLINE' ||
                    hasHttp ||
                    check.status === 'up';
                  const isHealthy2xx = hasHttp ? (check.status_code! >= 200 && check.status_code! < 300) : check.status === 'up';
                  return (
                  <div
                    key={check.id}
                    className="flex items-center justify-between rounded-lg border border-slate-800/50 bg-slate-950/30 px-3 py-2.5"
                  >
                    <div className="flex items-center gap-3">
                      <div
                        className={`h-2 w-2 rounded-full ${
                          !isReachable ? 'bg-error-500' : isHealthy2xx ? 'bg-accent-500' : 'bg-warning-500'
                        }`}
                      />
                      <div>
                        <div className="flex items-center gap-2 text-sm text-white">
                          <span className="font-medium">{isReachable ? 'REACHABLE' : 'UNREACHABLE'}</span>
                          {check.status_code && (
                            <span
                              className={`font-mono text-xs font-semibold ${
                                getHttpStatusBadgeStyle(check.status_code).textClass
                              }`}
                            >
                              HTTP {check.status_code}
                            </span>
                          )}
                          {check.http_classification && check.http_classification !== 'NO_HTTP_RESPONSE' && (
                            <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-mono text-slate-300">
                              {check.http_classification}
                            </span>
                          )}
                        </div>
                        {check.error && (
                          <p className={`text-xs ${isReachable ? 'text-amber-400/90' : 'text-error-400/80'}`}>{check.error}</p>
                        )}
                      </div>
                    </div>
                    <div className="flex items-center gap-4 text-xs text-slate-500">
                      {check.response_time_ms !== null && (
                        <span className="font-mono">{formatResponseTime(check.response_time_ms)}</span>
                      )}
                      <span>{formatRelativeTime(check.checked_at)}</span>
                      <span className="font-mono dark:text-slate-600 text-slate-400" title="Exact timestamp">
                        {formatTimestampShort(check.checked_at, timeZone)}
                      </span>
                    </div>
                  </div>
                );
                })}
              </div>
            )}
          </div>
          {/* Downtime timeline */}
          <div className="mt-6">
            <div className="mb-3 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">Downtime Timeline</h3>
              <span className="text-xs text-slate-500">{downtimePeriods.length} event{downtimePeriods.length === 1 ? '' : 's'}</span>
            </div>

            {downtimePeriods.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-950/50 py-8 text-center text-sm text-accent-400">
                No downtime detected — domain has been operational throughout recorded history.
              </div>
            ) : (
              <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
                {downtimePeriods.map((period, i) => (
                  <div
                    key={i}
                    className="rounded-lg border border-error-500/20 bg-error-500/5 px-3 py-3"
                  >
                    <div className="flex items-center gap-2">
                      <div className="h-2 w-2 rounded-full bg-error-500" />
                      {period.isOngoing && (
                        <span className="rounded bg-error-500/20 px-1.5 py-0.5 text-xs font-bold text-error-400">ONGOING</span>
                      )}
                      <span className="text-sm font-medium text-error-400">
                        {formatDuration(period.durationSeconds)} downtime
                      </span>
                    </div>
                    <div className="mt-1.5 flex flex-col gap-0.5 text-xs text-slate-400">
                      <span className="font-mono">
                        Down: {formatTimestampShort(period.startTime, timeZone)} {timeZone.id}
                      </span>
                      {period.endTime ? (
                        <span className="font-mono">
                          Recovered: {formatTimestampShort(period.endTime, timeZone)} {timeZone.id}
                        </span>
                      ) : (
                        <span className="font-mono text-error-400/80">
                          Still down as of {formatTimestampShort(new Date().toISOString(), timeZone)} {timeZone.id}
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* CVE Findings */}
          <div className="mt-6 rounded-xl border border-slate-800 bg-slate-950/40 p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <Bug className="h-4 w-4 text-warning-400" />
                <h3 className="text-sm font-semibold text-white">CVE Intelligence &amp; Findings</h3>
                <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] font-semibold text-slate-300">
                  {cveSummary.total} stored
                </span>
                <span className={`rounded px-2 py-0.5 text-[11px] font-semibold ${cveSummary.freshnessClass}`}>
                  {cveSummary.freshnessLabel}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {cves.length > 0 && (
                  <>
                    <button
                      type="button"
                      onClick={toggleSelectAllCves}
                      className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900/70 px-2.5 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:bg-slate-800"
                    >
                      {allFilteredSelected
                        ? `Clear (${selectedCveIds.size})`
                        : selectedCveIds.size > 0
                        ? `Select All (${selectedCveIds.size} selected)`
                        : 'Select All'}
                    </button>
                    <div className="relative">
                      <button
                        type="button"
                        onClick={() => setCveExportOpen((prev) => !prev)}
                        className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900/70 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800"
                      >
                        <Download className="h-3.5 w-3.5" />
                        {selectedCveIds.size > 0 ? `Export (${selectedCveIds.size})` : 'Export'}
                        <ChevronDown className="h-3 w-3 opacity-70" />
                      </button>
                      {cveExportOpen && (
                        <div className="absolute right-0 z-20 mt-1 w-40 rounded-lg border border-slate-700 bg-slate-900 p-1 shadow-xl">
                          <button
                            type="button"
                            onClick={() => handleCveExport('csv')}
                            className="flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-xs font-medium text-slate-200 hover:bg-slate-800"
                          >
                            <FileTextIcon className="h-3.5 w-3.5 text-slate-400" />
                            Export CSV
                          </button>
                          <button
                            type="button"
                            onClick={() => handleCveExport('xlsx')}
                            className="flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-xs font-medium text-slate-200 hover:bg-slate-800"
                          >
                            <FileSpreadsheet className="h-3.5 w-3.5 text-emerald-400" />
                            Export XLSX
                          </button>
                        </div>
                      )}
                    </div>
                  </>
                )}
                <button
                  type="button"
                  onClick={handleCveScan}
                  disabled={cveScanning || isGuestDomain}
                  title={isGuestDomain ? 'Create an account to scan for CVEs' : undefined}
                  className="flex items-center gap-1.5 rounded-lg bg-primary-600 px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {cveScanning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
                  {cveScanning ? 'Scanning NVD & KEV...' : 'Scan for CVEs'}
                </button>
              </div>
            </div>

            {/* Summary Metrics */}
            <div className="mb-3 grid grid-cols-2 gap-2 sm:grid-cols-6 text-xs">
              <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2.5">
                <div className="text-[10px] uppercase text-slate-500">Total Stored</div>
                <div className="mt-0.5 text-base font-bold text-white tabular-nums">{cveSummary.total}</div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2.5">
                <div className="text-[10px] uppercase text-error-400">Critical</div>
                <div className="mt-0.5 text-base font-bold text-error-400 tabular-nums">{cveSummary.critical}</div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2.5">
                <div className="text-[10px] uppercase text-warning-400">High</div>
                <div className="mt-0.5 text-base font-bold text-warning-400 tabular-nums">{cveSummary.high}</div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2.5">
                <div className="text-[10px] uppercase text-amber-300">Medium</div>
                <div className="mt-0.5 text-base font-bold text-amber-300 tabular-nums">{cveSummary.medium}</div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2.5">
                <div className="text-[10px] uppercase text-slate-400">Low</div>
                <div className="mt-0.5 text-base font-bold text-slate-300 tabular-nums">{cveSummary.low}</div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2.5">
                <div className="text-[10px] uppercase text-slate-500">Last Scan</div>
                <div className="mt-0.5 truncate text-[11px] font-medium text-slate-200" title={cveSummary.lastScan ?? undefined}>
                  {cveSummary.lastScan ? formatTimestampShort(cveSummary.lastScan, timeZone) : 'Never'}
                </div>
                <div className="truncate text-[10px] text-slate-500" title={cveSummary.sources}>{cveSummary.sources}</div>
              </div>
            </div>

            {cveScanning && (
              <div className="mb-3 flex items-center gap-2 rounded-lg border border-primary-500/20 bg-primary-500/10 px-3 py-2 text-xs text-primary-300">
                <Loader2 className="h-3.5 w-3.5 animate-spin shrink-0" />
                Scan started — inspecting server headers, querying NIST NVD API v2.0, and checking CISA KEV catalog...
              </div>
            )}

            {cveScanResult && (
              <div className="mb-3 rounded-lg border border-accent-500/30 bg-accent-500/10 px-3 py-2.5 text-xs text-accent-300 space-y-1">
                <div className="font-semibold">
                  Scan completed{typeof cveScanResult.duration_ms === 'number' ? ` (${(cveScanResult.duration_ms / 1000).toFixed(1)}s)` : ''}:{' '}
                  {cveScanResult.retrieved} retrieved · {cveScanResult.new_count} new · {cveScanResult.updated_count} updated · {cveScanResult.unchanged_count} unchanged
                </div>
                {cveScanResult.searched.length > 0 && (
                  <div className="text-[11px] text-slate-300">
                    Queries executed: <span className="font-mono">{cveScanResult.searched.join(', ')}</span>
                  </div>
                )}
                {(cveScanResult.api_errors ?? []).length > 0 && (
                  <div className="text-[11px] text-amber-300">
                    Partial source notice: {cveScanResult.api_errors!.join(' | ')}
                  </div>
                )}
              </div>
            )}

            {cveError && (
              <div className="mb-3 flex items-center gap-2 rounded-lg border border-error-500/20 bg-error-500/10 px-3 py-2 text-xs text-error-400">
                <AlertCircle className="h-3.5 w-3.5 shrink-0" />
                <span>Scan failed: {cveError}</span>
              </div>
            )}

            {/* Search & Filters */}
            {cves.length > 0 && (
              <div className="mb-3 flex flex-col gap-2 sm:flex-row sm:items-center">
                <input
                  type="text"
                  value={cveSearch}
                  onChange={(e) => setCveSearch(e.target.value)}
                  placeholder="Search CVE ID, technology, or description..."
                  className="flex-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white placeholder-slate-500 outline-none focus:border-primary-500"
                />
                <select
                  aria-label="CVE severity filter"
                  value={cveSeverityFilter}
                  onChange={(e) => setCveSeverityFilter(e.target.value as typeof cveSeverityFilter)}
                  className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 outline-none focus:border-primary-500"
                >
                  <option value="ALL">All Severities</option>
                  <option value="CRITICAL">Critical</option>
                  <option value="HIGH">High</option>
                  <option value="MEDIUM">Medium</option>
                  <option value="LOW">Low</option>
                </select>
                <select
                  aria-label="CVE date filter"
                  value={cveDateFilter}
                  onChange={(e) => setCveDateFilter(e.target.value as typeof cveDateFilter)}
                  className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 outline-none focus:border-primary-500"
                >
                  <option value="all">All Dates</option>
                  <option value="30d">Published Last 30d</option>
                  <option value="90d">Published Last 90d</option>
                  <option value="365d">Published Last 1y</option>
                </select>
                <select
                  aria-label="CVE freshness filter"
                  value={cveViewFilter}
                  onChange={(e) => setCveViewFilter(e.target.value as typeof cveViewFilter)}
                  className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 outline-none focus:border-primary-500"
                >
                  <option value="all">All Findings ({cves.length})</option>
                  <option value="recent">New / Updated</option>
                  <option value="stored">Stored</option>
                  <option value="kev">CISA KEV Only</option>
                </select>
              </div>
            )}

            {cveLoading ? (
              <div className="flex items-center justify-center py-6">
                <Loader2 className="h-5 w-5 animate-spin text-slate-600" />
              </div>
            ) : cves.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-950/50 py-6 text-center text-sm text-slate-500">
                No CVE findings stored. Run a scan to inspect exposed technologies and query NIST NVD &amp; CISA KEV.
              </div>
            ) : filteredCves.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-950/50 py-6 text-center text-xs text-slate-500">
                No stored CVE findings match the active search or filter criteria.
              </div>
            ) : (
              <div className="max-h-96 space-y-2 overflow-y-auto pr-1">
                {filteredCves.map((cve) => {
                  const scanStamp = cve.last_scanned_at ?? cve.scanned_at;
                  const isStale = scanStamp ? (Date.now() - new Date(scanStamp).getTime()) > 7 * 86400 * 1000 : false;
                  const advisoryLink = cve.advisory_url || (cve.reference_links ?? [])[0] || `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.cve_id)}`;
                  const tierLabel =
                    cve.relevance_tier === 'confirmed_validation_required'
                      ? 'CISA KEV · Validate'
                      : cve.relevance_tier === 'verified_service'
                      ? 'Verified Service'
                      : cve.relevance_tier === 'technology_associated'
                      ? 'Tech-Associated'
                      : 'General Intelligence';
                  const tierStyle =
                    cve.relevance_tier === 'confirmed_validation_required'
                      ? 'bg-error-500/15 text-error-300 ring-1 ring-error-500/30'
                      : cve.relevance_tier === 'verified_service'
                      ? 'bg-warning-500/15 text-warning-300'
                      : cve.relevance_tier === 'technology_associated'
                      ? 'bg-primary-500/15 text-primary-300'
                      : 'bg-slate-800 text-slate-400';

                  return (
                    <div
                      key={cve.id}
                      className={`rounded-lg border px-3 py-2.5 transition-colors ${
                        selectedCveIds.has(cve.id)
                          ? 'border-primary-500/60 bg-primary-500/10'
                          : 'border-slate-800/70 bg-slate-950/40'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <input
                            type="checkbox"
                            checked={selectedCveIds.has(cve.id)}
                            onChange={() => toggleCveSelection(cve.id)}
                            aria-label={`Select ${cve.cve_id}`}
                            className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 accent-primary-500 cursor-pointer"
                          />
                          <span className="font-mono text-sm font-semibold text-white">{cve.cve_id}</span>
                          {cve.severity && (
                            <span
                              className={`rounded px-1.5 py-0.5 text-[11px] font-bold ${
                                cve.severity === 'CRITICAL' ? 'bg-error-500/15 text-error-400'
                                : cve.severity === 'HIGH' ? 'bg-warning-500/15 text-warning-400'
                                : cve.severity === 'MEDIUM' ? 'bg-amber-500/15 text-amber-300'
                                : 'bg-slate-800 text-slate-400'
                              }`}
                            >
                              {cve.severity}{cve.cvss_score !== null ? ` ${cve.cvss_score}` : ''}{cve.cvss_version ? ` (v${cve.cvss_version})` : ''}
                            </span>
                          )}
                          <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${tierStyle}`}>
                            {tierLabel}
                          </span>
                          {cve.cisa_kev && (
                            <span className="rounded bg-error-600/25 px-1.5 py-0.5 text-[10px] font-bold text-error-300">
                              CISA KEV
                            </span>
                          )}
                          {cve.scan_change_type === 'new' && (
                            <span className="rounded bg-accent-500/20 px-1.5 py-0.5 text-[10px] font-bold text-accent-300">NEW</span>
                          )}
                          {cve.scan_change_type === 'updated' && (
                            <span className="rounded bg-primary-500/20 px-1.5 py-0.5 text-[10px] font-bold text-primary-300">UPDATED</span>
                          )}
                          {isStale && (
                            <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-amber-300">STALE</span>
                          )}
                        </div>
                        <div className="text-[11px] font-mono text-slate-500">
                          {cve.published_date ? `Pub ${cve.published_date.slice(0, 10)}` : ''}
                          {cve.last_modified_date ? ` · Mod ${cve.last_modified_date.slice(0, 10)}` : ''}
                        </div>
                      </div>
                      {cve.description && (
                        <p className="mt-1.5 line-clamp-2 text-xs leading-relaxed text-slate-300" title={cve.description}>
                          {cve.description}
                        </p>
                      )}
                      <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
                        <div className="flex flex-wrap items-center gap-3">
                          <span>Source: {cve.data_source ?? 'NIST NVD API v2.0'}</span>
                          {cve.matched_indicator && <span>Match: {cve.matched_indicator}</span>}
                          {scanStamp && <span>Retrieved: {formatTimestampShort(scanStamp, timeZone)}</span>}
                        </div>
                        <a
                          href={advisoryLink}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-primary-400 hover:underline"
                        >
                          Official advisory <ExternalLink className="h-3 w-3" />
                        </a>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Domain Intelligence Panel */}
          <div className="mt-6">
            {isGuestDomain ? (
              <div className="overflow-hidden rounded-xl border border-primary-500/30 bg-gradient-to-br from-slate-900 via-slate-900/95 to-primary-950/30 p-6 shadow-lg">
                <div className="flex flex-col gap-5 sm:flex-row sm:items-center sm:justify-between">
                  <div className="flex items-start gap-4">
                    <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-primary-500/30 bg-primary-500/10 text-primary-400">
                      <Lock className="h-5 w-5" />
                    </div>
                    <div>
                      <h3 className="text-base font-semibold text-white">
                        Create a Free Account to Unlock Full Domain Intelligence
                      </h3>
                      <p className="mt-1 max-w-2xl text-sm leading-relaxed text-slate-300">
                        You are viewing a guest preview of <span className="font-medium text-white">{domain.name}</span>. To access comprehensive security data, historical monitoring, and deep technical diagnostics, create a free DomainPulses account.
                      </p>
                      <div className="mt-3 flex flex-wrap gap-2 text-xs text-slate-300">
                        {['CVE & NVD Scans', 'WHOIS Records', 'SSL/TLS Certificates', 'DNS & Network', 'Port Scan', 'Traceroute', 'Reputation & Threat Intel', 'Brand Abuse Watch', 'Site Preview'].map((item) => (
                          <span
                            key={item}
                            className="inline-flex items-center gap-1 rounded-full border border-slate-700/80 bg-slate-800/70 px-2.5 py-1 text-[11px] font-medium text-slate-200"
                          >
                            <CheckCircle2 className="h-3 w-3 text-emerald-400" />
                            {item}
                          </span>
                        ))}
                      </div>
                    </div>
                  </div>
                  <div className="flex shrink-0 flex-col gap-2 sm:items-end">
                    <button
                      type="button"
                      onClick={() => onOpenAuth?.('signup')}
                      className="inline-flex items-center justify-center gap-2 rounded-lg bg-primary-600 px-4 py-2.5 text-sm font-semibold text-white shadow-md shadow-primary-600/20 transition-colors hover:bg-primary-500"
                    >
                      Create Free Account
                    </button>
                    <button
                      type="button"
                      onClick={() => onOpenAuth?.('login')}
                      className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-700 px-4 py-2 text-xs font-medium text-slate-300 transition-colors hover:bg-slate-800 hover:text-white"
                    >
                      Already have an account? Sign In
                    </button>
                  </div>
                </div>
              </div>
            ) : (
              <DomainIntelPanel
                domain={domain}
                onIntelUpdated={(id, data) => {
                  setHeaderIntel(data);
                  onIntelUpdated?.(id, data);
                }}
              />
            )}
          </div>
        </div>
      </div>

      {showRepModal && (
        <ReputationReportModal
          domain={domain}
          intel={headerIntel}
          badge={headerBadge}
          scanning={repScanning}
          scanError={repScanError}
          onRescan={handleHeaderRescan}
          onClose={() => setShowRepModal(false)}
        />
      )}

      {fullScreenShot && (
        <FullScreenScreenshotModal
          url={fullScreenShot.url}
          domainName={domain.name}
          screenshotType={fullScreenShot.label}
          timestamp={fullScreenShot.timestamp}
          onClose={() => setFullScreenShot(null)}
        />
      )}
    </div>
  );
}

function MetricTile({
  icon,
  label,
  value,
  valueColor = 'text-white',
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
  valueColor?: string;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-4">
      <div className="flex items-center gap-1.5 text-slate-500">
        {icon}
        <span className="text-xs font-medium">{label}</span>
      </div>
      <p className={`mt-2 text-lg font-semibold tabular-nums ${valueColor}`}>{value}</p>
    </div>
  );
}
