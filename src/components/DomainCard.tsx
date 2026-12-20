import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { MoreVertical, Clock, Zap, ShieldCheck, ExternalLink, Building2, Calendar, ShieldAlert, ChevronDown, ChevronUp, Loader2, RefreshCw, ShieldOff, X, Tag, AlertTriangle, Camera, Eye, Wifi, WifiOff, Lock } from 'lucide-react';
import type { Domain, DomainIntel } from '@/lib/supabase';
import { fetchDomainIntel, getCachedDomainIntel, getCachedSignedUrl, getIncidentScreenshotSignedUrl, lookupDomainIntel, captureTestScreenshot } from '@/lib/api';
import { formatRelativeTime, formatResponseTime, formatTimestampShort } from '@/lib/format';
import { deriveSslDisplayState } from '@/lib/sslDisplay';
import { deriveDomainMonitorPresentation, getHttpStatusBadgeStyle } from '@/lib/domainStatus';
import { useApp } from '@/lib/theme';
import { ReputationBadgeBadge, ReputationReportModal } from './ReputationBadge';
import { FullScreenScreenshotModal } from './FullScreenScreenshotModal';
import { ScreenshotLockedModal } from './ScreenshotLockedModal';
import { deriveReputationBadge } from '@/lib/reputation';

interface DomainCardProps {
  domain: Domain;
  onClick: () => void;
  onToggle: (id: string, enabled: boolean) => void;
  onRefresh?: (domain: Domain) => Promise<void>;
  onIntelUpdated?: (domainId: string, intel: DomainIntel) => void;
  selected?: boolean;
  onCheck?: (id: string, checked: boolean) => void;
  onOpenAuth?: (mode?: 'login' | 'signup') => void;
  onRename?: (id: string, newName: string) => void;
  canViewScreenshots?: boolean;
}

export function DomainCard({ domain, onClick, onToggle, onRefresh, onIntelUpdated, selected = false, onCheck, onOpenAuth, onRename, canViewScreenshots = false }: DomainCardProps) {
  const [menuOpen, setMenuOpen] = useState(false);
  const [showParkedModal, setShowParkedModal] = useState(false);
  const [showRepModal, setShowRepModal] = useState(false);
  const [showScreenshotLockedModal, setShowScreenshotLockedModal] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [shotRefreshing, setShotRefreshing] = useState(false);
  const [checkFailed, setCheckFailed] = useState(false);
  const [intel, setIntel] = useState<DomainIntel | null>(() => getCachedDomainIntel(domain.id) ?? null);
  const [intelLoading, setIntelLoading] = useState(false);
  const [intelError, setIntelError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState(false);
  const [recoveryShotUrl, setRecoveryShotUrl] = useState<string | null>(() =>
    canViewScreenshots && domain.recovery_screenshot_path ? getCachedSignedUrl(domain.recovery_screenshot_path) : null,
  );
  const [outageShotUrl, setOutageShotUrl] = useState<string | null>(() =>
    canViewScreenshots && domain.outage_screenshot_path ? getCachedSignedUrl(domain.outage_screenshot_path) : null,
  );
  const readSavedShot = (): { url: string; at: string } | null => {
    if (!canViewScreenshots) return null;
    try {
      const raw = window.localStorage.getItem(`domainpulses_last_shot_${domain.id}`);
      if (!raw) return null;
      const parsed = JSON.parse(raw) as { url?: string; at?: string };
      return parsed?.url ? { url: parsed.url, at: parsed.at ?? '' } : null;
    } catch {
      return null;
    }
  };
  const saveShotLocally = (url: string, at: string) => {
    if (!canViewScreenshots) return;
    try {
      window.localStorage.setItem(`domainpulses_last_shot_${domain.id}`, JSON.stringify({ url, at }));
    } catch {
      // Ignore storage quota errors
    }
  };

  const [fallbackShotUrl, setFallbackShotUrl] = useState<string | null>(() => {
    if (!canViewScreenshots) return null;
    const saved = readSavedShot();
    if (saved?.url) return saved.url;
    return !domain.recovery_screenshot_path && !domain.outage_screenshot_path && domain.latest_screenshot_path
      ? getCachedSignedUrl(domain.latest_screenshot_path)
      : null;
  });
  const [fallbackShotAt, setFallbackShotAt] = useState<string | null>(() => readSavedShot()?.at ?? null);
  const [previewShot, setPreviewShot] = useState<{
    url: string;
    label: string;
    timestamp: string | null;
    incidentRef: string | null;
  } | null>(null);
  const [fullScreenShot, setFullScreenShot] = useState<{
    url: string;
    label: string;
    timestamp: string | null;
  } | null>(null);
  const [activeShotTab, setActiveShotTab] = useState<'recovery' | 'outage' | 'auto'>('auto');
  const autoLoadedRef = useRef(false);
  const domainRef = useRef(domain);
  domainRef.current = domain;
  const { timeZone } = useApp();
  const sslState = deriveSslDisplayState(domain, intel, {
    loading: intelLoading || refreshing,
    error: intelError,
    timeZone,
  });

  useEffect(() => {
    let active = true;
    setIntelError(null);
    (async () => {
      const target = domainRef.current;
      try {
        const data = await fetchDomainIntel(target.id);
        if (!active) return;
        setIntel(data);

        // Auto-load intelligence for newly added domains (<60s) or legacy cached rows
        // missing SSL / parked-check data or still holding retired APIVoid v1 404 errors.
        const createdMs = new Date(target.created_at).getTime();
        const isNewlyAdded = !Number.isNaN(createdMs) && Date.now() - createdMs < 60_000;
        const isStaleLegacyIntel = Boolean(
          data && (
            !data.ssl_info ||
            !data.parked_check ||
            /APIVoid error 404/i.test(data.parked_check?.error ?? '')
          ),
        );
        if (((!data && isNewlyAdded) || isStaleLegacyIntel) && !autoLoadedRef.current && !target.id.startsWith('guest-')) {
          setIntelLoading(true);
          try {
            const fresh = await lookupDomainIntel(target, { force: isStaleLegacyIntel });
            autoLoadedRef.current = true;
            if (active) {
              setIntel(fresh);
              onIntelUpdated?.(target.id, fresh);
            }
          } catch (err) {
            if (active) setIntelError(err instanceof Error ? err.message : 'Intelligence scan failed');
          } finally {
            if (active) setIntelLoading(false);
          }
        }
      } catch {
        /* card shows Load domain info fallback */
      }
    })();
    return () => { active = false; };
  }, [domain.id, domain.reputation_badge, domain.parked_checked_at, onIntelUpdated]);

  useEffect(() => {
    if (!canViewScreenshots) {
      setRecoveryShotUrl(null);
      setOutageShotUrl(null);
      setFallbackShotUrl(null);
      setPreviewShot(null);
      setFullScreenShot(null);
      return;
    }
    let active = true;
    const recPath = domain.recovery_screenshot_path?.trim() || null;
    const outPath = domain.outage_screenshot_path?.trim() || null;
    const latestPath = domain.latest_screenshot_path?.trim() || null;

    (async () => {
      try {
        const [recUrl, outUrl] = await Promise.all([
          recPath ? getIncidentScreenshotSignedUrl(recPath) : Promise.resolve(null),
          outPath ? getIncidentScreenshotSignedUrl(outPath) : Promise.resolve(null),
        ]);
        const fbUrl = !recPath && !outPath && latestPath
          ? await getIncidentScreenshotSignedUrl(latestPath)
          : null;
        if (active) {
          setRecoveryShotUrl(recUrl);
          setOutageShotUrl(outUrl);
          setFallbackShotUrl(fbUrl);
        }
      } catch {
        if (active) {
          setRecoveryShotUrl(null);
          setOutageShotUrl(null);
          setFallbackShotUrl(null);
        }
      }
    })();
    return () => { active = false; };
  }, [canViewScreenshots, domain.id, domain.recovery_screenshot_path, domain.outage_screenshot_path, domain.latest_screenshot_path]);

  const executeIntelLookup = async (force = true) => {
    if (domain.id.startsWith('guest-')) return;
    setIntelLoading(true);
    setIntelError(null);
    try {
      const data = await lookupDomainIntel(domain, { force });
      autoLoadedRef.current = true;
      setIntel(data);
      onIntelUpdated?.(domain.id, data);
    } catch (err) {
      setIntelError(err instanceof Error ? err.message : 'Intelligence scan failed');
    } finally {
      setIntelLoading(false);
    }
  };

  const runIntelLookup = async (e: React.MouseEvent) => {
    e.stopPropagation();
    await executeIntelLookup(Boolean(intel || intelError));
  };

  const repBadge = deriveReputationBadge(intel, domain.reputation_badge, intelLoading || refreshing);

  const openScreenshotLocked = (e: React.MouseEvent) => {
    e.stopPropagation();
    setShowScreenshotLockedModal(true);
  };

  const handleRefreshScreenshot = async (e: React.MouseEvent) => {
    e.stopPropagation();
    if (!canViewScreenshots || shotRefreshing) return;
    setShotRefreshing(true);
    try {
      // Run server-side check-domains (works for all authenticated users, not just admins)
      // to capture and store the screenshot via the configured screenshot provider API.
      if (onRefresh) {
        await onRefresh(domain);
      } else {
        const shotRes = await captureTestScreenshot({ url: domain.url, format: 'png', fullPage: false });
        if (shotRes?.ok && shotRes.test_capture?.image_data_url) {
          const freshUrl = shotRes.test_capture.image_data_url;
          const nowIso = new Date().toISOString();
          setFallbackShotUrl(freshUrl);
          setFallbackShotAt(nowIso);
          saveShotLocally(freshUrl, nowIso);
        }
      }
    } catch {
      // Preserve existing screenshot on failure
    } finally {
      setShotRefreshing(false);
    }
  };

  const handleRefresh = async (e: React.MouseEvent) => {
    e.stopPropagation();
    if (!onRefresh) return;
    setRefreshing(true);
    setCheckFailed(false);
    try {
      if (canViewScreenshots) {
        const [shotRes] = await Promise.allSettled([
          captureTestScreenshot({ url: domain.url, format: 'png', fullPage: false }),
          onRefresh(domain),
        ]);
        if (shotRes.status === 'fulfilled' && shotRes.value?.ok && shotRes.value.test_capture?.image_data_url) {
          const freshUrl = shotRes.value.test_capture.image_data_url;
          const nowIso = new Date().toISOString();
          setFallbackShotUrl(freshUrl);
          setFallbackShotAt(nowIso);
          saveShotLocally(freshUrl, nowIso);
        }
      } else {
        await onRefresh(domain);
      }
    } catch {
      setCheckFailed(true);
    } finally {
      setRefreshing(false);
    }
  };

  const parkedInfo = intel?.parked_check;
  const parkedReasonText = parkedInfo?.reason ?? domain.parked_reason;
  const showForSale =
    parkedInfo?.is_for_sale === true ||
    (domain as Domain & { is_for_sale?: boolean | null }).is_for_sale === true ||
    /for sale|marketplace|dan\.com|afternic|sedo|hugedomains/i.test(parkedReasonText ?? '');
  // A flagged parked/for-sale domain stays flagged even if the page answers HTTP 200 —
  // parking servers happily serve HTTP 200 for "this domain is for sale" pages.
  const showParked = parkedInfo?.is_parked === true || (domain.is_parked === true && parkedInfo?.is_parked !== false);

  const monitor = deriveDomainMonitorPresentation(domain, { showParked, showForSale });

  const whois = intel?.whois;
  const rep = intel?.reputation;
  const isMalicious = rep && rep.malicious > 0;

  return (
    <div
      onClick={onClick}
      className={`group relative cursor-pointer overflow-hidden rounded-2xl border bg-[#0a1220]/80 p-3 backdrop-blur-md transition-all duration-200 hover:bg-[#0d1729]/90 ${
        selected
          ? 'border-cyan-400/80 ring-1 ring-cyan-400/40 shadow-[0_0_24px_-8px_rgba(34,211,238,0.45)]'
          : 'border-slate-700/70 hover:border-cyan-500/50 hover:shadow-[0_0_22px_-10px_rgba(34,211,238,0.35)]'
      }`}
    >
      <div
        className={`pointer-events-none absolute inset-x-0 top-0 h-[2px] ${
          !domain.enabled
            ? 'bg-gradient-to-r from-transparent via-amber-400/70 to-transparent'
            : 'bg-gradient-to-r from-transparent via-cyan-400/70 to-emerald-400/70'
        }`}
      />
      {onCheck && (
        <div className="absolute left-3 top-3 z-10" onClick={(e) => e.stopPropagation()}>
          <input
            type="checkbox"
            checked={selected}
            onChange={(e) => onCheck(domain.id, e.target.checked)}
            onClick={(e) => e.stopPropagation()}
            className="h-4 w-4 cursor-pointer rounded border-slate-600 bg-slate-800 accent-primary-600"
            aria-label={`Select ${domain.name}`}
          />
        </div>
      )}
      <div className="flex items-start justify-between gap-2">
        <div className={`flex min-w-0 flex-1 items-start gap-2.5 ${onCheck ? 'pl-6' : ''}`}>
          <div className="relative mt-1.5 shrink-0">
            <div className={`h-3 w-3 rounded-full ${monitor.dot} ${monitor.isOffline ? 'animate-pulse-ring' : ''}`} />
            {monitor.isHealthy && (
              <div className={`absolute inset-0 h-3 w-3 rounded-full ${monitor.dot} opacity-40 blur-sm`} />
            )}
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <h3 className="break-words font-semibold leading-snug text-white" title={domain.name}>{domain.name}</h3>
              {domain.id.startsWith('guest-') ? (
                domain.reputation_badge === 'CLEAN' || domain.reputation_badge === 'MALICIOUS' || domain.reputation_badge === 'SUSPICIOUS' ? (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onOpenAuth?.('signup');
                    }}
                    className="inline-flex shrink-0 items-center gap-1 text-[10px] font-medium transition-opacity hover:opacity-90"
                    title="Create a free account for full threat & reputation report"
                  >
                    {typeof (domain as Domain & { rep_harmless?: number | null }).rep_harmless === 'number' && (
                      <span className="rounded-md bg-emerald-500/15 px-1.5 py-0.5 text-emerald-400 ring-1 ring-emerald-500/30">
                        clean {(domain as Domain & { rep_harmless?: number | null }).rep_harmless}
                      </span>
                    )}
                    {typeof (domain as Domain & { rep_malicious?: number | null }).rep_malicious === 'number' &&
                      ((domain as Domain & { rep_malicious?: number | null }).rep_malicious ?? 0) > 0 && (
                        <span className="rounded-md bg-red-500/15 px-1.5 py-0.5 text-red-400 ring-1 ring-red-500/30">
                          malicious {(domain as Domain & { rep_malicious?: number | null }).rep_malicious}
                        </span>
                      )}
                  </button>
                ) : null
              ) : (
                intel?.reputation ? (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      setShowRepModal(true);
                    }}
                    className="inline-flex shrink-0 items-center gap-1 text-[10px] font-medium transition-opacity hover:opacity-90"
                  >
                    <span className="rounded-md bg-emerald-500/15 px-1.5 py-0.5 text-emerald-400 ring-1 ring-emerald-500/30">
                      clean {intel.reputation.harmless ?? 0}
                    </span>
                    {(intel.reputation.malicious ?? 0) > 0 && (
                      <span className="rounded-md bg-red-500/15 px-1.5 py-0.5 text-red-400 ring-1 ring-red-500/30">
                        malicious {intel.reputation.malicious}
                      </span>
                    )}
                  </button>
                ) : (
                  (repBadge === 'CLEAN' || repBadge === 'MALICIOUS' || repBadge === 'SUSPICIOUS') && (
                    <ReputationBadgeBadge
                      badge={repBadge}
                      size="sm"
                      onClick={() => setShowRepModal(true)}
                    />
                  )
                )
              )}
              {showParked && (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    setShowParkedModal(true);
                  }}
                  className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-md bg-warning-500/15 px-1.5 py-0.5 text-[10px] font-bold tracking-wide text-warning-700 dark:text-warning-400 ring-1 ring-warning-500/30 transition-transform hover:scale-105"
                  title="Parked domain — click for details"
                >
                  <ShieldOff className="h-3 w-3 shrink-0" />
                  <span>Parked</span>
                </button>
              )}
              {showForSale && (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    setShowParkedModal(true);
                  }}
                  className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-md bg-indigo-500/15 px-1.5 py-0.5 text-[10px] font-bold tracking-wide text-indigo-700 dark:text-indigo-300 ring-1 ring-indigo-500/30 transition-transform hover:scale-105"
                  title="Domain is listed for sale — click for details"
                >
                  <Tag className="h-3 w-3 shrink-0" />
                  <span>On Sale</span>
                </button>
              )}
            </div>
            <div className="mt-0.5 flex flex-wrap items-center gap-1 text-xs text-slate-500">
              {domain.enabled && <span className={monitor.text}>{monitor.label}</span>}
              {monitor.httpLabel && (
                <span className={`font-semibold ${getHttpStatusBadgeStyle(domain.last_status_code).textClass}`}>
                  {domain.enabled ? `· ${monitor.httpLabel}` : monitor.httpLabel}
                </span>
              )}
            </div>
          </div>
        </div>

        <div className="relative flex shrink-0 items-center gap-1">
          {refreshing ? (
            <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-md bg-blue-500/15 px-1.5 py-0.5 text-[10px] font-semibold tracking-wide text-blue-400 ring-1 ring-blue-500/35">
              <span className="h-1.5 w-1.5 rounded-full bg-blue-400 animate-pulse" />
              CHECKING
            </span>
          ) : checkFailed ? (
            <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-md bg-red-500/15 px-1.5 py-0.5 text-[10px] font-semibold tracking-wide text-red-400 ring-1 ring-red-500/35">
              <span className="h-1.5 w-1.5 rounded-full bg-red-400" />
              CHECK FAILED
            </span>
          ) : domain.id.startsWith('guest-') || selected ? null : !domain.enabled ? (
            <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-md bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold tracking-wide text-amber-400 ring-1 ring-amber-500/35">
              <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
              PAUSED
            </span>
          ) : (
            <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-md bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold tracking-wide text-emerald-400 ring-1 ring-emerald-500/35">
              <span className="relative flex h-1.5 w-1.5">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-emerald-400" />
              </span>
              MONITORING
            </span>
          )}
          {onRefresh && (
            <button
              onClick={handleRefresh}
              disabled={refreshing}
              title="Refresh this domain's checks and intelligence"
              className="flex h-8 w-8 items-center justify-center rounded-lg text-slate-500 transition-colors hover:bg-slate-800 hover:text-slate-300 disabled:opacity-50"
            >
              <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />
            </button>
          )}
          <button
            onClick={(e) => {
              e.stopPropagation();
              setMenuOpen((v) => !v);
            }}
            className="flex h-8 w-8 items-center justify-center rounded-lg text-slate-500 transition-colors hover:bg-slate-800 hover:text-slate-300"
          >
            <MoreVertical className="h-4 w-4" />
          </button>
          {menuOpen && (
            <>
              <div className="fixed inset-0 z-10" onClick={(e) => { e.stopPropagation(); setMenuOpen(false); }} />
              <div className="absolute right-0 top-9 z-20 w-40 rounded-lg border border-slate-700 bg-slate-900 py-1 shadow-xl">
                <a
                  href={domain.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  onClick={(e) => e.stopPropagation()}
                  className="flex items-center gap-2 px-3 py-2 text-sm text-slate-300 hover:bg-slate-800"
                >
                  <ExternalLink className="h-3.5 w-3.5" /> Visit site
                </a>
                {onRename && (
                  <button
                    type="button"
                    onClick={() => {
                      setMenuOpen(false);
                      const entered = window.prompt('Rename domain:', domain.name);
                      const cleaned = (entered ?? '').replace(/^https?:\/\//i, '').replace(/\/.*$/, '').trim().toLowerCase();
                      if (cleaned && cleaned !== domain.name.toLowerCase()) {
                        onRename(domain.id, cleaned);
                      }
                    }}
                    className="flex w-full items-center gap-2 px-3 py-2 text-left text-sm text-slate-300 hover:bg-slate-800"
                  >
                    Rename domain
                  </button>
                )}
                <button
                  onClick={(e) => {
                    e.stopPropagation();
                    onToggle(domain.id, !domain.enabled);
                    setMenuOpen(false);
                  }}
                  className="flex w-full items-center gap-2 px-3 py-2 text-sm text-slate-300 hover:bg-slate-800"
                >
                  {domain.enabled ? 'Pause monitoring' : 'Resume monitoring'}
                </button>
              </div>
            </>
          )}
        </div>
      </div>

      <div className="mt-2 grid grid-cols-3 gap-2">
        <div className="rounded-lg bg-slate-950/40 px-2.5 py-2">
          <div className="flex items-center gap-1 text-xs text-slate-500">
            <Zap className="h-3 w-3" />
            <span>Response</span>
          </div>
          <p className="mt-0.5 text-sm font-medium text-white tabular-nums">
            {formatResponseTime(domain.last_response_time_ms)}
          </p>
        </div>
        <div className="rounded-lg bg-slate-950/40 px-2.5 py-2">
          <div className="flex items-center gap-1 text-xs text-slate-500">
            <Clock className="h-3 w-3" />
            <span>Last check</span>
          </div>
          <p className="mt-0.5 text-sm font-medium text-white">
            {formatRelativeTime(domain.last_checked_at)}
          </p>
        </div>
        <div className="rounded-lg bg-slate-950/40 px-2.5 py-2">
          <div className="flex items-center gap-1 text-xs text-slate-500">
            {sslState.kind === 'active' ? (
              <ShieldCheck className="h-3.5 w-3.5 text-accent-400" />
            ) : sslState.kind === 'expiring_soon' ? (
              <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
            ) : sslState.kind === 'expired' || sslState.kind === 'no_ssl' ? (
              <ShieldOff className="h-3.5 w-3.5 text-error-400" />
            ) : sslState.kind === 'failed' ? (
              <AlertTriangle className="h-3.5 w-3.5 text-error-400" />
            ) : (
              <Loader2 className="h-3.5 w-3.5 animate-spin text-slate-400" />
            )}
            <span>SSL</span>
          </div>
          <div className="mt-0.5 flex items-center gap-1.5 overflow-hidden whitespace-nowrap">
            <span
              className={`inline-flex shrink-0 items-center rounded-md px-1.5 py-0.5 text-[10px] font-semibold leading-tight ${
                sslState.kind === 'active'
                  ? 'bg-accent-500/15 text-accent-600 dark:text-accent-400'
                  : sslState.kind === 'expiring_soon'
                  ? 'bg-amber-500/15 text-amber-600 dark:text-amber-300'
                  : sslState.kind === 'expired' || sslState.kind === 'no_ssl' || sslState.kind === 'failed'
                  ? 'bg-error-500/15 text-error-600 dark:text-error-400'
                  : 'bg-slate-500/15 text-slate-500 dark:text-slate-400'
              }`}
            >
              {sslState.badge}
            </span>
            {(sslState.kind === 'active' || sslState.kind === 'expiring_soon') && sslState.subtext && (
              <span
                className={`truncate text-sm font-medium tabular-nums ${
                  sslState.kind === 'active'
                    ? 'text-accent-500 dark:text-accent-400'
                    : 'text-amber-500 dark:text-amber-300'
                }`}
              >
                {sslState.subtext}
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Compact Network/HTTP Layer + Screenshot Quick Triggers */}
      <div className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800/70 bg-slate-950/50 px-2.5 py-1.5 text-[11px]">
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`inline-flex items-center gap-1 font-semibold ${
              monitor.transportAvailability === 'REACHABLE'
                ? 'text-accent-400'
                : monitor.transportAvailability === 'UNREACHABLE'
                ? 'text-error-400'
                : 'text-slate-400'
            }`}
            title="Independent Transport Availability (REACHABLE / UNREACHABLE / UNKNOWN)"
          >
            {monitor.transportAvailability === 'UNREACHABLE' ? <WifiOff className="h-3 w-3" /> : <Wifi className="h-3 w-3" />}
            {monitor.transportAvailability}
          </span>
          <span className="text-slate-600">·</span>
          <span className={`font-semibold ${monitor.text}`} title={monitor.diagnosticNote ?? undefined}>
            {monitor.httpClassification}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {!canViewScreenshots ? (
            <button
              type="button"
              onClick={openScreenshotLocked}
              className="inline-flex items-center gap-1 rounded bg-amber-500/15 px-2 py-0.5 font-semibold text-amber-300 ring-1 ring-amber-500/30 transition-colors hover:bg-amber-500/25"
              title="Screenshot viewing is locked on free accounts"
            >
              <Lock className="h-3 w-3" />
              Live State
            </button>
          ) : (
            <>
              {recoveryShotUrl && (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    setPreviewShot({
                      url: recoveryShotUrl,
                      label: 'ONLINE Recovery Screenshot',
                      timestamp: domain.recovery_screenshot_at ?? domain.latest_screenshot_at ?? null,
                      incidentRef: domain.recovery_incident_ref ?? null,
                    });
                  }}
                  className="inline-flex items-center gap-1 rounded bg-accent-500/15 px-2 py-0.5 font-semibold text-accent-300 hover:bg-accent-500/25"
                  title="View ONLINE Recovery Screenshot"
                >
                  <Camera className="h-3 w-3" />
                  Recovery Shot
                </button>
              )}
              {outageShotUrl && (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    setPreviewShot({
                      url: outageShotUrl,
                      label: 'OFFLINE Incident Screenshot',
                      timestamp: domain.outage_screenshot_at ?? null,
                      incidentRef: domain.outage_incident_ref ?? null,
                    });
                  }}
                  className="inline-flex items-center gap-1 rounded bg-error-500/15 px-2 py-0.5 font-semibold text-error-300 hover:bg-error-500/25"
                  title="View preserved OFFLINE Incident Screenshot"
                >
                  <Camera className="h-3 w-3" />
                  Outage Shot
                </button>
              )}
              {!recoveryShotUrl && !outageShotUrl && fallbackShotUrl && (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    setPreviewShot({
                      url: fallbackShotUrl,
                      label: domain.latest_screenshot_event === 'recovered'
                        ? 'ONLINE Recovery Screenshot'
                        : domain.latest_screenshot_event === 'offline'
                        ? 'OFFLINE Incident Screenshot'
                        : 'Website Snapshot',
                      timestamp: domain.latest_screenshot_at ?? null,
                      incidentRef: null,
                    });
                  }}
                  className="inline-flex items-center gap-1 rounded bg-primary-500/15 px-2 py-0.5 font-semibold text-primary-300 hover:bg-primary-500/25"
                >
                  <Camera className="h-3 w-3" />
                  Screenshot
                </button>
              )}
              {!recoveryShotUrl && !outageShotUrl && !fallbackShotUrl && (
                <span
                  className={`inline-flex items-center gap-1 rounded px-2 py-0.5 font-semibold ${
                    monitor.isOffline
                      ? 'bg-error-500/15 text-error-300'
                      : monitor.isHealthy
                      ? 'bg-accent-500/15 text-accent-300'
                      : 'bg-slate-500/15 text-slate-300'
                  }`}
                  title="Live domain state viewer (awaiting screenshot capture)"
                >
                  <Camera className="h-3 w-3" />
                  Live State
                </span>
              )}
            </>
          )}
        </div>
      </div>

      {/* Toggle Tab Bar when both screenshots exist */}
      {recoveryShotUrl && outageShotUrl && (
        <div
          className="mt-2.5 flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-950 p-1 text-[11px]"
          onClick={(e) => e.stopPropagation()}
        >
          <button
            type="button"
            onClick={() => setActiveShotTab('recovery')}
            className={`flex-1 rounded-md px-2 py-1 font-semibold transition-colors ${
              (activeShotTab === 'recovery' || activeShotTab === 'auto')
                ? 'bg-accent-500/20 text-accent-300'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            ONLINE Recovery Screenshot
          </button>
          <button
            type="button"
            onClick={() => setActiveShotTab('outage')}
            className={`flex-1 rounded-md px-2 py-1 font-semibold transition-colors ${
              activeShotTab === 'outage'
                ? 'bg-error-500/20 text-error-300'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            OFFLINE Screenshot
          </button>
        </div>
      )}

      {/* ONLINE Recovery Screenshot (Active view) */}
      {recoveryShotUrl && (activeShotTab === 'recovery' || activeShotTab === 'auto' || !outageShotUrl) && (
        <div
          onClick={(e) => {
            e.stopPropagation();
            setPreviewShot({
              url: recoveryShotUrl,
              label: 'ONLINE Recovery Screenshot',
              timestamp: domain.recovery_screenshot_at ?? domain.latest_screenshot_at ?? null,
              incidentRef: domain.recovery_incident_ref ?? null,
            });
          }}
          className="mt-2.5 group/shot relative overflow-hidden rounded-xl border border-accent-500/30 bg-slate-950/60"
        >
          <img
            src={recoveryShotUrl}
            alt={`ONLINE Recovery Screenshot for ${domain.name}`}
            className="h-24 w-full object-cover object-top transition-transform duration-300 group-hover/shot:scale-[1.02]"
          />
          <div className="absolute inset-x-0 bottom-0 flex items-center justify-between gap-2 bg-gradient-to-t from-slate-950/95 via-slate-950/75 to-transparent px-2.5 py-1.5 text-[10px] text-slate-200">
            <div className="min-w-0">
              <span className="block truncate font-semibold uppercase tracking-wide text-accent-300">
                ONLINE Recovery Screenshot
              </span>
              {domain.recovery_screenshot_at && (
                <span className="block truncate font-mono text-[9px] text-slate-400">
                  {formatTimestampShort(domain.recovery_screenshot_at, timeZone)}
                  {domain.recovery_incident_ref ? ` · ${domain.recovery_incident_ref}` : ''}
                </span>
              )}
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              {onRefresh && (
                <button
                  type="button"
                  onClick={async (e) => {
                    e.stopPropagation();
                    if (refreshing) return;
                    setRefreshing(true);
                    try {
                      const res = await captureTestScreenshot({ url: domain.url, format: 'png', fullPage: false });
                      if (res?.ok && res.test_capture?.image_data_url) {
                        const freshUrl = res.test_capture.image_data_url;
                        const nowIso = new Date().toISOString();
                        setOutageShotUrl(freshUrl);
                        setFallbackShotUrl(freshUrl);
                        setFallbackShotAt(nowIso);
                      }
                    } catch {
                      // Fall back to regular refresh
                    } finally {
                      await onRefresh(domain).catch(() => {});
                      setRefreshing(false);
                    }
                  }}
                  disabled={refreshing}
                  className="inline-flex items-center gap-1 rounded bg-slate-800/90 px-1.5 py-0.5 text-[10px] font-semibold text-slate-200 hover:bg-slate-700 disabled:opacity-50"
                  title="Capture fresh live screenshot"
                >
                  <RefreshCw className={`h-2.5 w-2.5 ${refreshing ? 'animate-spin' : ''}`} />
                  Refresh
                </button>
              )}
              <button
                type="button"
                onClick={handleRefreshScreenshot}
                disabled={shotRefreshing}
                title="Refresh screenshot"
                className="inline-flex items-center gap-1 rounded bg-slate-800/90 px-1.5 py-0.5 text-[10px] font-semibold text-slate-200 hover:bg-slate-700 disabled:opacity-50"
              >
                <RefreshCw className={`h-2.5 w-2.5 ${shotRefreshing ? 'animate-spin' : ''}`} />
                Refresh
              </button>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setFullScreenShot({
                    url: recoveryShotUrl,
                    label: 'ONLINE Recovery Screenshot',
                    timestamp: domain.recovery_screenshot_at ?? domain.latest_screenshot_at ?? null,
                  });
                }}
                className="inline-flex items-center gap-1 rounded bg-slate-800/90 px-1.5 py-0.5 text-[10px] font-semibold text-slate-200 hover:bg-slate-700"
              >
                View Full Screen
              </button>
              <span className="inline-flex items-center gap-1 text-primary-300">
                <Eye className="h-3 w-3" />
              </span>
            </div>
          </div>
        </div>
      )}

      {/* Preserved OFFLINE Screenshot (Active view when switched or standalone) */}
      {outageShotUrl && (activeShotTab === 'outage' || !recoveryShotUrl) && (
        <div
          onClick={(e) => {
            e.stopPropagation();
            setPreviewShot({
              url: outageShotUrl,
              label: 'OFFLINE Incident Screenshot',
              timestamp: domain.outage_screenshot_at ?? null,
              incidentRef: domain.outage_incident_ref ?? null,
            });
          }}
          className="mt-2.5 group/shot relative overflow-hidden rounded-xl border border-error-500/30 bg-slate-950/60"
        >
          <img
            src={outageShotUrl}
            alt={`OFFLINE Screenshot for ${domain.name}`}
            className="h-24 w-full object-cover object-top transition-transform duration-300 group-hover/shot:scale-[1.02]"
          />
          <div className="absolute inset-x-0 bottom-0 flex items-center justify-between gap-2 bg-gradient-to-t from-slate-950/95 via-slate-950/75 to-transparent px-2.5 py-1.5 text-[10px] text-slate-200">
            <div className="min-w-0">
              <span className="block truncate font-semibold uppercase tracking-wide text-error-300">
                OFFLINE Screenshot
              </span>
              {domain.outage_screenshot_at && (
                <span className="block truncate font-mono text-[9px] text-slate-400">
                  {formatTimestampShort(domain.outage_screenshot_at, timeZone)}
                  {domain.outage_incident_ref ? ` · ${domain.outage_incident_ref}` : ''}
                </span>
              )}
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              {onRefresh && (
                <button
                  type="button"
                  onClick={async (e) => {
                    e.stopPropagation();
                    if (refreshing) return;
                    setRefreshing(true);
                    try {
                      const res = await captureTestScreenshot({ url: domain.url, format: 'png', fullPage: false });
                      if (res?.ok && res.test_capture?.image_data_url) {
                        const freshUrl = res.test_capture.image_data_url;
                        const nowIso = new Date().toISOString();
                        setOutageShotUrl(freshUrl);
                        setFallbackShotUrl(freshUrl);
                        setFallbackShotAt(nowIso);
                      }
                    } catch {
                      // Fall back to regular refresh
                    } finally {
                      await onRefresh(domain).catch(() => {});
                      setRefreshing(false);
                    }
                  }}
                  disabled={refreshing}
                  className="inline-flex items-center gap-1 rounded bg-slate-800/90 px-1.5 py-0.5 text-[10px] font-semibold text-slate-200 hover:bg-slate-700 disabled:opacity-50"
                  title="Capture fresh live screenshot"
                >
                  <RefreshCw className={`h-2.5 w-2.5 ${refreshing ? 'animate-spin' : ''}`} />
                  Refresh
                </button>
              )}
              <button
                type="button"
                onClick={handleRefreshScreenshot}
                disabled={shotRefreshing}
                title="Refresh screenshot"
                className="inline-flex items-center gap-1 rounded bg-slate-800/90 px-1.5 py-0.5 text-[10px] font-semibold text-slate-200 hover:bg-slate-700 disabled:opacity-50"
              >
                <RefreshCw className={`h-2.5 w-2.5 ${shotRefreshing ? 'animate-spin' : ''}`} />
                Refresh
              </button>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setFullScreenShot({
                    url: outageShotUrl,
                    label: 'OFFLINE Incident Screenshot',
                    timestamp: domain.outage_screenshot_at ?? null,
                  });
                }}
                className="inline-flex items-center gap-1 rounded bg-slate-800/90 px-1.5 py-0.5 text-[10px] font-semibold text-slate-200 hover:bg-slate-700"
              >
                View Full Screen
              </button>
              <span className="inline-flex items-center gap-1 text-primary-300">
                <Eye className="h-3 w-3" />
              </span>
            </div>
          </div>
        </div>
      )}

      {/* Fallback latest_screenshot_path preview (when no separate recovery/outage path exists) */}
      {!recoveryShotUrl && !outageShotUrl && fallbackShotUrl && (
        <div
          onClick={(e) => {
            e.stopPropagation();
            const label =
              domain.latest_screenshot_event === 'recovered'
                ? 'ONLINE Recovery Screenshot'
                : domain.latest_screenshot_event === 'offline'
                ? 'OFFLINE Incident Screenshot'
                : 'Website Snapshot';
            setPreviewShot({
              url: fallbackShotUrl,
              label,
              timestamp: domain.latest_screenshot_at ?? null,
              incidentRef: null,
            });
          }}
          className={`mt-2.5 group/shot relative overflow-hidden rounded-xl border bg-slate-950/60 ${
            domain.latest_screenshot_event === 'offline'
              ? 'border-error-500/30'
              : domain.latest_screenshot_event === 'recovered'
              ? 'border-accent-500/30'
              : 'border-primary-500/30'
          }`}
        >
          <img
            src={fallbackShotUrl}
            alt={`Website snapshot for ${domain.name}`}
            className="h-24 w-full object-cover object-top transition-transform duration-300 group-hover/shot:scale-[1.02]"
          />
          <div className="absolute inset-x-0 bottom-0 flex items-center justify-between gap-2 bg-gradient-to-t from-slate-950/95 via-slate-950/75 to-transparent px-2.5 py-1.5 text-[10px] text-slate-200">
            <div className="min-w-0">
              <span
                className={`block truncate font-semibold uppercase tracking-wide ${
                  domain.latest_screenshot_event === 'offline'
                    ? 'text-error-300'
                    : domain.latest_screenshot_event === 'recovered'
                    ? 'text-accent-300'
                    : 'text-primary-300'
                }`}
              >
                {domain.latest_screenshot_event === 'recovered'
                  ? 'ONLINE Recovery Screenshot'
                  : domain.latest_screenshot_event === 'offline'
                  ? 'OFFLINE Screenshot'
                  : 'Website Snapshot'}
              </span>
              {(fallbackShotAt ?? domain.latest_screenshot_at) && (
                <span className="block truncate font-mono text-[9px] text-slate-400">
                  {formatTimestampShort((fallbackShotAt ?? domain.latest_screenshot_at)!, timeZone)}
                </span>
              )}
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              {onRefresh && (
                <button
                  type="button"
                  onClick={async (e) => {
                    e.stopPropagation();
                    if (refreshing) return;
                    setRefreshing(true);
                    try {
                      const res = await captureTestScreenshot({ url: domain.url, format: 'png', fullPage: false });
                      if (res?.ok && res.test_capture?.image_data_url) {
                        const freshUrl = res.test_capture.image_data_url;
                        const nowIso = new Date().toISOString();
                        setFallbackShotUrl(freshUrl);
                        setFallbackShotAt(nowIso);
                      }
                    } catch {
                      // Fall back to regular refresh
                    } finally {
                      await onRefresh(domain).catch(() => {});
                      setRefreshing(false);
                    }
                  }}
                  disabled={refreshing}
                  className="inline-flex items-center gap-1 rounded bg-slate-800/90 px-1.5 py-0.5 text-[10px] font-semibold text-slate-200 hover:bg-slate-700 disabled:opacity-50"
                  title="Refresh live status & snapshot"
                >
                  <RefreshCw className={`h-2.5 w-2.5 ${refreshing ? 'animate-spin' : ''}`} />
                  Refresh
                </button>
              )}
              <button
                type="button"
                onClick={handleRefreshScreenshot}
                disabled={shotRefreshing}
                title="Refresh screenshot"
                className="inline-flex items-center gap-1 rounded bg-slate-800/90 px-1.5 py-0.5 text-[10px] font-semibold text-slate-200 hover:bg-slate-700 disabled:opacity-50"
              >
                <RefreshCw className={`h-2.5 w-2.5 ${shotRefreshing ? 'animate-spin' : ''}`} />
                Refresh
              </button>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setFullScreenShot({
                    url: fallbackShotUrl,
                    label:
                      domain.latest_screenshot_event === 'recovered'
                        ? 'ONLINE Recovery Screenshot'
                        : domain.latest_screenshot_event === 'offline'
                        ? 'OFFLINE Incident Screenshot'
                        : 'Website Snapshot',
                    timestamp: fallbackShotAt ?? domain.latest_screenshot_at ?? null,
                  });
                }}
                className="inline-flex items-center gap-1 rounded bg-slate-800/90 px-1.5 py-0.5 text-[10px] font-semibold text-slate-200 hover:bg-slate-700"
              >
                View Full Screen
              </button>
              <span className="inline-flex items-center gap-1 text-primary-300">
                <Eye className="h-3 w-3" />
              </span>
            </div>
          </div>
        </div>
      )}

      {/* Locked screenshot placeholder for free / unauthorized users */}
      {!canViewScreenshots && (
        <div
          role="button"
          tabIndex={0}
          onClick={openScreenshotLocked}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              e.stopPropagation();
              setShowScreenshotLockedModal(true);
            }
          }}
          className="mt-2.5 group/shot relative flex h-24 cursor-pointer flex-col justify-between overflow-hidden rounded-xl border border-amber-500/30 bg-slate-950/80 p-2.5 transition-colors hover:border-amber-400/50 hover:bg-slate-900/90"
          title="Screenshot viewing is locked on free accounts"
        >
          <div className="flex items-start justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-amber-500/35 bg-amber-500/15 text-amber-400">
                <Lock className="h-3.5 w-3.5" />
              </div>
              <div className="min-w-0">
                <p className="truncate font-mono text-[11px] font-semibold text-amber-300">
                  SCREENSHOT LOCKED
                </p>
                <p className="truncate text-[10px] text-slate-400">
                  Upgrade or create an eligible account to view previews
                </p>
              </div>
            </div>
            <span
              className={`shrink-0 rounded-md px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase ${
                monitor.isOffline
                  ? 'bg-error-500/15 text-error-300'
                  : monitor.isHealthy
                  ? 'bg-accent-500/15 text-accent-300'
                  : 'bg-slate-800 text-slate-300'
              }`}
            >
              {domain.last_status_code !== null ? `HTTP ${domain.last_status_code}` : monitor.networkStatus}
            </span>
          </div>

          <div className="flex items-center justify-between gap-2 text-[10px] text-slate-300">
            <div className="min-w-0">
              <span className="block truncate font-mono text-[9px] text-slate-400">
                {domain.last_checked_at
                  ? formatTimestampShort(domain.last_checked_at, timeZone)
                  : 'Not checked yet'}
                {domain.last_response_time_ms !== null
                  ? ` · ${formatResponseTime(domain.last_response_time_ms)}`
                  : ''}
              </span>
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              <a
                href={domain.url}
                target="_blank"
                rel="noopener noreferrer"
                onClick={(e) => e.stopPropagation()}
                className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800/90 px-2 py-0.5 text-[10px] font-semibold text-slate-200 transition-colors hover:bg-slate-700"
              >
                Open Live Site
                <ExternalLink className="h-2.5 w-2.5" />
              </a>
              <button
                type="button"
                onClick={openScreenshotLocked}
                className="inline-flex items-center gap-1 text-amber-300 hover:text-amber-200"
                title="Screenshot locked — click for details"
                aria-label="Screenshot locked"
              >
                <Eye className="h-3 w-3" />
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Uniform Live Domain State Viewer frame when no captured screenshot exists yet */}
      {canViewScreenshots && !recoveryShotUrl && !outageShotUrl && !fallbackShotUrl && (
        <div
          className={`mt-2.5 group/shot relative h-24 overflow-hidden rounded-xl border bg-slate-50 dark:bg-slate-950/80 ${
            monitor.isOffline
              ? 'border-error-500/30'
              : monitor.isHealthy
              ? 'border-accent-500/30'
              : 'border-slate-300 dark:border-slate-700/60'
          }`}
        >
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-0 opacity-25"
            style={{
              backgroundImage:
                'linear-gradient(to right, rgba(148,163,184,0.12) 1px, transparent 1px), linear-gradient(to bottom, rgba(148,163,184,0.12) 1px, transparent 1px)',
              backgroundSize: '20px 20px',
            }}
          />
          <div className="relative flex h-full flex-col justify-between p-2.5">
            <div className="flex items-start justify-between gap-2">
              <div className="flex min-w-0 items-center gap-2">
                <div
                  className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border ${
                    monitor.isOffline
                      ? 'border-error-500/35 bg-error-500/15 text-error-600 dark:text-error-300'
                      : monitor.isHealthy
                      ? 'border-accent-500/35 bg-accent-500/15 text-accent-600 dark:text-accent-300'
                      : 'border-slate-300 bg-white text-slate-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300'
                  }`}
                >
                  {monitor.isOffline ? (
                    <WifiOff className="h-3.5 w-3.5" />
                  ) : (
                    <Wifi className="h-3.5 w-3.5" />
                  )}
                </div>
                <div className="min-w-0">
                  <p className="truncate font-mono text-[11px] font-semibold text-slate-900 dark:text-slate-100">
                    {domain.url}
                  </p>
                  <p className="truncate text-[10px] text-slate-500 dark:text-slate-400" title={domain.latest_screenshot_error ?? undefined}>
                    {shotRefreshing
                      ? 'Capturing screenshot via provider API...'
                      : domain.latest_screenshot_error
                        ? domain.latest_screenshot_error
                        : 'Awaiting screenshot evidence — live state tracked every 30m'}
                  </p>
                </div>
              </div>
              <span
                className={`shrink-0 rounded-md px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase ${
                  monitor.isOffline
                    ? 'bg-error-500/15 text-error-700 dark:bg-error-500/20 dark:text-error-300'
                    : monitor.isHealthy
                    ? 'bg-accent-500/15 text-accent-700 dark:bg-accent-500/20 dark:text-accent-300'
                    : 'bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300'
                }`}
              >
                {domain.last_status_code !== null ? `HTTP ${domain.last_status_code}` : monitor.networkStatus}
              </span>
            </div>

            <div className="flex items-center justify-between gap-2 text-[10px] text-slate-700 dark:text-slate-200">
              <div className="min-w-0">
                <span
                  className={`block truncate font-semibold uppercase tracking-wide ${
                    monitor.isOffline
                      ? 'text-error-600 dark:text-error-300'
                      : monitor.isHealthy
                      ? 'text-accent-600 dark:text-accent-300'
                      : 'text-slate-600 dark:text-slate-300'
                  }`}
                >
                  Live Domain State · {monitor.label}
                </span>
                <span className="block truncate font-mono text-[9px] text-slate-500 dark:text-slate-400">
                  {domain.last_checked_at
                    ? formatTimestampShort(domain.last_checked_at, timeZone)
                    : 'Not checked yet'}
                  {domain.last_response_time_ms !== null
                    ? ` · ${formatResponseTime(domain.last_response_time_ms)}`
                    : ''}
                </span>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={handleRefreshScreenshot}
                  disabled={shotRefreshing}
                  title="Capture website screenshot"
                  className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-0.5 text-[10px] font-semibold text-slate-700 shadow-sm transition-colors hover:border-primary-400 hover:bg-primary-50 hover:text-primary-700 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800/90 dark:text-slate-200 dark:hover:bg-slate-700"
                >
                  <RefreshCw className={`h-2.5 w-2.5 ${shotRefreshing ? 'animate-spin' : ''}`} />
                  Refresh
                </button>
                <a
                  href={domain.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  onClick={(e) => e.stopPropagation()}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-0.5 text-[10px] font-semibold text-slate-700 shadow-sm transition-colors hover:border-primary-400 hover:bg-primary-50 hover:text-primary-700 dark:border-slate-700 dark:bg-slate-800/90 dark:text-slate-200 dark:hover:bg-slate-700"
                >
                  Open Live Site
                  <ExternalLink className="h-2.5 w-2.5" />
                </a>
                <span className="inline-flex items-center gap-1 text-primary-600 dark:text-primary-300" title="View domain details">
                  <Eye className="h-3 w-3" />
                </span>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Compact WHOIS + reputation strip */}
      <div className="mt-3 border-t border-slate-800/50 pt-3">
        {domain.id.startsWith('guest-') ? (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              if (onOpenAuth) {
                onOpenAuth('signup');
              } else {
                onClick();
              }
            }}
            className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-primary-500/25 bg-primary-500/10 py-2 text-xs font-medium text-primary-300 transition-colors hover:border-primary-500/40 hover:bg-primary-500/20 hover:text-white"
          >
            <Building2 className="h-3.5 w-3.5" />
            Create free account for full domain intel
          </button>
        ) : (
          <>
            {!intel && !intelLoading && !intelError && (
              <button
                type="button"
                onClick={runIntelLookup}
                className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-slate-800/50 py-2 text-xs font-medium text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-200"
              >
                <Building2 className="h-3.5 w-3.5" />
                Load domain info
              </button>
            )}
            {intelError && !intelLoading && (
              <div className="flex items-center justify-between gap-2 rounded-lg border border-error-500/20 bg-error-500/10 px-3 py-2 text-xs text-error-400">
                <span className="truncate" title={intelError}>Intel scan failed: {intelError}</span>
                <button type="button" onClick={runIntelLookup} className="shrink-0 font-semibold hover:underline">Retry</button>
              </div>
            )}
            {intelLoading && (
              <div className="flex items-center justify-center gap-1.5 py-2 text-xs text-slate-500">
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                Gathering intelligence...
              </div>
            )}
          </>
        )}
        {intel && !intelLoading && (
          <>
            <div className="grid grid-cols-2 gap-2 text-xs">
              <div className="flex items-center gap-1.5 text-slate-400">
                <Building2 className="h-3 w-3 shrink-0 text-slate-500" />
                <span className="truncate" title={whois?.registrar ?? undefined}>
                  {whois?.registrar ?? 'Unknown registrar'}
                </span>
              </div>
              <div className="flex items-center gap-1.5 text-slate-400">
                <Calendar className="h-3 w-3 shrink-0 text-slate-500" />
                <span>
                  {whois?.registration_date
                    ? `Reg: ${formatTimestampShort(whois.registration_date, timeZone)}`
                    : 'Reg date unknown'}
                </span>
              </div>
              <div className="flex items-center gap-1.5 text-slate-400">
                <Calendar className="h-3 w-3 shrink-0 text-slate-500" />
                <span>
                  {whois?.expiry_date
                    ? `Exp: ${formatTimestampShort(whois.expiry_date, timeZone)}`
                    : 'Expiry unknown'}
                </span>
              </div>
              {rep && (
                <div className={`flex items-center gap-1.5 font-medium ${
                  rep.error || rep.total_engines <= 0
                    ? 'text-slate-400'
                    : isMalicious
                    ? 'text-error-400'
                    : rep.suspicious > 0 || (rep.reputation !== null && rep.reputation < 0)
                    ? 'text-warning-400'
                    : 'text-accent-400'
                }`}>
                  <ShieldAlert className="h-3 w-3 shrink-0" />
                  <span className="truncate">
                    {rep.error || rep.total_engines <= 0
                      ? 'Reputation N/A'
                      : isMalicious
                      ? `${rep.malicious} flag${rep.malicious === 1 ? '' : 's'}`
                      : `Rep: ${rep.reputation ?? '—'}`}
                  </span>
                </div>
              )}
            </div>

            <button
              onClick={(e) => { e.stopPropagation(); setExpanded((v) => !v); }}
              className="mt-2 flex w-full items-center justify-center gap-1 text-xs font-medium text-slate-500 transition-colors hover:text-slate-300"
            >
              {expanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
              {expanded ? 'Hide details' : 'Show full intelligence'}
            </button>

            {expanded && (
              <div className="mt-3 space-y-2 rounded-lg bg-slate-950/40 p-3">
                {/* SSL/TLS detailed quick view */}
                <div>
                  <div className="text-xs font-semibold text-slate-400 mb-1">SSL / TLS Certificate</div>
                  {sslState.kind === 'no_ssl' ? (
                    <div className="flex items-center gap-1.5 rounded-md border border-error-500/25 bg-error-500/10 px-2.5 py-1.5 text-xs text-error-300">
                      <ShieldOff className="h-3.5 w-3.5 shrink-0" />
                      <span>NOT ISSUED — Certificate confirmed absent.</span>
                    </div>
                  ) : sslState.kind === 'failed' ? (
                    <div className="flex items-center justify-between gap-2 rounded-md border border-error-500/25 bg-error-500/10 px-2.5 py-1.5 text-xs text-error-300">
                      <span className="truncate">CHECK FAILED — {sslState.errorDetail ?? 'SSL inspection failed.'}</span>
                      <button type="button" onClick={runIntelLookup} className="shrink-0 font-semibold text-primary-400 hover:underline">
                        Retry
                      </button>
                    </div>
                  ) : intel.ssl_info?.found ? (
                    <div className="grid grid-cols-2 gap-x-3 gap-y-1 text-xs">
                      <span className="text-slate-500">Verification</span>
                      <span className="text-slate-200 font-medium text-right">{intel.ssl_info.status}</span>
                      {(intel.ssl_info.issuer?.organization || intel.ssl_info.issuer?.common_name) && (
                        <>
                          <span className="text-slate-500">Issuer</span>
                          <span className="text-slate-300 truncate text-right">{intel.ssl_info.issuer.organization || intel.ssl_info.issuer.common_name}</span>
                        </>
                      )}
                      {intel.ssl_info.valid_from && (
                        <>
                          <span className="text-slate-500">Valid From</span>
                          <span className="text-slate-300 font-mono text-right">{formatTimestampShort(intel.ssl_info.valid_from, timeZone)}</span>
                        </>
                      )}
                      {intel.ssl_info.valid_to && (
                        <>
                          <span className="text-slate-500">Expires</span>
                          <span className="text-slate-300 font-mono text-right">{formatTimestampShort(intel.ssl_info.valid_to, timeZone)}</span>
                        </>
                      )}
                      {sslState.daysLeft !== null && (
                        <>
                          <span className="text-slate-500">Remaining</span>
                          <span className="text-slate-300 tabular-nums text-right">{sslState.daysLeft} day{sslState.daysLeft === 1 ? '' : 's'}</span>
                        </>
                      )}
                      {(intel.ssl_info.subject?.common_name || intel.ssl_info.alternative_names?.[0]) && (
                        <>
                          <span className="text-slate-500">Hostname</span>
                          <span className="text-slate-300 font-mono truncate text-right">
                            {intel.ssl_info.subject?.common_name || intel.ssl_info.alternative_names?.[0]}
                          </span>
                        </>
                      )}
                      {(intel.ssl_info.key_algorithm || intel.ssl_info.signature_type) && (
                        <>
                          <span className="text-slate-500">Crypto / TLS</span>
                          <span className="text-slate-300 truncate text-right">
                            {[intel.ssl_info.key_algorithm, intel.ssl_info.key_size ? `${intel.ssl_info.key_size}b` : null, intel.ssl_info.signature_type].filter(Boolean).join(' · ')}
                          </span>
                        </>
                      )}
                    </div>
                  ) : (
                    <div className="text-xs text-slate-500">{sslState.badge} — {sslState.subtext}</div>
                  )}
                </div>
                {/* DNS quick view */}
                {intel.dns_records && (
                  <div>
                    <div className="text-xs font-semibold text-slate-400 mb-1">DNS A Records</div>
                    {intel.dns_records.A.length > 0 ? (
                      intel.dns_records.A.map((ip, i) => (
                        <div key={i} className="font-mono text-xs text-slate-300">{ip}</div>
                      ))
                    ) : <div className="text-xs text-slate-600">None</div>}
                  </div>
                )}
                {/* Network whois quick view */}
                {intel.network_whois && (
                  <div>
                    <div className="text-xs font-semibold text-slate-400 mb-1">Network</div>
                    <div className="text-xs text-slate-300">
                      {intel.network_whois.organization ?? 'Unknown org'}
                      {intel.network_whois.country && ` · ${intel.network_whois.country}`}
                      {intel.network_whois.asn && ` · AS${intel.network_whois.asn.replace(/^AS/i, '')}`}
                    </div>
                  </div>
                )}
                {/* Port scan quick view */}
                {intel.service_scan && intel.service_scan.length > 0 && (
                  <div>
                    <div className="text-xs font-semibold text-slate-400 mb-1">Open Ports</div>
                    <div className="flex flex-wrap gap-1">
                      {intel.service_scan.map((p, i) => (
                        <span key={i} className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-xs text-slate-300">
                          {p.port}/{p.service}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
                {/* Reputation quick view */}
                {rep && !rep.error && rep.total_engines > 0 && (
                  <div>
                    <div className="text-xs font-semibold text-slate-400 mb-1">VirusTotal</div>
                    <div className="flex gap-2 text-xs">
                      <span className="text-error-400">{rep.malicious} malicious</span>
                      <span className="text-accent-400">{rep.harmless} harmless</span>
                      <span className="text-slate-500">/ {rep.total_engines} engines</span>
                    </div>
                  </div>
                )}
                {/* Site preview quick view */}
                {intel.site_preview && intel.site_preview.title && (
                  <div>
                    <div className="text-xs font-semibold text-slate-400 mb-1">Site Title</div>
                    <div className="text-xs text-slate-300 truncate">{intel.site_preview.title}</div>
                  </div>
                )}
                {/* Intel updated timestamp */}
                <div>
                  <div className="text-xs font-semibold text-slate-400 mb-1">Intel Updated</div>
                  <div className="font-mono text-xs text-slate-500">{formatTimestampShort(intel.updated_at, timeZone)} {timeZone.id}</div>
                </div>
                {/* Last check timestamp */}
                {domain.last_checked_at && (
                  <div>
                    <div className="text-xs font-semibold text-slate-400 mb-1">Last Checked</div>
                    <div className="font-mono text-xs text-slate-500">{formatTimestampShort(domain.last_checked_at, timeZone)} {timeZone.id}</div>
                  </div>
                )}
              </div>
            )}
          </>
        )}
      </div>

      {showRepModal && (
        <ReputationReportModal
          domain={domain}
          intel={intel}
          badge={repBadge}
          scanning={intelLoading || refreshing}
          scanError={intelError}
          onRescan={() => executeIntelLookup(true)}
          onClose={() => setShowRepModal(false)}
        />
      )}

      {previewShot && createPortal(
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm"
          onClick={(e) => {
            e.stopPropagation();
            setPreviewShot(null);
          }}
        >
          <div
            className="w-full max-w-3xl overflow-hidden rounded-2xl border border-slate-800 bg-slate-900 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
              <div>
                <h4 className="text-sm font-semibold text-white">
                  {domain.name} — {previewShot.label}
                </h4>
                <p className="text-[11px] text-slate-400">
                  {previewShot.timestamp
                    ? `Captured ${formatTimestampShort(previewShot.timestamp, timeZone)} ${timeZone.id}`
                    : 'Captured timestamp unavailable'}
                  {previewShot.incidentRef ? ` · ${previewShot.incidentRef}` : ''}
                </p>
              </div>
              <div className="flex items-center gap-2">
                {onRefresh && (
                  <button
                    type="button"
                    onClick={async () => {
                      if (refreshing) return;
                      setRefreshing(true);
                      try {
                        const res = await captureTestScreenshot({ url: domain.url, format: 'png', fullPage: false });
                        if (res?.ok && res.test_capture?.image_data_url) {
                          const freshUrl = res.test_capture.image_data_url;
                          const nowIso = new Date().toISOString();
                          setFallbackShotUrl(freshUrl);
                          setFallbackShotAt(nowIso);
                          setPreviewShot((prev) =>
                            prev ? { ...prev, url: freshUrl, timestamp: nowIso } : prev,
                          );
                        }
                      } catch {
                        // Fall back to regular domain refresh
                      } finally {
                        await onRefresh(domain).catch(() => {});
                        setRefreshing(false);
                      }
                    }}
                    disabled={refreshing}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-semibold text-slate-200 hover:bg-slate-700 hover:text-white disabled:opacity-50"
                    title="Capture fresh live screenshot & refresh status"
                  >
                    <RefreshCw className={`h-3 w-3 ${refreshing ? 'animate-spin' : ''}`} />
                    Refresh
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => {
                    const current = previewShot;
                    setPreviewShot(null);
                    setFullScreenShot({
                      url: current.url,
                      label: current.label,
                      timestamp: current.timestamp,
                    });
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-semibold text-slate-200 hover:bg-slate-700 hover:text-white"
                >
                  View Full Screen
                </button>
                <button
                  type="button"
                  onClick={() => setPreviewShot(null)}
                  className="flex h-8 w-8 items-center justify-center rounded-lg text-slate-400 hover:bg-slate-800 hover:text-white"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>
            <div className="max-h-[75vh] overflow-auto bg-slate-950 p-4">
              <img
                src={previewShot.url}
                alt={`${previewShot.label} for ${domain.name}`}
                className="w-full rounded-xl border border-slate-800"
              />
            </div>
          </div>
        </div>,
        document.body,
      )}

      {showParkedModal && createPortal(
        <div
          className="fixed inset-0 z-[100] flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
          onClick={(e) => {
            e.stopPropagation();
            setShowParkedModal(false);
          }}
        >
          <div
            className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between">
              <div className="flex items-center gap-3">
                <div className={`flex h-10 w-10 items-center justify-center rounded-xl ring-1 ${
                  showForSale
                    ? 'bg-indigo-500/15 ring-indigo-500/30'
                    : 'bg-warning-500/15 ring-warning-500/30'
                }`}>
                  {showForSale ? <Tag className="h-5 w-5 text-indigo-400" /> : <ShieldOff className="h-5 w-5 text-warning-400" />}
                </div>
                <div>
                  <h3 className="text-lg font-semibold text-white">
                    {showParked && showForSale
                      ? 'Parked & On Sale'
                      : showForSale
                      ? 'Domain On Sale'
                      : 'Parked Domain'}
                  </h3>
                  <p className="font-mono text-sm text-slate-400">{domain.name}</p>
                </div>
              </div>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setShowParkedModal(false);
                }}
                className="flex h-8 w-8 items-center justify-center rounded-lg text-slate-400 transition-colors hover:bg-slate-800 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 rounded-lg border border-warning-500/20 bg-warning-500/5 p-3">
              <p className="text-xs font-semibold text-warning-400">Why it was flagged</p>
              <p className="mt-1.5 text-sm leading-relaxed text-slate-300">
                {parkedReasonText ?? 'Detected as a parked or for-sale domain based on registrar, DNS, or page-content signals.'}
              </p>
            </div>

            <div className="mt-4 space-y-2 text-sm">
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Parked</span>
                <span className={showParked ? 'font-medium text-warning-400' : parkedInfo?.is_parked === false ? 'text-slate-200' : 'text-amber-400'}>
                  {showParked ? 'Yes' : parkedInfo?.is_parked === false ? 'No' : 'Unavailable'}
                </span>
              </div>
              {showForSale && (
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">On Sale</span>
                  <span className="font-medium text-indigo-400">Yes</span>
                </div>
              )}
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Source</span>
                <span className="text-slate-200">
                  {parkedInfo?.source === 'apivoid' && parkedInfo?.cached
                    ? 'Cached APIVoid v2'
                    : parkedInfo?.source === 'apivoid'
                    ? 'APIVoid Parked Domain v2'
                    : 'Built-in Fallback'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Detected</span>
                <span className="text-slate-200">
                  {(parkedInfo?.checked_at ?? domain.parked_checked_at)
                    ? formatTimestampShort(parkedInfo?.checked_at ?? domain.parked_checked_at, timeZone)
                    : '—'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Registrar</span>
                <span className="max-w-[60%] truncate text-right text-slate-200">{whois?.registrar ?? '—'}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Expiry</span>
                <span className="text-slate-200">
                  {whois?.expiry_date
                    ? formatTimestampShort(whois.expiry_date, timeZone)
                    : '—'}
                </span>
              </div>
            </div>

            {parkedInfo?.error && (
              <p className="mt-3 text-xs text-warning-400">
                {parkedInfo.cached
                  ? `Cached APIVoid result preserved (latest check error: ${parkedInfo.error})`
                  : `${parkedInfo.error} — built-in fallback used`}
              </p>
            )}

            <div className="mt-5 flex items-center justify-between gap-3">
              <a
                href={domain.url}
                target="_blank"
                rel="noopener noreferrer"
                onClick={(e) => e.stopPropagation()}
                className="inline-flex items-center gap-1 text-xs text-primary-400 hover:underline"
              >
                Visit site <ExternalLink className="h-3 w-3" />
              </a>
              <button
                onClick={(e) => {
                  e.stopPropagation();
                  setShowParkedModal(false);
                }}
                className="rounded-lg border border-slate-700 px-4 py-2 text-sm font-medium text-slate-300 transition-colors hover:bg-slate-800"
              >
                Close
              </button>
            </div>
          </div>
        </div>,
        document.body,
      )}

      {fullScreenShot && canViewScreenshots && (
        <FullScreenScreenshotModal
          url={fullScreenShot.url}
          domainName={domain.name}
          screenshotType={fullScreenShot.label}
          timestamp={fullScreenShot.timestamp}
          onClose={() => setFullScreenShot(null)}
        />
      )}

      {showScreenshotLockedModal && (
        <ScreenshotLockedModal
          domainName={domain.name}
          onCreateAccount={() => onOpenAuth?.('signup')}
          onClose={() => setShowScreenshotLockedModal(false)}
        />
      )}
    </div>
  );
}
