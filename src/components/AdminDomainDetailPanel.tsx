import { useMemo, useState } from 'react';
import {
  Wifi,
  WifiOff,
  Server,
  ShieldCheck,
  ShieldAlert,
  ShieldOff,
  Activity,
  Clock,
  AlertTriangle,
  Camera,
  Mail,
  Globe,
  SlidersHorizontal,
  ExternalLink,
  CheckCircle2,
  AlertCircle,
  Loader2,
  Eye,
  Tag,
} from 'lucide-react';
import type { AdminDomainDetailData } from '@/lib/adminMonitoringApi';
import {
  computeLayerUptimeMetrics,
  deriveDomainMonitorPresentation,
  getHttpStatusBadgeStyle,
} from '@/lib/domainStatus';
import { deriveSslDisplayState } from '@/lib/sslDisplay';
import { deriveReputationBadge } from '@/lib/reputation';
import {
  computeDowntimePeriods,
  formatDuration,
  formatRelativeTime,
  formatResponseTime,
  formatTimestamp,
  formatTimestampShort,
} from '@/lib/format';
import { useApp } from '@/lib/theme';
import { captureTestScreenshot } from '@/lib/api';
import { ReputationBadgeBadge } from '@/components/ReputationBadge';
import { FullScreenScreenshotModal } from '@/components/FullScreenScreenshotModal';

interface AdminDomainDetailPanelProps {
  data: AdminDomainDetailData;
  loading?: boolean;
  error?: string | null;
}

export function AdminDomainDetailPanel({
  data,
  loading = false,
  error = null,
}: AdminDomainDetailPanelProps) {
  const { timeZone } = useApp();
  const [fullShot, setFullShot] = useState<{
    url: string;
    label: string;
    timestamp: string | null;
  } | null>(null);
  const [liveShot, setLiveShot] = useState<{ url: string; at: string } | null>(null);
  const [capturingLive, setCapturingLive] = useState(false);

  const { domain, customHeaderKeys, checks, intel, incidents, transitions, emailAlerts, screenshots } = data;

  const isParked =
    intel?.parked_check?.is_parked === true ||
    (domain.is_parked === true && intel?.parked_check?.is_parked !== false);
  const isForSale =
    intel?.parked_check?.is_for_sale === true ||
    /for sale|marketplace|dan\.com|afternic|sedo|hugedomains/i.test(
      intel?.parked_check?.reason ?? domain.parked_reason ?? '',
    );

  const monitor = useMemo(
    () => deriveDomainMonitorPresentation(domain, { showParked: isParked, showForSale: isForSale }),
    [domain, isParked, isForSale],
  );
  const layerMetrics = useMemo(() => computeLayerUptimeMetrics(checks), [checks]);
  const sslState = useMemo(
    () => deriveSslDisplayState(domain, intel, { timeZone }),
    [domain, intel, timeZone],
  );
  const repBadge = useMemo(
    () => deriveReputationBadge(intel, domain.reputation_badge, false),
    [intel, domain.reputation_badge],
  );
  const downtimePeriods = useMemo(() => computeDowntimePeriods(checks), [checks]);

  if (loading) {
    return (
      <div className="flex items-center justify-center gap-2 py-10 text-xs dark:text-slate-400 text-slate-500">
        <Loader2 className="h-4 w-4 animate-spin text-primary-500" />
        Loading domain monitoring records...
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex items-center gap-2 rounded-xl border border-error-500/25 bg-error-500/10 px-4 py-3 text-xs text-error-600 dark:text-error-400">
        <AlertCircle className="h-4 w-4 shrink-0" />
        {error}
      </div>
    );
  }

  const httpStyle = getHttpStatusBadgeStyle(domain.last_status_code);
  const shotEntries = [
    screenshots.recoveryUrl
      ? {
        key: 'recovery',
        label: 'ONLINE Recovery Screenshot',
        url: screenshots.recoveryUrl,
        at: domain.recovery_screenshot_at ?? domain.latest_screenshot_at ?? null,
        ref: domain.recovery_incident_ref ?? null,
        accent: 'border-accent-500/35 text-accent-600 dark:text-accent-300',
      }
      : null,
    screenshots.outageUrl
      ? {
        key: 'outage',
        label: 'OFFLINE Incident Screenshot',
        url: screenshots.outageUrl,
        at: domain.outage_screenshot_at ?? null,
        ref: domain.outage_incident_ref ?? null,
        accent: 'border-error-500/35 text-error-600 dark:text-error-300',
      }
      : null,
    !screenshots.recoveryUrl && !screenshots.outageUrl && screenshots.latestUrl
      ? {
        key: 'latest',
        label: 'Latest Monitoring Screenshot',
        url: screenshots.latestUrl,
        at: domain.latest_screenshot_at ?? null,
        ref: null,
        accent: 'border-primary-500/35 text-primary-600 dark:text-primary-300',
      }
      : null,
  ].filter(Boolean) as Array<{
    key: string;
    label: string;
    url: string;
    at: string | null;
    ref: string | null;
    accent: string;
  }>;

  return (
    <div className="space-y-4">
      {/* Header status strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border dark:border-slate-800 dark:bg-slate-950/60 border-slate-200 bg-slate-50 px-4 py-3">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${monitor.dot}`} />
          <a
            href={domain.url}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 break-all font-mono text-xs font-semibold text-primary-600 hover:underline dark:text-primary-400"
          >
            {domain.url}
            <ExternalLink className="h-3 w-3 shrink-0" />
          </a>
          <ReputationBadgeBadge badge={repBadge} size="sm" />
          {!domain.enabled && (
            <span className="rounded bg-slate-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-slate-600 dark:text-slate-300">
              Paused
            </span>
          )}
          {isParked && (
            <span className="inline-flex items-center gap-1 rounded bg-warning-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-warning-700 dark:text-warning-300">
              <ShieldOff className="h-2.5 w-2.5" /> Parked
            </span>
          )}
          {isForSale && (
            <span className="inline-flex items-center gap-1 rounded bg-indigo-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-indigo-700 dark:text-indigo-300">
              <Tag className="h-2.5 w-2.5" /> On Sale
            </span>
          )}
        </div>
        <span className="text-[11px] dark:text-slate-400 text-slate-500">
          Read-only administrator inspection
        </span>
      </div>

      {/* Monitoring Status Grid */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <InfoTile
          icon={
            monitor.transportAvailability === 'UNREACHABLE' ? (
              <WifiOff className="h-3.5 w-3.5 text-error-500" />
            ) : (
              <Wifi className="h-3.5 w-3.5 text-accent-500" />
            )
          }
          label="Network Monitoring"
          value={`${monitor.networkStatus} · ${monitor.transportAvailability}`}
          sub={domain.last_error || monitor.diagnosticNote || 'No transport error recorded'}
        />
        <InfoTile
          icon={<Server className="h-3.5 w-3.5 text-primary-500" />}
          label="HTTP Monitoring"
          value={
            domain.last_status_code !== null
              ? `HTTP ${domain.last_status_code} · ${monitor.httpStatusLabel}`
              : monitor.httpStatusLabel
          }
          valueClass={httpStyle.textClass}
          sub={`Classification: ${monitor.httpClassification} · Latency: ${formatResponseTime(domain.last_response_time_ms)}`}
        />
        <InfoTile
          icon={
            sslState.kind === 'active' ? (
              <ShieldCheck className="h-3.5 w-3.5 text-accent-500" />
            ) : sslState.kind === 'expiring_soon' ? (
              <ShieldAlert className="h-3.5 w-3.5 text-warning-500" />
            ) : sslState.kind === 'expired' || sslState.kind === 'no_ssl' || sslState.kind === 'failed' ? (
              <AlertTriangle className="h-3.5 w-3.5 text-error-500" />
            ) : (
              <ShieldCheck className="h-3.5 w-3.5 text-slate-400" />
            )
          }
          label="SSL Certificate"
          value={sslState.badge}
          sub={
            sslState.expiryFormatted
              ? `${sslState.subtext ? `${sslState.subtext} · ` : ''}Expires ${sslState.expiryFormatted}`
              : sslState.errorDetail || 'No certificate record available'
          }
        />
        <InfoTile
          icon={<Clock className="h-3.5 w-3.5 text-primary-500" />}
          label="Last Monitoring Check"
          value={domain.last_checked_at ? formatRelativeTime(domain.last_checked_at) : 'Never'}
          sub={
            domain.last_checked_at
              ? `${formatTimestamp(domain.last_checked_at, timeZone)} ${timeZone.id}`
              : 'Awaiting first check'
          }
        />
      </div>

      {/* Uptime metrics & Monitoring Configuration */}
      <div className="grid gap-3 lg:grid-cols-2">
        <section className="rounded-xl border dark:border-slate-800 dark:bg-slate-950/40 border-slate-200 bg-white p-4">
          <h4 className="mb-2.5 flex items-center gap-1.5 text-xs font-semibold dark:text-slate-200 text-slate-800">
            <Activity className="h-3.5 w-3.5 text-primary-500" />
            Website Availability &amp; Uptime ({layerMetrics.totalChecks} recent checks)
          </h4>
          {layerMetrics.totalChecks === 0 ? (
            <p className="text-xs dark:text-slate-500 text-slate-400">No monitoring checks recorded yet.</p>
          ) : (
            <div className="grid grid-cols-3 gap-2 text-xs">
              <div className="rounded-lg border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-slate-50 p-2.5">
                <div className="text-[10px] uppercase dark:text-slate-500 text-slate-500">Network Uptime</div>
                <div className="mt-1 text-base font-bold tabular-nums dark:text-white text-slate-900">
                  {layerMetrics.networkAvailabilityPct}%
                </div>
              </div>
              <div className="rounded-lg border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-slate-50 p-2.5">
                <div className="text-[10px] uppercase dark:text-slate-500 text-slate-500">HTTP 2xx Rate</div>
                <div className="mt-1 text-base font-bold tabular-nums dark:text-white text-slate-900">
                  {layerMetrics.httpSuccessRatePct}%
                </div>
              </div>
              <div className="rounded-lg border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-slate-50 p-2.5">
                <div className="text-[10px] uppercase dark:text-slate-500 text-slate-500">Restricted (4xx)</div>
                <div className="mt-1 text-base font-bold tabular-nums dark:text-white text-slate-900">
                  {layerMetrics.restrictedResponseRatePct}%
                </div>
              </div>
            </div>
          )}
        </section>

        <section className="rounded-xl border dark:border-slate-800 dark:bg-slate-950/40 border-slate-200 bg-white p-4">
          <h4 className="mb-2.5 flex items-center gap-1.5 text-xs font-semibold dark:text-slate-200 text-slate-800">
            <SlidersHorizontal className="h-3.5 w-3.5 text-primary-500" />
            Monitoring Configuration
          </h4>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-xs">
            <dt className="dark:text-slate-500 text-slate-500">Monitoring State</dt>
            <dd className="text-right font-medium dark:text-slate-200 text-slate-800">
              {domain.enabled ? 'Enabled' : 'Paused'}
            </dd>
            <dt className="dark:text-slate-500 text-slate-500">Check Interval</dt>
            <dd className="text-right font-mono dark:text-slate-200 text-slate-800">
              {domain.check_interval_seconds}s
            </dd>
            <dt className="dark:text-slate-500 text-slate-500">Failure Threshold</dt>
            <dd className="text-right font-mono dark:text-slate-200 text-slate-800">
              {domain.failure_threshold ?? 2} (current: {domain.consecutive_failures ?? 0})
            </dd>
            <dt className="dark:text-slate-500 text-slate-500">Alert Email Override</dt>
            <dd className="truncate text-right dark:text-slate-200 text-slate-800">
              {domain.alert_email || 'Uses account default'}
            </dd>
            <dt className="dark:text-slate-500 text-slate-500">Health-Check URL</dt>
            <dd className="truncate text-right font-mono dark:text-slate-200 text-slate-800" title={domain.health_check_url ?? undefined}>
              {domain.health_check_url || 'Default URL'}
            </dd>
            <dt className="dark:text-slate-500 text-slate-500">Custom Header Keys</dt>
            <dd className="truncate text-right font-mono dark:text-slate-200 text-slate-800">
              {customHeaderKeys.length > 0 ? customHeaderKeys.join(', ') : 'None'}
            </dd>
          </dl>
        </section>
      </div>

      {/* Screenshot Evidence */}
      <section className="rounded-xl border dark:border-slate-800 dark:bg-slate-950/40 border-slate-200 bg-white p-4">
        <div className="mb-2.5 flex items-center justify-between gap-2">
          <h4 className="flex items-center gap-1.5 text-xs font-semibold dark:text-slate-200 text-slate-800">
            <Camera className="h-3.5 w-3.5 text-primary-500" />
            Screenshot Evidence ({shotEntries.length + (liveShot ? 1 : 0)})
          </h4>
          <button
            type="button"
            disabled={capturingLive}
            onClick={async () => {
              setCapturingLive(true);
              try {
                const res = await captureTestScreenshot({ url: domain.url, format: 'png', full_page: false });
                if (res?.ok && res.test_capture?.image_data_url) {
                  setLiveShot({ url: res.test_capture.image_data_url, at: new Date().toISOString() });
                }
              } finally {
                setCapturingLive(false);
              }
            }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-primary-500/40 bg-primary-500/10 px-2.5 py-1 text-[11px] font-semibold text-primary-500 transition-colors hover:bg-primary-500/20 disabled:opacity-50"
          >
            <Camera className="h-3 w-3" />
            {capturingLive ? 'Capturing...' : 'Capture Live Screenshot'}
          </button>
        </div>
        {liveShot && (
          <div className="mb-3 overflow-hidden rounded-xl border border-emerald-500/40 bg-slate-950/60">
            <img
              src={liveShot.url}
              alt={`Live screenshot for ${domain.name}`}
              className="h-44 w-full object-cover object-top"
            />
            <div className="flex items-center justify-between gap-2 px-3 py-2 text-[11px] dark:bg-slate-900 bg-white">
              <div>
                <p className="font-semibold text-emerald-500">Live Screenshot</p>
                <p className="font-mono text-[10px] dark:text-slate-400 text-slate-500">
                  {formatTimestampShort(liveShot.at, timeZone)}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setFullShot({ url: liveShot.url, label: 'Live Screenshot', timestamp: liveShot.at })}
                className="rounded-md border border-slate-300 px-2 py-0.5 text-[10px] font-semibold dark:border-slate-700 dark:text-slate-200 hover:bg-slate-800"
              >
                Full View
              </button>
            </div>
          </div>
        )}
        {shotEntries.length === 0 && !liveShot ? (
          <p className="text-xs dark:text-slate-500 text-slate-400">
            No screenshots stored for this domain.
            {domain.latest_screenshot_error ? ` Last error: ${domain.latest_screenshot_error}` : ''}
          </p>
        ) : (
          <div className="grid gap-3 sm:grid-cols-2">
            {shotEntries.map((shot) => (
              <div key={shot.key} className={`overflow-hidden rounded-xl border ${shot.accent} bg-slate-950/60`}>
                <img
                  src={shot.url}
                  alt={`${shot.label} for ${domain.name}`}
                  className="h-36 w-full object-cover object-top"
                />
                <div className="flex items-center justify-between gap-2 px-3 py-2 text-[11px] dark:bg-slate-900 bg-white">
                  <div className="min-w-0">
                    <p className="truncate font-semibold dark:text-white text-slate-900">{shot.label}</p>
                    <p className="truncate font-mono text-[10px] dark:text-slate-400 text-slate-500">
                      {shot.at ? formatTimestampShort(shot.at, timeZone) : 'Unknown time'}
                      {shot.ref ? ` · ${shot.ref}` : ''}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setFullShot({ url: shot.url, label: shot.label, timestamp: shot.at })}
                    className="inline-flex shrink-0 items-center gap-1 rounded-lg border dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 border-slate-300 bg-slate-50 px-2 py-1 text-[10px] font-semibold text-slate-700 hover:bg-slate-100 dark:hover:bg-slate-700"
                  >
                    <Eye className="h-3 w-3" /> View
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Domain Intelligence */}
      <section className="rounded-xl border dark:border-slate-800 dark:bg-slate-950/40 border-slate-200 bg-white p-4">
        <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
          <h4 className="flex items-center gap-1.5 text-xs font-semibold dark:text-slate-200 text-slate-800">
            <Globe className="h-3.5 w-3.5 text-primary-500" />
            Domain Intelligence Information
          </h4>
          {intel?.updated_at && (
            <span className="text-[10px] dark:text-slate-500 text-slate-400">
              Updated {formatTimestampShort(intel.updated_at, timeZone)} {timeZone.id}
            </span>
          )}
        </div>
        {!intel ? (
          <p className="text-xs dark:text-slate-500 text-slate-400">No cached domain intelligence record yet.</p>
        ) : (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 text-xs">
            <div className="rounded-lg border dark:border-slate-800 border-slate-200 p-3 space-y-1">
              <div className="font-semibold dark:text-slate-300 text-slate-700">WHOIS</div>
              <div className="dark:text-slate-400 text-slate-600">Registrar: {intel.whois?.registrar || '—'}</div>
              <div className="dark:text-slate-400 text-slate-600">
                Registered: {intel.whois?.registration_date ? formatTimestampShort(intel.whois.registration_date, timeZone) : '—'}
              </div>
              <div className="dark:text-slate-400 text-slate-600">
                Expiry: {intel.whois?.expiry_date ? formatTimestampShort(intel.whois.expiry_date, timeZone) : '—'}
              </div>
            </div>
            <div className="rounded-lg border dark:border-slate-800 border-slate-200 p-3 space-y-1">
              <div className="font-semibold dark:text-slate-300 text-slate-700">DNS &amp; Network</div>
              <div className="font-mono dark:text-slate-400 text-slate-600 break-all">
                A: {intel.dns_records?.A?.length ? intel.dns_records.A.slice(0, 3).join(', ') : '—'}
              </div>
              <div className="dark:text-slate-400 text-slate-600">
                MX: {intel.dns_records?.MX?.length ?? 0} · NS: {intel.dns_records?.NS?.length ?? 0}
              </div>
              <div className="dark:text-slate-400 text-slate-600">
                Org: {intel.network_whois?.organization || '—'} {intel.network_whois?.asn ? `(${intel.network_whois.asn})` : ''}
              </div>
            </div>
            <div className="rounded-lg border dark:border-slate-800 border-slate-200 p-3 space-y-1">
              <div className="font-semibold dark:text-slate-300 text-slate-700">Reputation &amp; Ports</div>
              <div className="dark:text-slate-400 text-slate-600">
                Malicious: {intel.reputation ? intel.reputation.malicious : '—'} · Suspicious: {intel.reputation ? intel.reputation.suspicious : '—'}
              </div>
              <div className="dark:text-slate-400 text-slate-600">
                Engines: {intel.reputation?.total_engines ?? '—'}
              </div>
              <div className="dark:text-slate-400 text-slate-600">
                Open ports: {intel.service_scan?.length ? intel.service_scan.map((p) => p.port).slice(0, 6).join(', ') : '—'}
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Downtime & Recovery + Incidents */}
      <div className="grid gap-3 lg:grid-cols-2">
        <section className="rounded-xl border dark:border-slate-800 dark:bg-slate-950/40 border-slate-200 bg-white p-4">
          <h4 className="mb-2.5 text-xs font-semibold dark:text-slate-200 text-slate-800">
            Downtime &amp; Recovery History ({downtimePeriods.length} period{downtimePeriods.length === 1 ? '' : 's'} · {transitions.length} transition{transitions.length === 1 ? '' : 's'})
          </h4>
          {downtimePeriods.length === 0 && transitions.length === 0 ? (
            <p className="text-xs text-accent-600 dark:text-accent-400">
              No downtime periods or status transitions recorded.
            </p>
          ) : (
            <div className="max-h-56 space-y-2 overflow-y-auto pr-1 text-xs">
              {downtimePeriods.map((period, idx) => (
                <div key={`dt-${idx}`} className="rounded-lg border border-error-500/25 bg-error-500/5 px-3 py-2">
                  <div className="flex items-center gap-2 font-semibold text-error-600 dark:text-error-400">
                    {period.isOngoing && (
                      <span className="rounded bg-error-500/20 px-1.5 py-0.5 text-[10px]">ONGOING</span>
                    )}
                    <span>{formatDuration(period.durationSeconds)} downtime</span>
                  </div>
                  <div className="mt-1 font-mono text-[11px] dark:text-slate-400 text-slate-600">
                    Down: {formatTimestampShort(period.startTime, timeZone)}
                    {period.endTime ? ` → Recovered: ${formatTimestampShort(period.endTime, timeZone)}` : ' (active)'}
                  </div>
                </div>
              ))}
              {transitions.slice(0, 10).map((t) => (
                <div key={t.id} className="flex items-center justify-between gap-2 rounded-lg border dark:border-slate-800 border-slate-200 px-3 py-1.5 text-[11px]">
                  <span className="font-mono dark:text-slate-300 text-slate-700">
                    {t.previous_status} → {t.new_status}
                    {t.new_http_status ? ` (HTTP ${t.new_http_status})` : ''}
                  </span>
                  <span className="font-mono dark:text-slate-500 text-slate-400">
                    {formatTimestampShort(t.transitioned_at, timeZone)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="rounded-xl border dark:border-slate-800 dark:bg-slate-950/40 border-slate-200 bg-white p-4">
          <h4 className="mb-2.5 text-xs font-semibold dark:text-slate-200 text-slate-800">
            Incident History ({incidents.length})
          </h4>
          {incidents.length === 0 ? (
            <p className="text-xs dark:text-slate-500 text-slate-400">No monitoring incidents recorded for this domain.</p>
          ) : (
            <div className="max-h-56 space-y-2 overflow-y-auto pr-1 text-xs">
              {incidents.map((inc) => (
                <div key={inc.id} className="rounded-lg border dark:border-slate-800 border-slate-200 px-3 py-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono font-semibold dark:text-white text-slate-900">{inc.incident_ref}</span>
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${inc.status === 'OPEN'
                          ? 'bg-error-500/15 text-error-600 dark:text-error-400'
                          : 'bg-accent-500/15 text-accent-700 dark:text-accent-400'
                          }`}
                      >
                        {inc.status}
                      </span>
                    </div>
                    <span className="font-mono text-[10px] dark:text-slate-500 text-slate-400">
                      {formatTimestampShort(inc.detected_at, timeZone)}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] dark:text-slate-400 text-slate-600">
                    {inc.failure_reason || `${inc.previous_status ?? 'UP'} → ${inc.new_status ?? 'DOWN'}`}
                    {typeof inc.duration_seconds === 'number' ? ` · Duration: ${formatDuration(inc.duration_seconds)}` : ''}
                  </p>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Email Alert History */}
      <section className="rounded-xl border dark:border-slate-800 dark:bg-slate-950/40 border-slate-200 bg-white p-4">
        <h4 className="mb-2.5 flex items-center gap-1.5 text-xs font-semibold dark:text-slate-200 text-slate-800">
          <Mail className="h-3.5 w-3.5 text-primary-500" />
          Email Alert History ({emailAlerts.length})
        </h4>
        {emailAlerts.length === 0 ? (
          <p className="text-xs dark:text-slate-500 text-slate-400">No email alerts sent for this domain.</p>
        ) : (
          <div className="max-h-56 overflow-y-auto overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="text-left text-[10px] uppercase tracking-wide dark:text-slate-500 text-slate-400">
                <tr>
                  <th className="py-1.5 pr-3">Time</th>
                  <th className="py-1.5 pr-3">Type</th>
                  <th className="py-1.5 pr-3">Recipient</th>
                  <th className="py-1.5 pr-3">Status</th>
                  <th className="py-1.5">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y dark:divide-slate-800 divide-slate-200">
                {emailAlerts.map((alert) => (
                  <tr key={alert.id}>
                    <td className="whitespace-nowrap py-1.5 pr-3 font-mono text-[11px] dark:text-slate-400 text-slate-500">
                      {formatTimestampShort(alert.created_at, timeZone)}
                    </td>
                    <td className="whitespace-nowrap py-1.5 pr-3 font-medium dark:text-slate-200 text-slate-800">
                      {alert.alert_type}
                    </td>
                    <td className="max-w-[180px] truncate py-1.5 pr-3 dark:text-slate-300 text-slate-700">
                      {alert.recipient || '—'}
                    </td>
                    <td className="whitespace-nowrap py-1.5 pr-3">
                      <span
                        className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold ${alert.delivery_status === 'delivered' || alert.delivery_status === 'accepted' || alert.sent_ok
                          ? 'bg-accent-500/15 text-accent-700 dark:text-accent-400'
                          : alert.delivery_status === 'failed' || alert.delivery_status === 'bounced'
                            ? 'bg-error-500/15 text-error-600 dark:text-error-400'
                            : 'bg-slate-500/15 text-slate-600 dark:text-slate-300'
                          }`}
                      >
                        {alert.delivery_status === 'delivered' || alert.sent_ok ? (
                          <CheckCircle2 className="h-2.5 w-2.5" />
                        ) : null}
                        {alert.delivery_status || (alert.sent_ok ? 'sent' : 'failed')}
                      </span>
                    </td>
                    <td className="max-w-[220px] truncate py-1.5 dark:text-slate-400 text-slate-500" title={alert.error ?? alert.subject ?? undefined}>
                      {alert.error || alert.subject || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {fullShot && (
        <FullScreenScreenshotModal
          url={fullShot.url}
          domainName={domain.name}
          screenshotType={fullShot.label}
          timestamp={fullShot.timestamp}
          onClose={() => setFullShot(null)}
        />
      )}
    </div>
  );
}

function InfoTile({
  icon,
  label,
  value,
  sub,
  valueClass = 'dark:text-white text-slate-900',
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
  sub: string;
  valueClass?: string;
}) {
  return (
    <div className="rounded-xl border dark:border-slate-800 dark:bg-slate-950/40 border-slate-200 bg-white p-3.5">
      <div className="flex items-center gap-1.5 text-[11px] font-medium dark:text-slate-400 text-slate-500">
        {icon}
        <span>{label}</span>
      </div>
      <p className={`mt-1.5 text-sm font-semibold ${valueClass}`}>{value}</p>
      <p className="mt-1 line-clamp-2 text-[11px] dark:text-slate-500 text-slate-500" title={sub}>
        {sub}
      </p>
    </div>
  );
}
