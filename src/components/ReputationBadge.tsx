import { createPortal } from 'react-dom';
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  HelpCircle,
  Loader2,
  X,
  RefreshCw,
  Bug,
  Globe,
  Clock,
} from 'lucide-react';
import type { Domain, DomainIntel } from '@/lib/supabase';
import { deriveReputationBadge, deriveThreatIndicators, type ReputationDisplayState } from '@/lib/reputation';
import { formatTimestampShort } from '@/lib/format';
import { useApp } from '@/lib/theme';

interface BadgeMeta {
  shortLabel: string;
  fullLabel: string;
  className: string;
  Icon: typeof ShieldCheck;
}

const BADGE_META: Record<ReputationDisplayState, BadgeMeta> = {
  CLEAN: {
    shortLabel: 'Clean',
    fullLabel: 'Clean / No Threat Detected',
    className: 'bg-accent-500/15 text-accent-700 dark:text-accent-400 ring-accent-500/30',
    Icon: ShieldCheck,
  },
  MALICIOUS: {
    shortLabel: 'Malicious',
    fullLabel: 'Malicious',
    className: 'bg-error-500/15 text-error-700 dark:text-error-400 ring-error-500/30',
    Icon: ShieldAlert,
  },
  SUSPICIOUS: {
    shortLabel: 'Suspicious',
    fullLabel: 'Suspicious',
    className: 'bg-warning-500/15 text-warning-700 dark:text-warning-400 ring-warning-500/30',
    Icon: AlertTriangle,
  },
  UNKNOWN: {
    shortLabel: 'Unknown',
    fullLabel: 'Unknown / Unable to Verify',
    className: 'bg-slate-500/15 text-slate-600 dark:text-slate-400 ring-slate-500/30',
    Icon: HelpCircle,
  },
  SCANNING: {
    shortLabel: 'Scanning',
    fullLabel: 'Scan in Progress',
    className: 'bg-primary-500/15 text-primary-700 dark:text-primary-400 ring-primary-500/30',
    Icon: Loader2,
  },
};

export function ReputationBadgeBadge({
  badge,
  size = 'md',
  onClick,
  title,
}: {
  badge: ReputationDisplayState;
  size?: 'sm' | 'md';
  onClick?: () => void;
  title?: string;
}) {
  const meta = BADGE_META[badge] ?? BADGE_META.UNKNOWN;
  const Icon = meta.Icon;
  const sizeCls = size === 'sm' ? 'px-1.5 py-0.5 text-[10px]' : 'px-2 py-0.5 text-xs';
  const iconCls = size === 'sm' ? 'h-3 w-3' : 'h-3.5 w-3.5';
  const interactive = typeof onClick === 'function';
  // Keep deriveReputationBadge referenced cleanly via module import
  void deriveReputationBadge;

  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation();
        onClick?.();
      }}
      disabled={!interactive}
      aria-label={`Reputation status: ${meta.fullLabel}`}
      title={title ?? (interactive ? `${meta.fullLabel} — click for reputation report` : meta.fullLabel)}
      className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-md font-bold tracking-wide ring-1 ${sizeCls} ${meta.className} ${
        interactive ? 'cursor-pointer transition-transform hover:scale-105' : 'cursor-default'
      }`}
    >
      <Icon className={`${iconCls} shrink-0 ${badge === 'SCANNING' ? 'animate-spin' : ''}`} />
      <span>{meta.shortLabel}</span>
    </button>
  );
}

export function ReputationReportModal({
  domain,
  intel,
  badge,
  scanning,
  scanError,
  onRescan,
  onClose,
}: {
  domain: Domain;
  intel: DomainIntel | null;
  badge: ReputationDisplayState;
  scanning: boolean;
  scanError?: string | null;
  onRescan: () => void;
  onClose: () => void;
}) {
  const { timeZone } = useApp();
  const rep = intel?.reputation ?? null;
  const threat = intel?.threat_intel ?? null;
  const ipRep = threat?.ip_reputation ?? null;
  const meta = BADGE_META[badge] ?? BADGE_META.UNKNOWN;
  const verified = Boolean(rep && !rep.error && rep.total_engines > 0);
  const detectionSource = rep?.source ?? 'VirusTotal v3';
  const indicators = deriveThreatIndicators(rep, threat);
  const riskClass = threat?.risk_classification ?? (
    badge === 'MALICIOUS' ? 'HIGH' : badge === 'SUSPICIOUS' ? 'MEDIUM' : badge === 'CLEAN' ? 'LOW' : 'UNKNOWN'
  );

  const modal = (
    <div
      className="fixed inset-0 z-[100] flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
      onClick={(e) => {
        e.stopPropagation();
        onClose();
      }}
      role="dialog"
      aria-modal="true"
      aria-label={`Reputation report for ${domain.name}`}
    >
      <div
        className="w-full max-w-lg max-h-[90vh] overflow-y-auto rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-primary-500/15 ring-1 ring-primary-500/30">
              <ShieldAlert className="h-5 w-5 text-primary-400" />
            </div>
            <div className="min-w-0">
              <h3 className="text-lg font-semibold text-white">Threat Reputation Report</h3>
              <p className="truncate font-mono text-sm text-slate-400">{domain.name}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onClose();
            }}
            aria-label="Close reputation report"
            className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-slate-400 transition-colors hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Status + Risk Classification */}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-950/50 p-3.5">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">Threat Classification</p>
            <div className="mt-1 flex items-center gap-2">
              <ReputationBadgeBadge badge={badge} size="md" />
              <span className="text-sm font-medium text-slate-200">{meta.fullLabel}</span>
            </div>
          </div>
          <div className="text-right">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">Risk Level</p>
            <p className="mt-1 font-mono text-sm font-bold text-white">{riskClass}</p>
          </div>
        </div>

        {/* Metadata: Detection Source & Timestamps */}
        <div className="mt-3 grid grid-cols-1 gap-2 rounded-xl border border-slate-800 bg-slate-950/30 p-3 text-xs sm:grid-cols-2">
          <div className="flex items-center gap-2 text-slate-400">
            <Globe className="h-3.5 w-3.5 shrink-0 text-slate-500" />
            <span>Source: <strong className="text-slate-200">{detectionSource}</strong></span>
          </div>
          <div className="flex items-center gap-2 text-slate-400">
            <Clock className="h-3.5 w-3.5 shrink-0 text-slate-500" />
            <span>
              Last scan:{' '}
              <strong className="text-slate-200">
                {rep?.last_analysis_date
                  ? formatTimestampShort(rep.last_analysis_date, timeZone)
                  : intel?.updated_at
                  ? formatTimestampShort(intel.updated_at, timeZone)
                  : 'Not yet scanned'}
              </strong>
            </span>
          </div>
        </div>

        {scanError && (
          <div className="mt-3 rounded-lg border border-error-500/30 bg-error-500/10 p-3 text-xs text-error-400">
            Scan error: {scanError}
          </div>
        )}

        {scanning ? (
          <div className="mt-4 flex items-center gap-2.5 rounded-lg border border-primary-500/20 bg-primary-500/10 p-4 text-sm text-primary-400">
            <Loader2 className="h-4 w-4 animate-spin shrink-0" />
            <span>Scan in progress — querying threat intelligence providers...</span>
          </div>
        ) : !verified ? (
          <div className="mt-4 rounded-lg border border-slate-700 bg-slate-950/50 p-3.5 text-sm text-slate-300">
            <p className="font-medium text-white">Unable to verify domain reputation</p>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              {rep?.error
                ? rep.error
                : 'No verified engine analysis results are available yet. DomainPulses never marks a domain as Clean without verified security-engine evidence.'}
            </p>
          </div>
        ) : (
          <div className="mt-4 space-y-4">
            {/* Engine verdicts */}
            <div className="grid grid-cols-4 gap-2 text-center">
              <div className="rounded-lg bg-error-500/10 p-2.5">
                <div className="text-lg font-bold text-error-400 tabular-nums">{rep!.malicious}</div>
                <div className="text-[11px] text-slate-400">Malicious</div>
              </div>
              <div className="rounded-lg bg-warning-500/10 p-2.5">
                <div className="text-lg font-bold text-warning-400 tabular-nums">{rep!.suspicious}</div>
                <div className="text-[11px] text-slate-400">Suspicious</div>
              </div>
              <div className="rounded-lg bg-accent-500/10 p-2.5">
                <div className="text-lg font-bold text-accent-400 tabular-nums">{rep!.harmless}</div>
                <div className="text-[11px] text-slate-400">Harmless</div>
              </div>
              <div className="rounded-lg bg-slate-500/10 p-2.5">
                <div className="text-lg font-bold text-slate-300 tabular-nums">{rep!.undetected}</div>
                <div className="text-[11px] text-slate-400">Undetected</div>
              </div>
            </div>

            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Engines analyzed: <strong className="text-slate-200">{rep!.total_engines}</strong></span>
              <span>Community reputation score: <strong className="text-slate-200">{rep!.reputation ?? '—'}</strong></span>
            </div>

            {/* Malware & Phishing summary */}
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div className="rounded-lg border border-slate-800 bg-slate-950/40 p-2.5 text-xs">
                <div className="flex items-center gap-1.5 font-semibold text-slate-300">
                  <Bug className="h-3.5 w-3.5 text-slate-400" />
                  Malware Associations
                </div>
                <p className={`mt-1 ${
                  indicators.malware.length > 0 || rep!.malicious > 0 ? 'text-error-400 font-medium' : 'text-accent-400'
                }`}>
                  {indicators.malwareSummary}
                </p>
                {indicators.malware.slice(0, 3).map((item, idx) => (
                  <p key={idx} className="mt-1 truncate text-[11px] text-slate-400" title={item}>• {item}</p>
                ))}
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/40 p-2.5 text-xs">
                <div className="flex items-center gap-1.5 font-semibold text-slate-300">
                  <ShieldAlert className="h-3.5 w-3.5 text-slate-400" />
                  Phishing Indicators
                </div>
                <p className={`mt-1 ${
                  indicators.phishing.length > 0 ? 'text-error-400 font-medium' : rep!.malicious > 0 ? 'text-warning-400 font-medium' : 'text-accent-400'
                }`}>
                  {indicators.phishingSummary}
                </p>
                {indicators.phishing.slice(0, 3).map((item, idx) => (
                  <p key={idx} className="mt-1 truncate text-[11px] text-slate-400" title={item}>• {item}</p>
                ))}
              </div>
            </div>

            {/* Flagged engines */}
            {rep!.flagged_engines && rep!.flagged_engines.length > 0 && (
              <div>
                <p className="text-xs font-semibold text-slate-400">Flagged Engine Findings</p>
                <div className="mt-1.5 max-h-36 space-y-1 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950/50 p-2">
                  {rep!.flagged_engines.map((f, idx) => (
                    <div key={`${f.engine}-${idx}`} className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-medium text-slate-200">{f.engine}</span>
                      <span className={`rounded px-1.5 py-0.5 text-[11px] font-medium ${
                        f.category === 'malicious' ? 'bg-error-500/15 text-error-400' : 'bg-warning-500/15 text-warning-400'
                      }`}>
                        {f.result}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* IP Reputation snippet */}
            {ipRep && ipRep.ip && (
              <div className="rounded-lg border border-slate-800 bg-slate-950/40 p-2.5 text-xs">
                <span className="font-semibold text-slate-400">Resolved IP Reputation ({ipRep.ip}): </span>
                {ipRep.status === 'verified' ? (
                  <span className={ipRep.malicious > 0 ? 'text-error-400 font-medium' : 'text-accent-400'}>
                    {ipRep.malicious} malicious, {ipRep.suspicious} suspicious ({ipRep.total_engines} engines)
                  </span>
                ) : (
                  <span className="text-slate-400">{ipRep.error ?? 'Unavailable'}</span>
                )}
              </div>
            )}

            {/* Categories */}
            {rep!.categories.length > 0 && (
              <div>
                <p className="text-xs font-semibold text-slate-400">Vendor Categories</p>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {rep!.categories.map((c, i) => (
                    <span key={i} className="rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-300">{c}</span>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        <div className="mt-5 flex items-center justify-between gap-3">
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onRescan();
            }}
            disabled={scanning}
            className="flex items-center gap-1.5 rounded-lg bg-primary-600 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-primary-700 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${scanning ? 'animate-spin' : ''}`} />
            {scanning ? 'Scanning...' : 'Rescan Reputation'}
          </button>
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onClose();
            }}
            className="rounded-lg border border-slate-700 px-4 py-2 text-sm font-medium text-slate-300 transition-colors hover:bg-slate-800"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );

  return typeof document !== 'undefined' ? createPortal(modal, document.body) : modal;
}
