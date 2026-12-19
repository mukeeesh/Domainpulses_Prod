import { CheckCircle2, AlertTriangle, Info, XCircle, X, Layers, Loader2, ShieldAlert } from 'lucide-react';
import type { BulkAddResult } from '@/lib/api';
import { MAX_MONITORED_DOMAINS_PER_USER } from '@/lib/domainLimit';

interface BulkAddSummaryModalProps {
  result: BulkAddResult;
  domainLimit?: number;
  lookupStats: { total: number; completed: number; failed: number } | null;
  onClose: () => void;
  onViewMonitored: () => void;
}

export function BulkAddSummaryModal({
  result,
  domainLimit = MAX_MONITORED_DOMAINS_PER_USER,
  lookupStats,
  onClose,
  onViewMonitored,
}: BulkAddSummaryModalProps) {
  const alreadyCount = result.alreadyMonitored.length;
  const batchDupCount = result.batchDuplicates.length;
  const totalDuplicates = alreadyCount + batchDupCount;
  const duplicateNames = [...new Set([...result.alreadyMonitored, ...result.batchDuplicates])];

  const isLimitOnly =
    result.added.length === 0 && result.limitReached && totalDuplicates === 0;
  const isDuplicateOnly =
    result.added.length === 0 && totalDuplicates > 0 && result.failed.length === 0;
  const isFailureOnly =
    result.added.length === 0 && totalDuplicates === 0 && result.failed.length > 0 && !result.limitReached;

  const pendingLookups = lookupStats
    ? Math.max(0, lookupStats.total - lookupStats.completed - lookupStats.failed)
    : 0;

  const headerConfig = isLimitOnly
    ? {
        icon: ShieldAlert,
        title: 'Monitoring Limit Reached',
        subtitle: `Maximum of ${domainLimit} monitored domains per user reached. No additional domains were added.`,
        border: 'border-warning-500/30',
        bg: 'bg-warning-500/10',
        iconColor: 'text-warning-500',
      }
    : isDuplicateOnly
    ? {
        icon: Info,
        title: `All ${totalDuplicates} domain${totalDuplicates === 1 ? '' : 's'} already monitored`,
        subtitle: `All ${totalDuplicates} domain${totalDuplicates === 1 ? ' is' : 's are'} already being monitored. No duplicate entries were created.`,
        border: 'border-amber-500/30',
        bg: 'bg-amber-500/10',
        iconColor: 'text-amber-400',
      }
    : isFailureOnly
    ? {
        icon: XCircle,
        title: 'No domains could be added',
        subtitle: `${result.failed.length} submitted domain${result.failed.length === 1 ? '' : 's'} failed validation or registration.`,
        border: 'border-error-500/30',
        bg: 'bg-error-500/10',
        iconColor: 'text-error-400',
      }
    : {
        icon: CheckCircle2,
        title: 'Domains Added Successfully!',
        subtitle: `Submitted ${result.totalSubmitted} domain${result.totalSubmitted === 1 ? '' : 's'} to your monitoring console.`,
        border: 'border-accent-500/30',
        bg: 'bg-accent-500/10',
        iconColor: 'text-accent-400',
      };

  const HeaderIcon = headerConfig.icon;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm animate-fade-in"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={headerConfig.title}
        className="w-full max-w-lg rounded-2xl border dark:border-slate-800 dark:bg-slate-900 border-slate-200 bg-white shadow-2xl animate-slide-up overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className={`flex items-start justify-between gap-3 border-b dark:border-slate-800 border-slate-200 px-6 py-5 ${headerConfig.bg}`}>
          <div className="flex items-start gap-3">
            <div className={`mt-0.5 flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${headerConfig.border} ${headerConfig.bg}`}>
              <HeaderIcon className={`h-5 w-5 ${headerConfig.iconColor}`} />
            </div>
            <div>
              <h2 className="text-base font-bold dark:text-white text-slate-900">{headerConfig.title}</h2>
              <p className="mt-0.5 text-xs dark:text-slate-300 text-slate-600">{headerConfig.subtitle}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close summary popup"
            className="flex h-8 w-8 items-center justify-center rounded-lg dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-white text-slate-500 hover:bg-slate-200"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Metrics grid */}
        <div className="p-6 space-y-4">
          <div className="grid grid-cols-4 gap-2 text-center">
            <div className="rounded-xl border dark:border-slate-800 dark:bg-slate-950/60 border-slate-200 bg-slate-50 p-2.5">
              <div className="text-lg font-bold dark:text-white text-slate-900 tabular-nums">{result.totalSubmitted}</div>
              <div className="text-[11px] dark:text-slate-400 text-slate-500">Submitted</div>
            </div>
            <div className="rounded-xl border border-accent-500/20 bg-accent-500/5 p-2.5">
              <div className="text-lg font-bold text-accent-500 tabular-nums">{result.added.length}</div>
              <div className="text-[11px] dark:text-accent-300 text-accent-700">Newly Added</div>
            </div>
            <div className="rounded-xl border border-amber-500/20 bg-amber-500/5 p-2.5">
              <div className="text-lg font-bold text-amber-500 tabular-nums">{totalDuplicates}</div>
              <div className="text-[11px] dark:text-amber-300 text-amber-700">Duplicates</div>
            </div>
            <div className="rounded-xl border border-error-500/20 bg-error-500/5 p-2.5">
              <div className="text-lg font-bold text-error-500 tabular-nums">{result.failed.length}</div>
              <div className="text-[11px] dark:text-error-300 text-error-700">Failed</div>
            </div>
          </div>

          {/* Checklist summary lines */}
          <div className="space-y-2.5 text-sm">
            {result.added.length > 0 && (
              <div className="rounded-xl border border-accent-500/25 bg-accent-500/10 px-4 py-3">
                <div className="flex items-center gap-2 font-semibold text-accent-600 dark:text-accent-300">
                  <CheckCircle2 className="h-4 w-4 shrink-0" />
                  <span>{result.added.length} new domain{result.added.length === 1 ? '' : 's'} added to monitoring.</span>
                </div>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {result.added.map((name) => (
                    <span key={name} className="rounded-md bg-accent-500/15 px-2 py-0.5 font-mono text-xs text-accent-700 dark:text-accent-200">
                      {name}
                    </span>
                  ))}
                </div>
                {lookupStats && lookupStats.total > 0 && (
                  <div className="mt-2.5 flex items-center gap-1.5 text-xs dark:text-slate-300 text-slate-700">
                    {pendingLookups > 0 && <Loader2 className="h-3.5 w-3.5 animate-spin text-primary-400" />}
                    <span>
                      Initial scan & intelligence lookup: <strong>{lookupStats.completed}</strong> completed
                      {pendingLookups > 0 ? `, ${pendingLookups} pending` : ''}
                      {lookupStats.failed > 0 ? `, ${lookupStats.failed} failed` : ''}.
                    </span>
                  </div>
                )}
              </div>
            )}

            {totalDuplicates > 0 && (
              <div className="rounded-xl border border-amber-500/25 bg-amber-500/10 px-4 py-3">
                <div className="flex items-center gap-2 font-semibold text-amber-700 dark:text-amber-300">
                  <AlertTriangle className="h-4 w-4 shrink-0" />
                  <span>
                    {alreadyCount > 0
                      ? `${alreadyCount} domain${alreadyCount === 1 ? ' was' : 's were'} already being monitored${batchDupCount > 0 ? ` (+${batchDupCount} repeated in batch)` : ''}.`
                      : `${batchDupCount} duplicate entry${batchDupCount === 1 ? '' : 's'} skipped within this submission.`}
                  </span>
                </div>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {duplicateNames.map((name) => (
                    <span key={name} className="rounded-md bg-amber-500/15 px-2 py-0.5 font-mono text-xs text-amber-800 dark:text-amber-200">
                      {name}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {result.limitReached && result.limitSkipped.length > 0 && (
              <div className="rounded-xl border border-warning-500/30 bg-warning-500/10 px-4 py-3 text-xs">
                <div className="flex items-center gap-2 font-semibold text-warning-800 dark:text-warning-300 text-sm">
                  <ShieldAlert className="h-4 w-4 shrink-0" />
                  <span>
                    Monitoring Limit Reached — {result.limitSkipped.length} domain{result.limitSkipped.length === 1 ? '' : 's'} skipped
                  </span>
                </div>
                <p className="mt-1 text-warning-700 dark:text-warning-200/90">
                  Each user can monitor up to {domainLimit} domains. Only permitted additions within the limit were accepted.
                </p>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {result.limitSkipped.map((name) => (
                    <span key={name} className="rounded-md bg-warning-500/15 px-2 py-0.5 font-mono text-xs text-warning-900 dark:text-warning-200">
                      {name}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {result.failed.length > 0 && (
              <div className="rounded-xl border border-error-500/25 bg-error-500/10 px-4 py-3 text-xs">
                <div className="flex items-center gap-2 font-semibold text-error-600 dark:text-error-400 text-sm">
                  <XCircle className="h-4 w-4 shrink-0" />
                  <span>{result.failed.length} failed domain{result.failed.length === 1 ? '' : 's'}</span>
                </div>
                <ul className="mt-2 space-y-1 text-error-700 dark:text-error-300">
                  {result.failed.map((f, idx) => (
                    <li key={`${f.name}-${idx}`} className="font-mono">
                      {f.name}: <span className="font-sans">{f.error}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          {/* Account total */}
          <div className="flex items-center justify-between rounded-xl border dark:border-slate-800 dark:bg-slate-950/60 border-slate-200 bg-slate-50 px-4 py-3 text-sm">
            <span className="flex items-center gap-2 dark:text-slate-300 text-slate-700 font-medium">
              <Layers className="h-4 w-4 text-primary-500" />
              Your total domains under monitoring
            </span>
            <span className="text-base font-bold dark:text-white text-slate-900 tabular-nums">
              {result.totalMonitoredAfter} / {domainLimit}
            </span>
          </div>
        </div>

        {/* Footer buttons */}
        <div className="flex items-center justify-end gap-2.5 border-t dark:border-slate-800 border-slate-200 px-6 py-4">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 border-slate-300 text-slate-700 hover:bg-slate-100 px-4 py-2 text-sm font-medium transition-colors"
          >
            Close
          </button>
          <button
            type="button"
            onClick={onViewMonitored}
            className="rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-primary-700"
          >
            View Monitored Domains
          </button>
        </div>
      </div>
    </div>
  );
}
