import { Bell, LogIn, Lock, Sparkles, UserPlus } from 'lucide-react';
import { EmailAlertsDashboard } from '@/components/EmailAlertsDashboard';
import { useApp } from '@/lib/theme';

export function EmailAlertsPage({
  initialIncidentRef = null,
  onOpenAuth,
  alertsLocked = false,
  domainCount = 0,
  domainLimit = 5,
  onUpgradeLimit,
}: {
  initialIncidentRef?: string | null;
  onOpenAuth?: () => void;
  alertsLocked?: boolean;
  domainCount?: number;
  domainLimit?: number;
  onUpgradeLimit?: () => void;
}) {
  const { session } = useApp();

  if (!session) {
    return (
      <div className="mx-auto max-w-2xl px-4 py-16 sm:px-6">
        <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed dark:border-slate-800 dark:bg-slate-900/40 border-slate-300 bg-white/80 px-6 py-16 text-center">
          <div className="flex h-14 w-14 items-center justify-center rounded-2xl bg-primary-600/15 ring-1 ring-primary-500/25">
            <Bell className="h-7 w-7 text-primary-500" />
          </div>
          <h1 className="mt-4 text-xl font-bold dark:text-white text-slate-900">Email Alerts</h1>
          <p className="mt-2 max-w-md text-sm dark:text-slate-400 text-slate-600">
            Create an account or sign in first to unlock email alerts, monitoring incidents, and screenshot evidence.
          </p>
          {onOpenAuth && (
            <button
              type="button"
              onClick={onOpenAuth}
              className="mt-5 inline-flex items-center gap-2 rounded-xl bg-primary-600 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-primary-700"
            >
              <LogIn className="h-4 w-4" />
              Create Account / Sign In
            </button>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-6xl space-y-5 px-4 py-8 sm:px-6">
      {alertsLocked && (
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-gold-500/40 bg-gradient-to-r from-gold-50 via-warning-50 to-gold-50 p-5 shadow-sm dark:border-gold-400/35 dark:from-gold-950/60 dark:via-slate-900 dark:to-gold-950/60">
          <div className="flex items-start gap-3">
            <div className="mt-0.5 flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-slate-500/20 text-slate-500 dark:bg-slate-800 dark:text-slate-300">
              <Lock className="h-5 w-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-bold dark:text-white text-slate-900">
                  Email Alerts Paused — {domainCount}/{domainLimit} Domain Limit Reached
                </h2>
                <span className="inline-flex items-center gap-1 rounded-full bg-gold-200/80 px-2 py-0.5 text-[10px] font-bold text-gold-900 dark:bg-gold-900/60 dark:text-gold-200">
                  <Sparkles className="h-2.5 w-2.5" /> Up to 50 domains on Paid
                </span>
              </div>
              <p className="mt-1 text-xs dark:text-slate-300 text-slate-700">
                Email alert controls are greyed out because you&apos;ve reached the {domainLimit}-domain limit. Upgrade to a Paid plan to monitor up to 50 domains and restore full email alert controls.
              </p>
            </div>
          </div>
          {onUpgradeLimit && (
            <button
              type="button"
              onClick={onUpgradeLimit}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-gradient-to-r from-primary-600 to-accent-600 px-4 py-2 text-xs font-bold text-white shadow hover:from-primary-500 hover:to-accent-500"
            >
              <UserPlus className="h-3.5 w-3.5" />
              Upgrade / Create Account
            </button>
          )}
        </div>
      )}

      <div
        className={alertsLocked ? 'pointer-events-none select-none opacity-45 grayscale transition-all' : ''}
        aria-disabled={alertsLocked || undefined}
      >
        <EmailAlertsDashboard adminMode={false} initialIncidentRef={initialIncidentRef} />
      </div>
    </div>
  );
}
