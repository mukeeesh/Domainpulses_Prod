import { useEffect } from 'react';
import { createPortal } from 'react-dom';
import { Lock, X } from 'lucide-react';

interface ScreenshotLockedModalProps {
  domainName?: string;
  onCreateAccount: () => void;
  onClose: () => void;
}

export function ScreenshotLockedModal({
  domainName,
  onCreateAccount,
  onClose,
}: ScreenshotLockedModalProps) {
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  if (typeof document === 'undefined') return null;

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Screenshot Viewing Locked"
      className="fixed inset-0 z-[150] flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm"
      onClick={(e) => {
        e.stopPropagation();
        onClose();
      }}
    >
      <div
        className="w-full max-w-md overflow-hidden rounded-2xl border border-slate-700/80 bg-slate-900 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between border-b border-slate-800 px-5 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-amber-500/30 bg-amber-500/15 text-amber-400">
              <Lock className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-base font-semibold text-white">Screenshot Viewing Locked</h3>
              {domainName && (
                <p className="font-mono text-xs text-slate-400">{domainName}</p>
              )}
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="flex h-8 w-8 items-center justify-center rounded-lg text-slate-400 transition-colors hover:bg-slate-800 hover:text-white"
            aria-label="Close"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="px-5 py-5">
          <p className="text-sm leading-relaxed text-slate-300">
            Screenshot evidence is available with an eligible DomainPulses account plan. Create an account or upgrade your plan to unlock website screenshot previews and incident evidence.
          </p>
        </div>

        <div className="flex flex-col-reverse gap-2 border-t border-slate-800 bg-slate-950/40 px-5 py-4 sm:flex-row sm:justify-end">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-700 bg-slate-800/80 px-4 py-2 text-sm font-medium text-slate-200 transition-colors hover:bg-slate-700 hover:text-white"
          >
            Maybe Later
          </button>
          <button
            type="button"
            onClick={() => {
              onClose();
              onCreateAccount();
            }}
            className="rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-primary-500"
          >
            Create Account
          </button>
        </div>
      </div>
    </div>,
    document.body,
  );
}
