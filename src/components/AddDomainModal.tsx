import { useState } from 'react';
import { X, Loader2, Layers } from 'lucide-react';
import { addDomain, isDomainLimitError, userFacingError } from '@/lib/api';
import { normalizeUrl, extractDomainName } from '@/lib/format';
import type { Domain } from '@/lib/supabase';

interface AddDomainModalProps {
  onClose: () => void;
  onAdded: (domain: Domain) => void;
  onLimitReached?: (attemptedDomain: string) => void;
}

export function AddDomainModal({ onClose, onAdded, onLimitReached }: AddDomainModalProps) {
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const entries = Array.from(
    new Set(
      input
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean)
    )
  );
  const firstPreview = entries[0] ? normalizeUrl(entries[0]) : '';
  const firstPreviewName = entries[0] ? extractDomainName(firstPreview) : '';

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (entries.length === 0) return;

    setLoading(true);
    setError(null);
    const failed: string[] = [];
    let addedCount = 0;

    try {
      for (const entry of entries) {
        try {
          const added = await addDomain(entry, null);
          onAdded(added);
          addedCount += 1;
        } catch (err) {
          if (isDomainLimitError(err)) {
            if (onLimitReached) {
              const name = extractDomainName(normalizeUrl(entry)) || entry;
              onLimitReached(name);
              onClose();
              return;
            }
          }
          failed.push(
            `${entry}: ${userFacingError(err, err instanceof Error ? err.message : 'Could not save this domain.')}`
          );
        }
      }

      if (failed.length === 0) {
        onClose();
      } else if (addedCount > 0) {
        setError(`Added ${addedCount} domain(s). Failed: ${failed.join(' | ')}`);
      } else {
        setError(failed.join(' | '));
      }
    } finally {
      setLoading(false);
    }
  }

  const buttonLabel = loading
    ? 'Adding...'
    : entries.length > 1
      ? `Add ${entries.length} Domains`
      : 'Add Domain';

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm animate-fade-in"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 shadow-2xl animate-slide-up"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-slate-800 p-5">
          <div className="flex items-center gap-2">
            <Layers className="h-5 w-5 text-primary-500" />
            <h2 className="text-lg font-semibold text-white">Add Domains</h2>
          </div>
          <button
            onClick={onClose}
            className="flex h-9 w-9 items-center justify-center rounded-lg text-slate-400 transition-colors hover:bg-slate-800 hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-5">
          <label className="block text-sm font-medium text-slate-300">Domain URLs</label>
          <p className="mt-1 text-xs text-slate-500">
            Enter one domain per line (or comma-separated).
          </p>
          <textarea
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder={'example.com\nexample.org\nexample.net'}
            rows={5}
            autoFocus
            className="mt-2 w-full resize-none rounded-xl border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm text-white placeholder-slate-600 outline-none transition-colors focus:border-primary-500 focus:ring-2 focus:ring-primary-500/20"
          />

          {entries.length === 1 && firstPreview && (
            <div className="mt-3 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2">
              <p className="text-xs text-slate-500">Will monitor:</p>
              <p className="text-sm text-slate-300">
                <span className="font-medium text-white">{firstPreviewName}</span> — {firstPreview}
              </p>
            </div>
          )}

          {entries.length > 1 && (
            <div className="mt-3 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2">
              <p className="text-xs text-slate-400">
                Ready to add <span className="font-semibold text-white">{entries.length}</span> domains
              </p>
            </div>
          )}

          {error && (
            <div className="mt-3 rounded-lg border border-error-500/30 bg-error-500/10 px-3 py-2 text-sm text-error-400">
              {error}
            </div>
          )}

          <div className="mt-5 flex justify-end gap-3">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg px-4 py-2 text-sm font-medium text-slate-400 transition-colors hover:bg-slate-800 hover:text-white"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={loading || entries.length === 0}
              className="flex items-center gap-2 rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {loading && <Loader2 className="h-4 w-4 animate-spin" />}
              {buttonLabel}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
