import { useState } from 'react';
import { X, Loader2, Globe, Mail } from 'lucide-react';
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
  const [alertEmail, setAlertEmail] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const preview = input.trim() ? normalizeUrl(input) : '';
  const previewName = input.trim() ? extractDomainName(normalizeUrl(input)) : '';

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = input.trim();
    if (!trimmed) return;

    setLoading(true);
    setError(null);
    try {
      const added = await addDomain(trimmed, alertEmail.trim() || null);
      onAdded(added);
      onClose();
    } catch (err) {
      if (isDomainLimitError(err)) {
        if (onLimitReached) {
          onLimitReached(previewName || trimmed);
          onClose();
          return;
        }
      }
      setError(userFacingError(err, err instanceof Error ? err.message : 'Could not save this domain. Please try again.'));
    } finally {
      setLoading(false);
    }
  }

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
          <h2 className="text-lg font-semibold text-white">Add Domain</h2>
          <button
            onClick={onClose}
            className="flex h-9 w-9 items-center justify-center rounded-lg text-slate-400 transition-colors hover:bg-slate-800 hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-5">
          <label className="block text-sm font-medium text-slate-300">Domain URL</label>
          <div className="relative mt-2">
            <Globe className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="example.com"
              autoFocus
              className="w-full rounded-xl border border-slate-700 bg-slate-950 py-2.5 pl-10 pr-3 text-sm text-white placeholder-slate-600 outline-none transition-colors focus:border-primary-500 focus:ring-2 focus:ring-primary-500/20"
            />
          </div>

          {preview && (
            <div className="mt-3 rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2">
              <p className="text-xs text-slate-500">Will monitor:</p>
              <p className="text-sm text-slate-300">
                <span className="font-medium text-white">{previewName}</span> — {preview}
              </p>
            </div>
          )}

          <label className="mt-4 block text-sm font-medium text-slate-300">
            Alert Email <span className="text-xs font-normal text-slate-500">(optional)</span>
          </label>
          <div className="relative mt-2">
            <Mail className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              type="email"
              value={alertEmail}
              onChange={(e) => setAlertEmail(e.target.value)}
              placeholder="alerts@yourcompany.com"
              className="w-full rounded-xl border border-slate-700 bg-slate-950 py-2.5 pl-10 pr-3 text-sm text-white placeholder-slate-600 outline-none transition-colors focus:border-primary-500 focus:ring-2 focus:ring-primary-500/20"
            />
          </div>
          <p className="mt-1.5 text-xs text-slate-500">
            Optional email for downtime and abuse alerts on this domain. Leave blank to use your console alert email.
          </p>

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
              disabled={loading || !input.trim()}
              className="flex items-center gap-2 rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {loading && <Loader2 className="h-4 w-4 animate-spin" />}
              {loading ? 'Adding...' : 'Add Domain'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
