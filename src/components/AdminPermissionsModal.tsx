import { useEffect, useMemo, useState } from 'react';
import {
  ShieldCheck,
  X,
  Users,
  Crown,
  Loader2,
  AlertCircle,
  CheckCircle2,
  SlidersHorizontal,
  Globe,
  Bug,
  Download,
  Radar,
  Layers,
} from 'lucide-react';
import {
  bulkUpdateUserPermissions,
  type BulkUserPermissionsResult,
} from '@/lib/adminMonitoringApi';
import type { MembershipStatus, Profile, UserRole } from '@/lib/supabase';

export type SelectableAdminUser = Pick<
  Profile,
  | 'id'
  | 'email'
  | 'full_name'
  | 'role'
  | 'membership_status'
  | 'email_verified'
  | 'domain_limit_override'
  | 'can_bulk_import'
  | 'can_cve_scan'
  | 'can_export_reports'
  | 'can_brand_watch'
>;

type TriBool = 'unchanged' | 'grant' | 'revoke';
type RoleChoice = 'unchanged' | UserRole;
type MembershipChoice = 'unchanged' | MembershipStatus;
type LimitMode = 'unchanged' | 'default' | 'custom';

interface AdminPermissionsModalProps {
  users: SelectableAdminUser[];
  onClose: () => void;
  onApplied: (result: BulkUserPermissionsResult) => void | Promise<void>;
}

const DOMAIN_LIMIT_PRESETS = [5, 10, 20, 50, 100];

const FEATURE_CONTROLS: Array<{
  key: 'bulk' | 'cve' | 'export' | 'watch';
  label: string;
  description: string;
  icon: typeof Layers;
}> = [
  {
    key: 'bulk',
    label: 'Bulk Domain Import',
    description: 'Allow adding multiple domains at once from the sidebar.',
    icon: Layers,
  },
  {
    key: 'cve',
    label: 'CVE Vulnerability Scanning',
    description: 'Allow running NIST NVD & CISA KEV vulnerability scans.',
    icon: Bug,
  },
  {
    key: 'export',
    label: 'Report Exports (CSV / XLSX)',
    description: 'Allow exporting CVE findings from the Dashboard toolbar.',
    icon: Download,
  },
  {
    key: 'watch',
    label: 'Brand Watch Monitoring',
    description: 'Allow scanning certificate transparency for brand lookalikes.',
    icon: Radar,
  },
];

function defaultPaidUntilDateInput(): string {
  const d = new Date();
  d.setFullYear(d.getFullYear() + 1);
  return d.toISOString().slice(0, 10);
}

export function AdminPermissionsModal({
  users,
  onClose,
  onApplied,
}: AdminPermissionsModalProps) {
  const [roleChoice, setRoleChoice] = useState<RoleChoice>('unchanged');
  const [membershipChoice, setMembershipChoice] = useState<MembershipChoice>('unchanged');
  const [paidUntilDate, setPaidUntilDate] = useState<string>(() => defaultPaidUntilDateInput());
  const [limitMode, setLimitMode] = useState<LimitMode>('unchanged');
  const [customLimit, setCustomLimit] = useState<string>('20');
  const [features, setFeatures] = useState<Record<'bulk' | 'cve' | 'export' | 'watch', TriBool>>({
    bulk: 'unchanged',
    cve: 'unchanged',
    export: 'unchanged',
    watch: 'unchanged',
  });

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<BulkUserPermissionsResult | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) onClose();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [onClose, busy]);

  const parsedCustomLimit = useMemo(() => {
    const n = Number(customLimit);
    if (!Number.isInteger(n) || n < 1 || n > 500) return null;
    return n;
  }, [customLimit]);

  const changeSummary = useMemo(() => {
    const list: string[] = [];
    if (roleChoice !== 'unchanged') list.push(`Role → ${roleChoice}`);
    if (membershipChoice !== 'unchanged') {
      list.push(
        membershipChoice === 'PAID'
          ? `Membership → PAID (until ${paidUntilDate || '+1 year'})`
          : `Membership → ${membershipChoice}`,
      );
    }
    if (limitMode === 'default') list.push('Domain limit → Default (5)');
    if (limitMode === 'custom') list.push(`Domain limit → ${parsedCustomLimit ?? '?'} domains`);
    for (const f of FEATURE_CONTROLS) {
      const state = features[f.key];
      if (state === 'grant') list.push(`${f.label} → Grant`);
      if (state === 'revoke') list.push(`${f.label} → Revoke`);
    }
    return list;
  }, [roleChoice, membershipChoice, paidUntilDate, limitMode, parsedCustomLimit, features]);

  const canSubmit =
    users.length > 0 &&
    changeSummary.length > 0 &&
    (limitMode !== 'custom' || parsedCustomLimit !== null) &&
    !busy;

  const handleApply = async () => {
    if (!canSubmit) return;
    setBusy(true);
    setError(null);
    setResult(null);

    try {
      const paidUntilIso =
        membershipChoice === 'PAID' && paidUntilDate
          ? new Date(`${paidUntilDate}T23:59:59.000Z`).toISOString()
          : null;

      const res = await bulkUpdateUserPermissions({
        userIds: users.map((u) => u.id),
        role: roleChoice === 'unchanged' ? null : roleChoice,
        membership: membershipChoice === 'unchanged' ? null : membershipChoice,
        paidUntil: paidUntilIso,
        setDomainLimit: limitMode !== 'unchanged',
        domainLimitOverride: limitMode === 'custom' ? parsedCustomLimit : null,
        canBulkImport:
          features.bulk === 'unchanged' ? null : features.bulk === 'grant',
        canCveScan:
          features.cve === 'unchanged' ? null : features.cve === 'grant',
        canExportReports:
          features.export === 'unchanged' ? null : features.export === 'grant',
        canBrandWatch:
          features.watch === 'unchanged' ? null : features.watch === 'grant',
      });

      setResult(res);
      await onApplied(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update permissions.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/70 p-4 backdrop-blur-sm animate-fade-in"
      onClick={() => !busy && onClose()}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="admin-permissions-modal-title"
        className="my-auto w-full max-w-2xl overflow-hidden rounded-2xl border dark:border-slate-800 dark:bg-slate-900 border-slate-200 bg-white shadow-2xl animate-modal-pop motion-reduce:animate-none"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b dark:border-slate-800 border-slate-200 bg-primary-600/10 px-6 py-4">
          <div className="flex items-start gap-3">
            <div className="mt-0.5 flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-primary-600/20 text-primary-500 ring-1 ring-primary-500/30">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h2
                id="admin-permissions-modal-title"
                className="text-base font-bold dark:text-white text-slate-900"
              >
                Manage Permissions &amp; Roles
              </h2>
              <p className="mt-0.5 text-xs dark:text-slate-400 text-slate-600">
                Updating <strong>{users.length}</strong> selected user{users.length === 1 ? '' : 's'}. Fields left on &ldquo;No change&rdquo; are preserved.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => !busy && onClose()}
            aria-label="Close permissions modal"
            className="flex h-8 w-8 items-center justify-center rounded-lg dark:text-slate-400 dark:hover:bg-slate-800 text-slate-500 hover:bg-slate-200"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="max-h-[75vh] space-y-5 overflow-y-auto p-6">
          {/* Selected Users Chips */}
          <div className="rounded-xl border dark:border-slate-800 dark:bg-slate-950/60 border-slate-200 bg-slate-50 p-3.5">
            <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">
              <Users className="h-3.5 w-3.5 text-primary-500" />
              Selected Users ({users.length})
            </div>
            <div className="flex max-h-24 flex-wrap gap-1.5 overflow-y-auto">
              {users.map((u) => (
                <span
                  key={u.id}
                  className="inline-flex items-center gap-1 rounded-md border dark:border-slate-700 dark:bg-slate-900 border-slate-200 bg-white px-2 py-0.5 text-xs dark:text-slate-200 text-slate-700"
                  title={u.email}
                >
                  <span className="max-w-[180px] truncate font-medium">{u.full_name || u.email}</span>
                  <span className="rounded bg-slate-500/15 px-1 text-[10px] font-mono dark:text-slate-400 text-slate-500">
                    {u.role}
                  </span>
                </span>
              ))}
            </div>
          </div>

          {error && (
            <div className="flex items-start gap-2 rounded-xl border border-error-500/30 bg-error-500/10 px-4 py-3 text-xs text-error-600 dark:text-error-400">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {result && (
            <div
              role="status"
              className={`space-y-2 rounded-xl border px-4 py-3 text-xs ${
                result.updated_count > 0
                  ? 'border-accent-500/30 bg-accent-500/10 text-accent-700 dark:text-accent-300'
                  : 'border-warning-500/30 bg-warning-500/10 text-warning-800 dark:text-warning-300'
              }`}
            >
              <div className="flex items-center gap-2 font-semibold">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                <span>
                  Updated {result.updated_count} user{result.updated_count === 1 ? '' : 's'}
                  {result.skipped_count > 0 ? ` · Skipped ${result.skipped_count}` : ''}.
                </span>
              </div>
              {result.skipped.length > 0 && (
                <ul className="space-y-1 pl-6 list-disc text-[11px] dark:text-warning-200 text-warning-800">
                  {result.skipped.map((s) => (
                    <li key={s.user_id}>
                      <strong>{s.email ?? s.user_id}</strong>: {s.reason}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {/* Role & Membership Controls */}
          <div className="grid gap-4 sm:grid-cols-2">
            <section className="rounded-xl border dark:border-slate-800 border-slate-200 p-4 space-y-2.5">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold dark:text-white text-slate-900">
                <ShieldCheck className="h-3.5 w-3.5 text-primary-500" />
                Account Role
              </h3>
              <select
                aria-label="Set account role"
                value={roleChoice}
                onChange={(e) => setRoleChoice(e.target.value as RoleChoice)}
                className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200 border-slate-300 bg-slate-50 px-3 py-2 text-xs outline-none focus:border-primary-500"
              >
                <option value="unchanged">No change</option>
                <option value="customer">Customer (standard access)</option>
                <option value="admin">Administrator (full admin access)</option>
              </select>
              <p className="text-[11px] dark:text-slate-500 text-slate-500">
                Backend guards prevent self-demotion and demoting the last active admin.
              </p>
            </section>

            <section className="rounded-xl border dark:border-slate-800 border-slate-200 p-4 space-y-2.5">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold dark:text-white text-slate-900">
                <Crown className="h-3.5 w-3.5 text-gold-600 dark:text-gold-400" />
                Membership / Subscription
              </h3>
              <select
                aria-label="Set membership status"
                value={membershipChoice}
                onChange={(e) => setMembershipChoice(e.target.value as MembershipChoice)}
                className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200 border-slate-300 bg-slate-50 px-3 py-2 text-xs outline-none focus:border-primary-500"
              >
                <option value="unchanged">No change</option>
                <option value="FREE">FREE</option>
                <option value="PAID">PAID (verified active gold badge)</option>
                <option value="EXPIRED">EXPIRED</option>
              </select>
              {membershipChoice === 'PAID' && (
                <div className="space-y-1">
                  <label htmlFor="paidUntilInput" className="block text-[11px] font-medium dark:text-slate-400 text-slate-600">
                    Active until (UTC)
                  </label>
                  <input
                    id="paidUntilInput"
                    type="date"
                    value={paidUntilDate}
                    onChange={(e) => setPaidUntilDate(e.target.value)}
                    className="w-full rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200 border-slate-300 bg-slate-50 px-3 py-1.5 text-xs outline-none focus:border-primary-500"
                  />
                </div>
              )}
              <p className="text-[11px] dark:text-slate-500 text-slate-500">
                Unverified email accounts are automatically skipped when activating PAID.
              </p>
            </section>
          </div>

          {/* Domain Monitoring Limit Override */}
          <section className="rounded-xl border dark:border-slate-800 border-slate-200 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold dark:text-white text-slate-900">
                <Globe className="h-3.5 w-3.5 text-primary-500" />
                Monitored Domain Limit Override
              </h3>
              <span className="text-[11px] dark:text-slate-500 text-slate-500">Default: 5 (Unverified/Expired) · 10 (Verified Free) · 50 (Active Paid)</span>
            </div>
            <div className="flex flex-wrap gap-2">
              {(
                [
                  { id: 'unchanged', label: 'No change' },
                  { id: 'default', label: 'Reset to default (5 / 10 / 50)' },
                  { id: 'custom', label: 'Grant custom limit' },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setLimitMode(opt.id)}
                  className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition-colors ${
                    limitMode === opt.id
                      ? 'border-primary-500 bg-primary-600 text-white'
                      : 'dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300 border-slate-300 bg-slate-50 text-slate-600 hover:bg-slate-100 dark:hover:bg-slate-800'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
            {limitMode === 'custom' && (
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <input
                  type="number"
                  min={1}
                  max={500}
                  value={customLimit}
                  onChange={(e) => setCustomLimit(e.target.value)}
                  aria-label="Custom domain limit"
                  className="w-24 rounded-lg border dark:border-slate-700 dark:bg-slate-950 dark:text-white border-slate-300 bg-slate-50 px-3 py-1.5 font-mono text-xs outline-none focus:border-primary-500"
                />
                {DOMAIN_LIMIT_PRESETS.map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => setCustomLimit(String(preset))}
                    className={`rounded-md border px-2 py-1 font-mono text-[11px] font-semibold ${
                      Number(customLimit) === preset
                        ? 'border-gold-500/60 bg-gold-100 text-gold-900 dark:bg-gold-900/50 dark:text-gold-200'
                        : 'dark:border-slate-700 dark:text-slate-400 border-slate-300 text-slate-600 hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                  >
                    {preset}
                  </button>
                ))}
                {parsedCustomLimit === null && (
                  <span className="text-[11px] text-error-500">Enter an integer between 1 and 500.</span>
                )}
              </div>
            )}
          </section>

          {/* Feature Permissions Matrix */}
          <section className="rounded-xl border dark:border-slate-800 border-slate-200 p-4 space-y-3">
            <h3 className="flex items-center gap-1.5 text-xs font-semibold dark:text-white text-slate-900">
              <SlidersHorizontal className="h-3.5 w-3.5 text-primary-500" />
              Feature Permissions
            </h3>
            <div className="divide-y dark:divide-slate-800 divide-slate-200">
              {FEATURE_CONTROLS.map(({ key, label, description, icon: Icon }) => {
                const state = features[key];
                return (
                  <div
                    key={key}
                    className="flex flex-wrap items-center justify-between gap-3 py-2.5 first:pt-0 last:pb-0"
                  >
                    <div className="min-w-0 flex-1">
                      <p className="flex items-center gap-1.5 text-xs font-semibold dark:text-slate-200 text-slate-800">
                        <Icon className="h-3.5 w-3.5 text-primary-500" />
                        {label}
                      </p>
                      <p className="text-[11px] dark:text-slate-500 text-slate-500">{description}</p>
                    </div>
                    <div className="inline-flex shrink-0 overflow-hidden rounded-lg border dark:border-slate-700 border-slate-300 text-[11px] font-semibold">
                      {(
                        [
                          { id: 'unchanged', text: 'Keep' },
                          { id: 'grant', text: 'Grant' },
                          { id: 'revoke', text: 'Revoke' },
                        ] as const
                      ).map((opt) => (
                        <button
                          key={opt.id}
                          type="button"
                          onClick={() => setFeatures((prev) => ({ ...prev, [key]: opt.id }))}
                          className={`px-2.5 py-1 transition-colors ${
                            state === opt.id
                              ? opt.id === 'grant'
                                ? 'bg-accent-600 text-white'
                                : opt.id === 'revoke'
                                ? 'bg-error-600 text-white'
                                : 'bg-slate-700 text-white dark:bg-slate-700'
                              : 'dark:bg-slate-950 dark:text-slate-400 bg-white text-slate-600 hover:bg-slate-100 dark:hover:bg-slate-800'
                          }`}
                        >
                          {opt.text}
                        </button>
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>
          </section>

          {/* Pending changes preview */}
          {changeSummary.length > 0 && (
            <div className="rounded-xl border border-primary-500/25 bg-primary-500/10 px-4 py-3 text-xs">
              <p className="font-semibold text-primary-700 dark:text-primary-300">
                Changes to apply to {users.length} user{users.length === 1 ? '' : 's'}:
              </p>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {changeSummary.map((line) => (
                  <span
                    key={line}
                    className="rounded-md bg-primary-500/15 px-2 py-0.5 font-medium text-primary-800 dark:text-primary-200"
                  >
                    {line}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex flex-wrap items-center justify-end gap-2.5 border-t dark:border-slate-800 border-slate-200 px-6 py-4">
          <button
            type="button"
            disabled={busy}
            onClick={onClose}
            className="rounded-xl border dark:border-slate-700 dark:text-slate-300 border-slate-300 px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
          >
            {result ? 'Done' : 'Cancel'}
          </button>
          <button
            type="button"
            disabled={!canSubmit}
            onClick={() => void handleApply()}
            className="inline-flex items-center gap-1.5 rounded-xl bg-primary-600 px-4 py-2 text-xs font-semibold text-white hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />}
            {busy ? 'Applying...' : `Apply to ${users.length} User${users.length === 1 ? '' : 's'}`}
          </button>
        </div>
      </div>
    </div>
  );
}
