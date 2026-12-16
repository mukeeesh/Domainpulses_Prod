import type { TimeZoneOption } from './theme';

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return 'Never';
  const now = new Date();
  const diffMs = now.getTime() - date.getTime();
  const seconds = Math.floor(diffMs / 1000);
  const minutes = Math.floor(seconds / 60);
  const hours = Math.floor(minutes / 60);
  const days = Math.floor(hours / 24);

  if (seconds < 10) return 'just now';
  if (seconds < 60) return `${seconds}s ago`;
  if (minutes < 60) return `${minutes}m ago`;
  if (hours < 24) return `${hours}h ago`;
  if (days < 30) return `${days}d ago`;
  return date.toLocaleDateString();
}

export function formatTimestamp(iso: string | null | undefined, tz: TimeZoneOption): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '—';
  return new Intl.DateTimeFormat('en-US', {
    timeZone: tz.iana,
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).format(date);
}

export function formatTimestampShort(iso: string | null | undefined, tz: TimeZoneOption): string {
  return formatTimestamp(iso, tz);
}

export function formatDuration(seconds: number): string {
  if (seconds < 60) return `${seconds}s`;
  const mins = Math.floor(seconds / 60);
  const secs = seconds % 60;
  if (mins < 60) return `${mins}m ${secs}s`;
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  if (hours < 24) return `${hours}h ${remMins}m`;
  const days = Math.floor(hours / 24);
  const remHours = hours % 24;
  return `${days}d ${remHours}h`;
}

export function computeDowntimePeriods(
  checks: Array<{
    status: string;
    checked_at: string;
    status_code?: number | null;
    network_status?: string | null;
    transport_availability?: string | null;
  }>,
): Array<{
  startTime: string;
  endTime: string | null;
  durationSeconds: number;
  isOngoing: boolean;
}> {
  if (checks.length === 0) return [];
  const sorted = [...checks].sort((a, b) => new Date(a.checked_at).getTime() - new Date(b.checked_at).getTime());
  const periods: Array<{ startTime: string; endTime: string | null; durationSeconds: number; isOngoing: boolean }> = [];
  let currentDownStart: string | null = null;

  for (const check of sorted) {
    // An HTTP response (200-599) or ONLINE/REACHABLE transport means the host was reachable, never a network outage
    const hasHttpResponse = check.status_code !== null && check.status_code !== undefined && check.status_code >= 200 && check.status_code < 600;
    const isReachable =
      hasHttpResponse ||
      check.network_status === 'ONLINE' ||
      check.transport_availability === 'REACHABLE' ||
      check.status === 'up';
    if (!isReachable) {
      if (!currentDownStart) currentDownStart = check.checked_at;
    } else {
      if (currentDownStart) {
        const durationSeconds = Math.floor((new Date(check.checked_at).getTime() - new Date(currentDownStart).getTime()) / 1000);
        periods.push({ startTime: currentDownStart, endTime: check.checked_at, durationSeconds, isOngoing: false });
        currentDownStart = null;
      }
    }
  }

  if (currentDownStart) {
    const now = new Date().toISOString();
    const durationSeconds = Math.floor((new Date(now).getTime() - new Date(currentDownStart).getTime()) / 1000);
    periods.push({ startTime: currentDownStart, endTime: null, durationSeconds, isOngoing: true });
  }

  return periods.reverse();
}

export function formatResponseTime(ms: number | null): string {
  if (ms === null || ms === undefined) return '—';
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(2)}s`;
}

export function formatSSLExpiry(iso: string | null): { label: string; daysUntilExpiry: number | null; status: 'ok' | 'warning' | 'expired' | 'unknown' } {
  if (!iso) return { label: 'No data', daysUntilExpiry: null, status: 'unknown' };
  const expiry = new Date(iso);
  const now = new Date();
  const diffDays = Math.floor((expiry.getTime() - now.getTime()) / (1000 * 60 * 60 * 24));

  if (diffDays < 0) return { label: 'Expired', daysUntilExpiry: diffDays, status: 'expired' };
  if (diffDays < 14) return { label: `${diffDays}d left`, daysUntilExpiry: diffDays, status: 'warning' };
  return { label: `${diffDays}d left`, daysUntilExpiry: diffDays, status: 'ok' };
}

export function getUptimePercentage(checks: { status: string }[]): number {
  if (checks.length === 0) return 0;
  const upCount = checks.filter((c) => c.status === 'up').length;
  return Math.round((upCount / checks.length) * 100);
}

export function normalizeDomainName(input: string): string {
  const trimmed = input.trim();
  if (!trimmed) return '';
  try {
    const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    const u = new URL(withScheme);
    return u.hostname.trim().toLowerCase().replace(/^www\./, '');
  } catch {
    return trimmed
      .replace(/^https?:\/\//i, '')
      .split('/')[0]
      .split(':')[0]
      .trim()
      .toLowerCase()
      .replace(/^www\./, '');
  }
}

export function normalizeUrl(input: string): string {
  const trimmed = input.trim();
  if (!trimmed) return trimmed;
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(withScheme);
    return parsed.toString();
  } catch {
    return withScheme.toLowerCase();
  }
}

export function extractDomainName(url: string): string {
  return normalizeDomainName(url);
}
