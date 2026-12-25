import { useCallback, useEffect, useMemo, useState } from 'react';
import { supabase } from '@/lib/supabase';
import {
  Bell, Search, Loader2, AlertCircle, CheckCircle2, XCircle, Camera,
  Clock, ShieldAlert, Globe, ExternalLink, Download, RefreshCw, X, Activity, Mail,
  Send, Save, ShieldCheck, Crown, RotateCw, Eye,
} from 'lucide-react';
import {
  fetchEmailAlerts,
  fetchMonitoringIncidents,
  fetchIncidentEvents,
  fetchDomainTransitions,
  getIncidentScreenshotSignedUrl,
  getAlertSettings,
  saveAlertSettings,
  sendTestAlertEmail,
  retryEmailAlert,
  captureIncidentScreenshotNow,
  fetchResendConfigStatus,
  type ResendConfigDiagnostic,
} from '@/lib/api';
import type { DomainStatusTransition, EmailAlert, EmailDeliveryStatus, MonitoringIncident, IncidentEvent } from '@/lib/supabase';
import { useApp } from '@/lib/theme';
import { formatDuration, formatTimestamp } from '@/lib/format';
import { getHttpStatusBadgeStyle } from '@/lib/domainStatus';

type SectionTab = 'overview' | 'incidents' | 'screenshots' | 'notifications' | 'history';
type CategoryFilter = 'all' | 'downtime' | 'recovery' | 'additions' | 'threat' | 'ssl' | 'failed';
type DateFilter = 'all' | '24h' | '7d' | '30d' | 'custom';
type DeliveryFilter =
  | 'all'
  | 'pending'
  | 'queued'
  | 'accepted'
  | 'delivered'
  | 'bounced'
  | 'failed'
  | 'retry_scheduled'
  | 'not_configured'
  | 'disabled';

const ALERT_TYPE_LABELS: Record<string, string> = {
  domain_added: 'Domain Added',
  domain_duplicate: 'Duplicate Skipped',
  website_offline: 'Domain Offline',
  status_change: 'Status Change',
  website_recovered: 'Domain Recovered',
  ssl_expiry: 'SSL Expiring',
  ssl_expired: 'SSL Expired',
  check_failed: 'Monitoring Failed',
  threat_intel: 'Threat Intelligence Alert',
  brand_abuse: 'Threat Intelligence Alert',
  test_email: 'Test Email',
};

const DELIVERY_LABELS: Record<EmailDeliveryStatus, string> = {
  queued: 'Queued',
  accepted: 'Accepted (Awaiting Webhook)',
  delivered: 'Delivered (Confirmed)',
  bounced: 'Bounced',
  failed: 'Failed',
  retry_scheduled: 'Retry Scheduled',
  not_configured: 'Not Configured',
  disabled: 'Disabled',
  pending: 'Pending',
};

const SCREENSHOT_PROVIDER_LABELS: Record<string, string> = {
  screenshotone: 'ScreenshotOne API',
  playwright: 'Playwright Fallback',
  none: 'Not configured',
};

function formatFailureReasonDisplay(inc: MonitoringIncident): {
  reclassified4xx: boolean;
  needsReview: boolean;
  label: string;
} {
  const raw = (inc.failure_reason ?? '').trim();
  const isReclassified =
    inc.review_status === 'reclassified' ||
    inc.transition_type === 'HTTP_RESPONSE_CHANGE' ||
    (inc.http_status !== null && inc.http_status >= 400 && inc.http_status < 500) ||
    (inc.status === 'RESOLVED' && /reclassified from downtime/i.test(raw));
  const needsReview = inc.review_status === 'needs_review';
  if (isReclassified) {
    return {
      reclassified4xx: true,
      needsReview,
      label: inc.http_status !== null
        ? `HTTP ${inc.http_status} — Server reachable (audited & reclassified from false downtime)`
        : 'Host reachable (reclassified from downtime)',
    };
  }
  return {
    reclassified4xx: false,
    needsReview,
    label: inc.http_status !== null
      ? `HTTP ${inc.http_status}${raw && !raw.startsWith(`HTTP ${inc.http_status}`) ? ` — ${raw}` : ''}`
      : raw || 'Connection failure',
  };
}

function classifyHttpForDisplay(code: number | null | undefined): string {
  if (code === null || code === undefined) return 'NO_HTTP_RESPONSE';
  if (code >= 200 && code <= 299) return 'SUCCESS';
  if (code >= 300 && code <= 399) return 'REDIRECT';
  if (code === 429) return 'RATE_LIMITED';
  if (code >= 400 && code <= 499) return 'CLIENT_ERROR';
  if (code >= 500 && code <= 599) return 'SERVER_ERROR';
  return 'NO_HTTP_RESPONSE';
}

function formatTransitionDisplay(inc: MonitoringIncident): {
  prevPart: string;
  endState: string;
  isReclassifiedHttp: boolean;
  isReachableEnd: boolean;
} {
  const prevStatusRaw = inc.previous_status ?? 'UNKNOWN';
  const prevStatus =
    prevStatusRaw === 'UP' && inc.previous_http_status !== null && inc.previous_http_status !== undefined
      ? 'REACHABLE'
      : prevStatusRaw === 'DOWN' && inc.previous_http_status === null
      ? 'UNREACHABLE'
      : prevStatusRaw;
  const prevPart = inc.previous_http_status !== null && inc.previous_http_status !== undefined
    ? `${prevStatus} (HTTP ${inc.previous_http_status})`
    : prevStatus;
  const code = inc.http_status;

  // Never render DOWN -> RECOVERED for HTTP 4xx/5xx or reclassified HTTP response changes
  if (
    inc.transition_type === 'HTTP_RESPONSE_CHANGE' ||
    inc.review_status === 'reclassified' ||
    (code !== null && code >= 400 && code < 500)
  ) {
    const cls = inc.http_classification ?? classifyHttpForDisplay(code);
    return {
      prevPart,
      endState: code !== null ? `REACHABLE · ${cls} (HTTP ${code})` : 'REACHABLE',
      isReclassifiedHttp: true,
      isReachableEnd: true,
    };
  }

  if (inc.status === 'OPEN') {
    if (code !== null && code >= 500) {
      return {
        prevPart,
        endState: `REACHABLE · SERVER_ERROR (HTTP ${code})`,
        isReclassifiedHttp: false,
        isReachableEnd: false,
      };
    }
    return {
      prevPart,
      endState: inc.new_status === 'DOWN' ? 'UNREACHABLE' : (inc.new_status ?? 'UNREACHABLE'),
      isReclassifiedHttp: false,
      isReachableEnd: false,
    };
  }

  const recCode = inc.recovery_http_status;
  const recCls = classifyHttpForDisplay(recCode);
  const endState = recCode !== null && recCode !== undefined
    ? (recCode >= 200 && recCode < 300 ? `RECOVERED (HTTP ${recCode})` : `REACHABLE · ${recCls} (HTTP ${recCode})`)
    : (inc.new_status === 'REACHABLE' ? 'REACHABLE' : 'RECOVERED');
  return { prevPart, endState, isReclassifiedHttp: false, isReachableEnd: true };
}

function formatScreenshotFailureText(err: string | null): string {
  if (!err) return 'Target website was unreachable or screenshot capture infrastructure is unavailable.';
  if (/Screenshot microservice not configured/i.test(err)) {
    return 'Screenshot provider not configured yet (set SCREENSHOTONE_ACCESS_KEY in Supabase Edge Function Secrets).';
  }
  return err;
}

function matchesDateFilter(
  iso: string,
  dateFilter: DateFilter,
  customFrom?: string,
  customTo?: string,
): boolean {
  if (dateFilter === 'all') return true;
  const ms = new Date(iso).getTime();
  if (Number.isNaN(ms)) return true;
  if (dateFilter === 'custom') {
    if (customFrom) {
      const fromMs = new Date(`${customFrom}T00:00:00`).getTime();
      if (!Number.isNaN(fromMs) && ms < fromMs) return false;
    }
    if (customTo) {
      const toMs = new Date(`${customTo}T23:59:59.999`).getTime();
      if (!Number.isNaN(toMs) && ms > toMs) return false;
    }
    return true;
  }
  const hours = dateFilter === '24h' ? 24 : dateFilter === '7d' ? 24 * 7 : 24 * 30;
  return Date.now() - ms <= hours * 3600 * 1000;
}

function getEffectiveDeliveryStatus(a: EmailAlert): EmailDeliveryStatus {
  if (a.delivery_status) return a.delivery_status;
  return a.sent_ok ? 'accepted' : 'failed';
}

function matchesCategory(alert: EmailAlert, cat: CategoryFilter): boolean {
  if (cat === 'all') return true;
  const t = alert.alert_type;
  if (cat === 'downtime') return t === 'website_offline' || (t === 'status_change' && alert.new_status === 'down');
  if (cat === 'recovery') return t === 'website_recovered' || (t === 'status_change' && alert.new_status === 'up');
  if (cat === 'additions') return t === 'domain_added' || t === 'domain_duplicate';
  if (cat === 'threat') return t === 'threat_intel' || t === 'brand_abuse';
  if (cat === 'ssl') return t === 'ssl_expiry' || t === 'ssl_expired';
  if (cat === 'failed') {
    const s = getEffectiveDeliveryStatus(alert);
    return s === 'failed' || s === 'bounced' || s === 'not_configured' || s === 'retry_scheduled';
  }
  return true;
}

function DeliveryBadge({ status, title }: { status: EmailDeliveryStatus; title?: string }) {
  const label = DELIVERY_LABELS[status] ?? status;
  if (status === 'delivered') {
    return (
      <span title={title} className="inline-flex items-center gap-1 rounded-md bg-accent-500/15 px-2 py-0.5 text-[11px] font-semibold text-accent-500">
        <CheckCircle2 className="h-3 w-3" /> {label}
      </span>
    );
  }
  if (status === 'accepted') {
    return (
      <span title={title ?? 'Accepted by Resend API; awaiting webhook delivery confirmation'} className="inline-flex items-center gap-1 rounded-md bg-primary-500/15 px-2 py-0.5 text-[11px] font-semibold text-primary-400">
        <CheckCircle2 className="h-3 w-3" /> {label}
      </span>
    );
  }
  if (status === 'queued' || status === 'pending' || status === 'retry_scheduled') {
    return (
      <span
        title={title}
        className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-semibold ${
          status === 'retry_scheduled'
            ? 'bg-amber-500/15 text-amber-400'
            : 'bg-slate-500/15 text-slate-400'
        }`}
      >
        <Clock className="h-3 w-3" /> {label}
      </span>
    );
  }
  if (status === 'not_configured' || status === 'disabled') {
    return (
      <span title={title} className="inline-flex items-center gap-1 rounded-md bg-amber-500/15 px-2 py-0.5 text-[11px] font-semibold text-amber-400">
        <AlertCircle className="h-3 w-3" /> {label}
      </span>
    );
  }
  return (
    <span title={title} className="inline-flex items-center gap-1 rounded-md bg-error-500/15 px-2 py-0.5 text-[11px] font-semibold text-error-400">
      <XCircle className="h-3 w-3" /> {label}
    </span>
  );
}

export function EmailAlertsDashboard({
  adminMode = false,
  initialIncidentRef = null,
}: {
  adminMode?: boolean;
  initialIncidentRef?: string | null;
}) {
  const { timeZone, profile, refreshProfile } = useApp();
  const [sectionTab, setSectionTab] = useState<SectionTab>('overview');
  const [category, setCategory] = useState<CategoryFilter>('all');
  const [dateFilter, setDateFilter] = useState<DateFilter>('all');
  const [customFrom, setCustomFrom] = useState('');
  const [customTo, setCustomTo] = useState('');
  const [deliveryFilter, setDeliveryFilter] = useState<DeliveryFilter>('all');
  const [incidentFilter, setIncidentFilter] = useState<'all' | 'OPEN' | 'RESOLVED'>('all');
  const [search, setSearch] = useState('');

  // Alert configuration state (bound cleanly to authenticated user's profile)
  const [alertsEnabled, setAlertsEnabled] = useState(true);
  const [recipientDraft, setRecipientDraft] = useState('');
  const [savedAlertEmail, setSavedAlertEmail] = useState<string | null>(null);
  const [accountEmail, setAccountEmail] = useState<string | null>(null);
  const [configSaving, setConfigSaving] = useState(false);
  const [testingEmail, setTestingEmail] = useState(false);
  const [configAck, setConfigAck] = useState<{ ok: boolean; text: string } | null>(null);

  const [alerts, setAlerts] = useState<EmailAlert[]>([]);
  const [incidents, setIncidents] = useState<MonitoringIncident[]>([]);
  const [events, setEvents] = useState<IncidentEvent[]>([]);
  const [transitions, setTransitions] = useState<DomainStatusTransition[]>([]);
  const [signedUrls, setSignedUrls] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [retryingAlertId, setRetryingAlertId] = useState<string | null>(null);
  const [retryingScreenshotId, setRetryingScreenshotId] = useState<string | null>(null);
  const [selectedIncident, setSelectedIncident] = useState<MonitoringIncident | null>(null);
  const [previewUrl, setPreviewUrl] = useState<{ url: string; title: string; filename: string } | null>(null);
  const [resendDiag, setResendDiag] = useState<ResendConfigDiagnostic | null>(null);
  const [providerModalAlert, setProviderModalAlert] = useState<EmailAlert | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [settings, alertRows, incRows, eventRows, transitionRows, diagRes] = await Promise.all([
        getAlertSettings(),
        fetchEmailAlerts(adminMode),
        fetchMonitoringIncidents(adminMode),
        fetchIncidentEvents(undefined, adminMode),
        fetchDomainTransitions(adminMode),
        fetchResendConfigStatus().catch(() => null),
      ]);

      setAlertsEnabled(settings.enabled);
      setSavedAlertEmail(settings.alertEmail);
      setRecipientDraft(settings.alertEmail ?? '');
      setAccountEmail(settings.accountEmail);
      setAlerts(alertRows);
      setIncidents(incRows);
      setEvents(eventRows);
      setTransitions(transitionRows);
      setResendDiag(diagRes);

      if (initialIncidentRef) {
        const match = incRows.find((i) => i.incident_ref === initialIncidentRef);
        if (match) setSelectedIncident(match);
      }

      const paths = new Set<string>();
      for (const inc of incRows) {
        if (inc.screenshot_path) paths.add(inc.screenshot_path);
        if (inc.last_good_screenshot_path) paths.add(inc.last_good_screenshot_path);
        if (inc.recovery_screenshot_path) paths.add(inc.recovery_screenshot_path);
      }
      if (paths.size > 0) {
        const entries = await Promise.all(
          [...paths].slice(0, 40).map(async (p) => [p, await getIncidentScreenshotSignedUrl(p)] as const),
        );
        const map: Record<string, string> = {};
        for (const [p, url] of entries) {
          if (url) map[p] = url;
        }
        setSignedUrls(map);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load email alert data');
    } finally {
      setLoading(false);
    }
  }, [adminMode, initialIncidentRef]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSaveConfig = async () => {
    const lockedEmail = accountEmail?.trim() || null;
    setConfigSaving(true);
    setConfigAck(null);
    try {
      await saveAlertSettings({ alertEmail: lockedEmail, enabled: alertsEnabled });
      setSavedAlertEmail(lockedEmail);
      setRecipientDraft(lockedEmail ?? '');
      await refreshProfile();
      setConfigAck({
        ok: true,
        text: alertsEnabled
          ? lockedEmail
            ? `Alert settings saved. Notifications are locked to ${lockedEmail}.`
            : 'Alert settings saved.'
          : 'Email notifications disabled for your account.',
      });
    } catch (err) {
      setConfigAck({ ok: false, text: err instanceof Error ? err.message : 'Failed to save alert settings' });
    } finally {
      setConfigSaving(false);
    }
  };

  const handleSendTest = async () => {
    const trimmed = recipientDraft.trim();
    if (trimmed && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
      setConfigAck({ ok: false, text: 'Enter a valid recipient email before sending a test.' });
      return;
    }
    setTestingEmail(true);
    setConfigAck(null);
    const target = trimmed || accountEmail || undefined;
    try {
      const res = await sendTestAlertEmail({ email: target });
      await loadAll();
      if (res.sent) {
        setConfigAck({
          ok: true,
          text: `Test email ${res.delivery_status ?? 'accepted'} by provider for ${res.recipient ?? target}${res.provider_message_id ? ` (ID: ${res.provider_message_id})` : ''}.`,
        });
      } else {
        setConfigAck({
          ok: false,
          text: `Test email ${res.delivery_status ?? 'failed'}: ${res.error ?? 'Unknown provider failure'}`,
        });
      }
    } catch (err) {
      setConfigAck({ ok: false, text: err instanceof Error ? err.message : 'Failed to send test email' });
    } finally {
      setTestingEmail(false);
    }
  };

  const handleRetryOrSync = async (alertId: string, mode: 'retry' | 'sync_status') => {
    setRetryingAlertId(alertId);
    setConfigAck(null);
    try {
      const res = await retryEmailAlert(alertId, mode);
      await loadAll();
      if (res.ok) {
        setConfigAck({
          ok: true,
          text: mode === 'sync_status'
            ? `Provider status synced: ${res.delivery_status}.`
            : `Email retry accepted for ${res.recipient ?? 'recipient'}.`,
        });
      } else {
        setConfigAck({ ok: false, text: res.error ?? `Action returned status: ${res.delivery_status}` });
      }
    } catch (err) {
      setConfigAck({ ok: false, text: err instanceof Error ? err.message : 'Action failed' });
    } finally {
      setRetryingAlertId(null);
    }
  };

  const handleCaptureScreenshot = async (inc: MonitoringIncident) => {
    setRetryingScreenshotId(inc.id);
    setConfigAck(null);
    try {
      const res = await captureIncidentScreenshotNow(inc.id);
      if (res.incident) {
        setIncidents((prev) => prev.map((row) => (row.id === inc.id ? res.incident! : row)));
        setSelectedIncident((prev) => (prev?.id === inc.id ? res.incident! : prev));
      }
      if (res.signed_url && res.screenshot_path) {
        setSignedUrls((prev) => ({ ...prev, [res.screenshot_path!]: res.signed_url! }));
      }
      await loadAll();
      if (res.ok) {
        setConfigAck({
          ok: true,
          text: `Screenshot captured via ${res.screenshot_provider ?? 'ScreenshotOne'} for ${inc.domain_name} (${inc.incident_ref}).`,
        });
      } else {
        setConfigAck({
          ok: false,
          text: res.error ?? `Screenshot capture returned status: ${res.screenshot_status}.`,
        });
      }
    } catch (err) {
      setConfigAck({ ok: false, text: err instanceof Error ? err.message : 'Screenshot capture failed' });
    } finally {
      setRetryingScreenshotId(null);
    }
  };

  const alertByIncidentAndType = useMemo(() => {
    const map = new Map<string, EmailAlert>();
    for (const a of alerts) {
      if (!a.incident_id) continue;
      const key = `${a.incident_id}:${a.alert_type}`;
      if (!map.has(key)) map.set(key, a);
    }
    return map;
  }, [alerts]);

  const effectiveRecipient = recipientDraft.trim() || accountEmail || 'Not configured';
  const recipientDirty = recipientDraft.trim() !== (savedAlertEmail ?? '');
  const recipientInvalid = Boolean(recipientDraft.trim() && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(recipientDraft.trim()));
  const lastAcceptedAlert = useMemo(
    () => alerts.find((a) => {
      const s = getEffectiveDeliveryStatus(a);
      return s === 'accepted' || s === 'delivered';
    }) ?? null,
    [alerts],
  );
  const lastDeliveredAlert = useMemo(
    () => alerts.find((a) => getEffectiveDeliveryStatus(a) === 'delivered') ?? null,
    [alerts],
  );
  const lastFailedAlert = useMemo(
    () => alerts.find((a) => {
      const s = getEffectiveDeliveryStatus(a);
      return s === 'failed' || s === 'bounced' || s === 'not_configured' || s === 'retry_scheduled';
    }) ?? null,
    [alerts],
  );

  const openIncidentsCount = incidents.filter((i) => i.status === 'OPEN').length;
  const searchLower = search.trim().toLowerCase();

  const filteredAlerts = useMemo(() => {
    return alerts.filter((a) => {
      if (!matchesCategory(a, category)) return false;
      if (!matchesDateFilter(a.created_at, dateFilter, customFrom, customTo)) return false;
      const status = getEffectiveDeliveryStatus(a);
      if (deliveryFilter !== 'all' && status !== deliveryFilter) return false;
      if (searchLower) {
        const hay = `${a.domain_name ?? ''} ${a.subject ?? ''} ${a.incident_ref ?? ''} ${a.recipient ?? ''}`.toLowerCase();
        if (!hay.includes(searchLower)) return false;
      }
      return true;
    });
  }, [alerts, category, dateFilter, customFrom, customTo, deliveryFilter, searchLower]);

  const filteredIncidents = useMemo(() => {
    return incidents.filter((inc) => {
      if (incidentFilter !== 'all' && inc.status !== incidentFilter) return false;
      if (!matchesDateFilter(inc.detected_at, dateFilter, customFrom, customTo)) return false;
      if (category === 'recovery' && inc.status !== 'RESOLVED') return false;
      if (category === 'downtime' && inc.status !== 'OPEN' && !inc.failure_reason) return false;
      if (searchLower) {
        const hay = `${inc.domain_name} ${inc.incident_ref} ${inc.failure_reason ?? ''}`.toLowerCase();
        if (!hay.includes(searchLower)) return false;
      }
      return true;
    });
  }, [incidents, incidentFilter, category, dateFilter, customFrom, customTo, searchLower]);

  const [selectedIncidentIds, setSelectedIncidentIds] = useState<Set<string>>(() => new Set());

  const toggleIncidentSelection = (id: string) => {
    setSelectedIncidentIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const allFilteredIncidentsSelected =
    filteredIncidents.length > 0 && filteredIncidents.every((inc) => selectedIncidentIds.has(inc.id));

  const toggleSelectAllIncidents = () => {
    if (allFilteredIncidentsSelected) {
      setSelectedIncidentIds(new Set());
    } else {
      setSelectedIncidentIds(new Set(filteredIncidents.map((inc) => inc.id)));
    }
  };

  const [deletingIncidents, setDeletingIncidents] = useState(false);

  const [retryingAllFailed, setRetryingAllFailed] = useState(false);

  const failedAlertsList = useMemo(
    () =>
      alerts.filter((a) => {
        const st = getEffectiveDeliveryStatus(a);
        return st === 'failed' || st === 'not_configured' || st === 'bounced';
      }),
    [alerts],
  );

  const handleRetryAllFailedEmails = async () => {
    if (failedAlertsList.length === 0 || retryingAllFailed) return;
    setRetryingAllFailed(true);
    let ok = 0;
    let failed = 0;
    try {
      for (const a of failedAlertsList) {
        try {
          await retryEmailAlert(a.id, 'retry');
          ok += 1;
        } catch {
          failed += 1;
        }
      }
      setConfigAck({
        ok: failed === 0,
        text: `Retried ${failedAlertsList.length} failed email${failedAlertsList.length === 1 ? '' : 's'}: ${ok} sent${failed > 0 ? `, ${failed} failed` : ''}.`,
      });
      await loadAll();
    } finally {
      setRetryingAllFailed(false);
    }
  };

  const handleDeleteSelectedIncidents = async () => {
    if (selectedIncidentIds.size === 0 || deletingIncidents) return;
    const ids = Array.from(selectedIncidentIds);
    const domainNames = Array.from(
      new Set(
        incidents
          .filter((inc) => selectedIncidentIds.has(inc.id))
          .map((inc) => inc.domain_name)
          .filter(Boolean),
      ),
    );
    const ok = window.confirm(
      `Delete ${ids.length} selected incident${ids.length === 1 ? '' : 's'} (${domainNames.slice(0, 3).join(', ')}${domainNames.length > 3 ? ` +${domainNames.length - 3} more` : ''}) and their event logs?`,
    );
    if (!ok) return;
    setDeletingIncidents(true);
    try {
      await supabase.from('incident_events').delete().in('incident_id', ids);
      const { error: delErr } = await supabase.from('monitoring_incidents').delete().in('id', ids);
      if (delErr) throw delErr;
      setSelectedIncidentIds(new Set());
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete selected incident logs.');
    } finally {
      setDeletingIncidents(false);
    }
  };

  const handleExportIncidentsCsv = () => {
    const targets =
      selectedIncidentIds.size > 0
        ? filteredIncidents.filter((inc) => selectedIncidentIds.has(inc.id))
        : filteredIncidents;
    if (targets.length === 0) return;
    const esc = (v: string) => (/[",\n\r]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v);
    const header = ['Incident Ref', 'Domain', 'Status', 'Prev State', 'New State', 'Failure Reason', 'Started', 'Resolved'];
    const lines = [header.join(',')];
    for (const inc of targets) {
      lines.push(
        [
          inc.incident_ref,
          inc.domain_name,
          inc.status,
          inc.previous_state ?? '',
          inc.new_state ?? '',
          inc.failure_reason ?? '',
          inc.detected_at ?? '',
          inc.recovered_at ?? '',
        ]
          .map((x) => esc(String(x)))
          .join(','),
      );
    }
    const blob = new Blob([lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `incidents-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const CURATED_EVENT_TYPES = useMemo(
    () =>
      new Set([
        'downtime_confirmed',
        'recovered',
        'domain_added',
        'domain_removed',
        'screenshot_captured',
        'screenshot_failed',
        'email_dispatched',
        'recovery_email_dispatched',
        'email_failed',
      ]),
    [],
  );

  const filteredEvents = useMemo(() => {
    return events.filter((ev) => {
      if (!CURATED_EVENT_TYPES.has(ev.event_type)) return false;
      if (!matchesDateFilter(ev.created_at, dateFilter, customFrom, customTo)) return false;
      if (category === 'additions' && !['domain_added', 'domain_removed'].includes(ev.event_type)) return false;
      if (category === 'downtime' && !['downtime_confirmed', 'screenshot_captured', 'screenshot_failed', 'email_dispatched', 'email_failed'].includes(ev.event_type)) return false;
      if (category === 'recovery' && !['recovered', 'recovery_email_dispatched'].includes(ev.event_type)) return false;
      if (searchLower) {
        const hay = `${ev.domain_name} ${ev.incident_ref ?? ''} ${ev.title} ${ev.event_type}`.toLowerCase();
        if (!hay.includes(searchLower)) return false;
      }
      return true;
    });
  }, [events, CURATED_EVENT_TYPES, category, dateFilter, customFrom, customTo, searchLower]);

  const openIncidentByRef = (ref?: string | null, id?: string | null) => {
    const match = incidents.find((i) => (id && i.id === id) || (ref && i.incident_ref === ref));
    if (match) setSelectedIncident(match);
  };

  const renderNotificationsTable = (rows: EmailAlert[]) => (
    rows.length === 0 ? (
      <EmptyBox text="No notifications match your current filters." />
    ) : (
      <div className="overflow-x-auto overflow-y-auto max-h-[420px] rounded-2xl border dark:border-slate-800 border-slate-200 [scrollbar-width:thin] [scrollbar-color:#334155_transparent] dark:[color-scheme:dark]">
        <table className="w-full text-left text-sm">
          <thead className="dark:bg-slate-900 bg-slate-50 text-xs font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">
            <tr>
              <th className="px-4 py-3">Recipient &amp; Subject</th>
              <th className="px-4 py-3">Domain &amp; Incident</th>
              <th className="px-4 py-3">Notification Type</th>
              <th className="px-4 py-3">Queued At</th>
              <th className="px-4 py-3">Provider Response</th>
              <th className="px-4 py-3">Delivery Status</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y dark:divide-slate-800 divide-slate-200">
            {rows.map((a) => {
              const dStatus = getEffectiveDeliveryStatus(a);
              const typeLabel = ALERT_TYPE_LABELS[a.alert_type] ?? a.alert_type;
              const subject = a.subject || `${typeLabel}${a.domain_name ? ` — ${a.domain_name}` : ''}`;
              const canRetry = dStatus === 'failed' || dStatus === 'bounced' || dStatus === 'not_configured' || dStatus === 'retry_scheduled';
              const canSync = (dStatus === 'accepted' || dStatus === 'delivered') && Boolean(a.provider_message_id);
              const senderDisplay = a.sender_email || resendDiag?.from_email || 'Not configured';
              const providerResponse = a.provider_message_id
                ? `Resend ID: ${a.provider_message_id.slice(0, 14)}…`
                : a.error
                ? a.error
                : dStatus === 'disabled'
                ? 'Skipped (notifications disabled)'
                : 'Awaiting provider';
              return (
                <tr key={a.id} className="dark:bg-slate-900/50 bg-white">
                  <td className="px-4 py-3 text-xs max-w-xs">
                    <div className="font-medium dark:text-white text-slate-900 break-all" title={a.recipient ?? undefined}>{a.recipient ?? '—'}</div>
                    <div className="truncate text-[10px] dark:text-slate-500 text-slate-400" title={`From: ${senderDisplay}`}>
                      From: {senderDisplay}
                    </div>
                    <div className="mt-0.5 truncate text-[11px] dark:text-slate-400 text-slate-500" title={subject}>{subject}</div>
                  </td>
                  <td className="px-4 py-3 text-xs">
                    <div className="font-mono dark:text-slate-200 text-slate-800">{a.domain_name ?? '—'}</div>
                    {a.incident_ref && (
                      <button
                        type="button"
                        onClick={() => openIncidentByRef(a.incident_ref, a.incident_id)}
                        className="mt-0.5 font-mono text-[11px] text-primary-400 hover:underline"
                      >
                        {a.incident_ref}
                      </button>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    <span className="inline-flex rounded-md dark:bg-slate-800 bg-slate-100 px-2 py-0.5 text-[11px] font-medium dark:text-slate-300 text-slate-700">
                      {typeLabel}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-xs dark:text-slate-400 text-slate-500 whitespace-nowrap">
                    {formatTimestamp(a.created_at, timeZone)} {timeZone.id}
                  </td>
                  <td className="px-4 py-3 text-xs max-w-[220px]">
                    <div
                      className={`truncate ${a.error ? 'text-error-400' : 'dark:text-slate-400 text-slate-500'}`}
                      title={a.error ?? a.provider_message_id ?? undefined}
                    >
                      {providerResponse}
                    </div>
                  </td>
                  <td className="px-4 py-3 text-xs">
                    <DeliveryBadge status={dStatus} title={a.error ?? (a.provider_message_id ? `Provider ID: ${a.provider_message_id}` : undefined)} />
                  </td>
                  <td className="px-4 py-3 text-right text-xs whitespace-nowrap">
                    <div className="inline-flex items-center justify-end gap-1.5">
                      {canRetry && (
                        <button
                          type="button"
                          onClick={() => void handleRetryOrSync(a.id, 'retry')}
                          disabled={retryingAlertId === a.id}
                          title={a.permanent_failure ? 'Permanent provider rejection — inspect configuration before retrying' : 'Retry failed email'}
                          className="inline-flex items-center gap-1 rounded-md border border-primary-500/30 bg-primary-500/10 px-2 py-1 text-[11px] font-semibold text-primary-400 hover:bg-primary-500/20 disabled:opacity-50"
                        >
                          {retryingAlertId === a.id ? <Loader2 className="h-3 w-3 animate-spin" /> : <RotateCw className="h-3 w-3" />}
                          Retry Failed Email
                        </button>
                      )}
                      {canSync && (
                        <button
                          type="button"
                          onClick={() => void handleRetryOrSync(a.id, 'sync_status')}
                          disabled={retryingAlertId === a.id}
                          title="Check latest delivery status from Resend"
                          className="inline-flex items-center gap-1 rounded-md border dark:border-slate-700 border-slate-300 px-2 py-1 text-[11px] font-medium dark:text-slate-300 text-slate-600 hover:bg-slate-800/40 disabled:opacity-50"
                        >
                          {retryingAlertId === a.id ? <Loader2 className="h-3 w-3 animate-spin" /> : <RefreshCw className="h-3 w-3" />}
                          Verify
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => setProviderModalAlert(a)}
                        className="inline-flex items-center gap-1 rounded-md border dark:border-slate-700 border-slate-300 px-2 py-1 text-[11px] font-medium dark:text-slate-300 text-slate-600 hover:bg-slate-800/40"
                      >
                        <Eye className="h-3 w-3" />
                        View Provider Response
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    )
  );

  const renderIncidentsSection = (rows: MonitoringIncident[]) => (
    rows.length === 0 ? (
      <EmptyBox text="No monitoring incidents recorded for the selected filters." />
    ) : (
      <div className="max-h-[420px] overflow-x-auto overflow-y-auto rounded-2xl border dark:border-slate-800 border-slate-200 [scrollbar-width:thin] [scrollbar-color:#334155_transparent] dark:[color-scheme:dark]">
        <table className="w-full text-left text-xs">
          <thead className="sticky top-0 z-10 dark:bg-slate-900 bg-slate-50 text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">
            <tr>
              <th className="px-3 py-2.5 w-8">
                <input
                  type="checkbox"
                  checked={allFilteredIncidentsSelected}
                  onChange={toggleSelectAllIncidents}
                  aria-label="Select all incidents"
                  className="h-3.5 w-3.5 rounded border-slate-600 accent-primary-500 cursor-pointer"
                />
              </th>
              <th className="px-3 py-2.5">Domain &amp; Ref</th>
              <th className="px-3 py-2.5">Transition</th>
              <th className="px-3 py-2.5">Prev HTTP</th>
              <th className="px-3 py-2.5">Failure Response</th>
              <th className="px-3 py-2.5">Started</th>
              <th className="px-3 py-2.5">Downtime</th>
              <th className="px-3 py-2.5">Screenshot Status</th>
              <th className="px-3 py-2.5">Email Status</th>
              <th className="px-3 py-2.5 text-right">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y dark:divide-slate-800 divide-slate-200">
            {rows.map((inc) => {
              const downAlert = alertByIncidentAndType.get(`${inc.id}:website_offline`);
              const emailStatus: EmailDeliveryStatus = downAlert
                ? getEffectiveDeliveryStatus(downAlert)
                : inc.email_notification_status
                ? (inc.email_notification_status as EmailDeliveryStatus)
                : inc.downtime_email_sent
                ? 'accepted'
                : inc.review_status === 'reclassified'
                ? 'disabled'
                : 'not_configured';
              const elapsedSec = inc.duration_seconds ?? Math.max(1, Math.round((Date.now() - new Date(inc.detected_at).getTime()) / 1000));
              const trInfo = formatTransitionDisplay(inc);
              const failureInfo = formatFailureReasonDisplay(inc);
              return (
                <tr
                  key={inc.id}
                  className={selectedIncidentIds.has(inc.id) ? 'bg-primary-500/10' : 'dark:bg-slate-900/50 bg-white'}
                >
                  <td className="px-3 py-3">
                    <input
                      type="checkbox"
                      checked={selectedIncidentIds.has(inc.id)}
                      onChange={() => toggleIncidentSelection(inc.id)}
                      aria-label={`Select incident ${inc.incident_ref}`}
                      className="h-3.5 w-3.5 rounded border-slate-600 accent-primary-500 cursor-pointer"
                    />
                  </td>
                  <td className="px-4 py-3 text-xs">
                    <div className="font-semibold dark:text-white text-slate-900">{inc.domain_name}</div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          openIncidentByRef(inc.incident_ref, inc.id);
                        }}
                        className="font-mono text-[11px] text-primary-400 hover:text-primary-300 hover:underline"
                        title={`Open incident ${inc.incident_ref}`}
                      >
                        {inc.incident_ref}
                      </button>
                      {inc.review_status === 'reclassified' && (
                        <span title={inc.correction_reason ?? undefined} className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-medium text-slate-300">
                          Audited
                        </span>
                      )}
                      {inc.review_status === 'needs_review' && (
                        <span title={inc.correction_reason ?? undefined} className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-400">
                          Needs Review
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="px-4 py-3 text-xs whitespace-nowrap">
                    <span className="dark:text-slate-400 text-slate-500">{trInfo.prevPart}</span>
                    <span className="mx-1 text-slate-500">→</span>
                    <span className={`inline-flex rounded px-2 py-0.5 text-[11px] font-bold ${
                      inc.status === 'OPEN'
                        ? 'bg-error-500/15 text-error-400'
                        : trInfo.isReclassifiedHttp
                        ? 'bg-amber-500/15 text-amber-400'
                        : 'bg-accent-500/15 text-accent-400'
                    }`}>
                      {trInfo.endState}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs whitespace-nowrap">
                    {inc.previous_http_status !== null && inc.previous_http_status !== undefined ? (
                      <span className={`font-semibold ${getHttpStatusBadgeStyle(inc.previous_http_status).textClass}`}>
                        HTTP {inc.previous_http_status}
                      </span>
                    ) : (
                      <span className="dark:text-slate-400 text-slate-500">—</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-xs max-w-[200px]">
                    <div
                      className={`truncate ${failureInfo.reclassified4xx ? 'text-accent-400' : 'text-error-400'}`}
                      title={failureInfo.label}
                    >
                      {failureInfo.label}
                    </div>
                  </td>
                  <td className="px-4 py-3 text-xs dark:text-slate-400 text-slate-500 whitespace-nowrap">
                    {formatTimestamp(inc.detected_at, timeZone)}
                  </td>
                  <td className="px-4 py-3 text-xs font-mono dark:text-slate-300 text-slate-700 whitespace-nowrap">
                    {formatDuration(elapsedSec)}
                  </td>
                  <td className="px-4 py-3 text-xs">
                    <ScreenshotStatusBadge status={inc.screenshot_status} error={inc.screenshot_error} />
                  </td>
                  <td className="px-4 py-3 text-xs">
                    <div className="flex items-center gap-1.5">
                      <DeliveryBadge status={emailStatus} title={downAlert?.error ?? undefined} />
                      {downAlert && (emailStatus === 'failed' || emailStatus === 'bounced' || emailStatus === 'not_configured') && (
                        <button
                          type="button"
                          onClick={() => void handleRetryOrSync(downAlert.id, 'retry')}
                          disabled={retryingAlertId === downAlert.id}
                          className="rounded border border-primary-500/30 px-1.5 py-0.5 text-[10px] font-semibold text-primary-400 hover:bg-primary-500/15"
                        >
                          Retry
                        </button>
                      )}
                    </div>
                  </td>
                  <td className="px-4 py-3 text-right text-xs">
                    <button
                      type="button"
                      onClick={() => setSelectedIncident(inc)}
                      className="inline-flex items-center gap-1 rounded-lg border dark:border-slate-700 border-slate-300 px-2.5 py-1 text-xs font-medium dark:text-slate-200 text-slate-700 hover:bg-slate-800/40"
                    >
                      <Eye className="h-3.5 w-3.5" /> Details
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    )
  );

  const renderScreenshotsSection = (rows: MonitoringIncident[]) => (
    rows.length === 0 ? (
      <EmptyBox text="No downtime incidents with screenshot evidence checks yet." />
    ) : (
      <div className="grid gap-4 md:grid-cols-2">
        {rows.map((inc) => {
          const liveShotUrl = inc.screenshot_path ? signedUrls[inc.screenshot_path] : null;
          const histShotUrl = inc.last_good_screenshot_path ? signedUrls[inc.last_good_screenshot_path] : null;
          const recShotUrl = inc.recovery_screenshot_path ? signedUrls[inc.recovery_screenshot_path] : null;
          const displayUrl = liveShotUrl || histShotUrl;
          return (
            <div
              key={inc.id}
              className={`rounded-2xl border p-4 space-y-3 transition-colors ${
                selectedIncidentIds.has(inc.id)
                  ? 'border-primary-500/60 bg-primary-500/10'
                  : 'dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white'
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={selectedIncidentIds.has(inc.id)}
                      onChange={() => toggleIncidentSelection(inc.id)}
                      aria-label={`Select screenshot evidence ${inc.incident_ref}`}
                      className="h-3.5 w-3.5 rounded border-slate-600 accent-primary-500 cursor-pointer"
                    />
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        openIncidentByRef(inc.incident_ref, inc.id);
                      }}
                      className="font-mono text-xs font-bold text-primary-400 hover:text-primary-300 hover:underline"
                      title={`Open incident ${inc.incident_ref}`}
                    >
                      {inc.incident_ref}
                    </button>
                    <span className="font-semibold dark:text-white text-slate-900">{inc.domain_name}</span>
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] dark:text-slate-400 text-slate-500">
                    <ScreenshotStatusBadge status={inc.screenshot_status} error={inc.screenshot_error} />
                    <span>{SCREENSHOT_PROVIDER_LABELS[inc.screenshot_provider ?? 'none'] ?? inc.screenshot_provider ?? 'Not configured'}</span>
                    {(inc.screenshot_completed_at || inc.screenshot_captured_at) && (
                      <span>· {formatTimestamp(inc.screenshot_completed_at ?? inc.screenshot_captured_at, timeZone)}</span>
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedIncident(inc)}
                  className="rounded-lg border dark:border-slate-700 border-slate-300 px-2.5 py-1 text-xs font-medium dark:text-slate-300 text-slate-700 hover:bg-slate-800/40"
                >
                  Incident Details
                </button>
              </div>

              {displayUrl ? (
                <div className="space-y-2">
                  {!liveShotUrl && histShotUrl && (
                    <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-[11px] text-amber-300">
                      Historical reference screenshot (captured {inc.last_good_screenshot_at ? formatTimestamp(inc.last_good_screenshot_at, timeZone) : 'earlier'}) — live offline capture reported: <strong>{inc.screenshot_status}</strong>{inc.screenshot_error ? ` (${inc.screenshot_error})` : ''}.
                    </div>
                  )}
                  <button
                    type="button"
                    onClick={() => setPreviewUrl({
                      url: displayUrl,
                      title: `${inc.domain_name} (${inc.incident_ref})`,
                      filename: `${inc.domain_name}-${inc.incident_ref}.png`,
                    })}
                    className="block w-full overflow-hidden rounded-xl border dark:border-slate-800 border-slate-200"
                  >
                    <img
                      src={displayUrl}
                      alt={`Screenshot evidence for ${inc.domain_name} (${inc.incident_ref})`}
                      className="w-full max-h-56 object-cover object-top transition-transform hover:scale-[1.01]"
                    />
                  </button>
                  <div className="flex flex-wrap items-center gap-3 text-xs">
                    <button
                      type="button"
                      onClick={() => setPreviewUrl({
                        url: displayUrl,
                        title: `${inc.domain_name} (${inc.incident_ref})`,
                        filename: `${inc.domain_name}-${inc.incident_ref}.png`,
                      })}
                      className="inline-flex items-center gap-1 text-primary-400 hover:underline"
                    >
                      <Eye className="h-3.5 w-3.5" /> Secure Preview
                    </button>
                    <a
                      href={displayUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 dark:text-slate-300 text-slate-600 hover:underline"
                    >
                      <ExternalLink className="h-3.5 w-3.5" /> Open signed link
                    </a>
                    <a
                      href={displayUrl}
                      download={`${inc.domain_name}-${inc.incident_ref}.png`}
                      className="inline-flex items-center gap-1 dark:text-slate-400 text-slate-500 hover:dark:text-white"
                    >
                      <Download className="h-3.5 w-3.5" /> Download PNG
                    </a>
                  </div>
                </div>
              ) : (
                <div className="rounded-xl border border-amber-500/20 dark:bg-slate-950/60 bg-amber-50/40 p-4 text-xs dark:text-slate-300 text-slate-700 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="font-semibold text-amber-400">
                      Screenshot Capture Failed ({inc.screenshot_status})
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleCaptureScreenshot(inc)}
                      disabled={retryingScreenshotId === inc.id}
                      className="inline-flex items-center gap-1 rounded-lg bg-primary-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-primary-700 disabled:opacity-50"
                    >
                      {retryingScreenshotId === inc.id ? (
                        <Loader2 className="h-3 w-3 animate-spin" />
                      ) : (
                        <Camera className="h-3 w-3" />
                      )}
                      {retryingScreenshotId === inc.id ? 'Capturing...' : 'Capture Screenshot'}
                    </button>
                  </div>
                  <p>{formatScreenshotFailureText(inc.screenshot_error)}</p>
                  <p className="text-[11px] dark:text-slate-500 text-slate-500">
                    Diagnostics preserved: HTTP {inc.http_status ?? 'N/A'} · DNS: {inc.dns_status ?? 'N/A'} · TLS: {inc.tls_status ?? 'N/A'}
                  </p>
                </div>
              )}

              {recShotUrl && (
                <div className="mt-3 space-y-2 border-t dark:border-slate-800 border-slate-200 pt-3">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="inline-flex items-center gap-1 font-semibold text-accent-400">
                      <CheckCircle2 className="h-3 w-3" /> Online Recovery Screenshot
                    </span>
                    {inc.recovery_screenshot_captured_at && (
                      <span className="dark:text-slate-400 text-slate-500">
                        {formatTimestamp(inc.recovery_screenshot_captured_at, timeZone)}
                      </span>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => setPreviewUrl({
                      url: recShotUrl,
                      title: `${inc.domain_name} (${inc.incident_ref} Online Recovery)`,
                      filename: `${inc.domain_name}-${inc.incident_ref}-online.png`,
                    })}
                    className="block w-full overflow-hidden rounded-xl border border-accent-500/30"
                  >
                    <img
                      src={recShotUrl}
                      alt={`Recovery screenshot for ${inc.domain_name} (${inc.incident_ref})`}
                      className="w-full max-h-48 object-cover object-top transition-transform hover:scale-[1.01]"
                    />
                  </button>
                </div>
              )}
            </div>
          );
        })}
      </div>
    )
  );

  const renderEventsSection = (rows: IncidentEvent[]) => (
    <div className="space-y-4">
      {transitions.length > 0 && (
        <div className="overflow-x-auto overflow-y-auto max-h-[420px] rounded-2xl border dark:border-slate-800 border-slate-200 [scrollbar-width:thin] [scrollbar-color:#334155_transparent] dark:[color-scheme:dark]">
          <div className="border-b dark:border-slate-800 dark:bg-slate-900 border-slate-200 bg-slate-50 px-4 py-2.5 text-xs font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">
            Status Transitions ({transitions.length})
          </div>
          <div className="divide-y dark:divide-slate-800 divide-slate-200 dark:bg-slate-900/40 bg-white">
            {transitions.slice(0, 15).map((tr) => {
              const isOutage = tr.new_status === 'DOWN' || tr.new_status === 'UNREACHABLE';
              const isHttpChange = tr.transition_kind === 'http_response_change';
              return (
                <div key={tr.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-semibold dark:text-white text-slate-900">{tr.domain_name}</span>
                    <span className="dark:text-slate-400 text-slate-500">
                      {tr.previous_status} ({tr.previous_http_status !== null ? `HTTP ${tr.previous_http_status}` : '—'}) →
                    </span>
                    <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
                      isOutage
                        ? 'bg-error-500/15 text-error-400'
                        : isHttpChange
                        ? 'bg-amber-500/15 text-amber-400'
                        : 'bg-accent-500/15 text-accent-400'
                    }`}>
                      {tr.new_status} ({tr.new_http_status !== null ? `HTTP ${tr.new_http_status}` : 'No Response'})
                    </span>
                    {isHttpChange && (
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">HTTP change</span>
                    )}
                    {tr.review_status === 'reclassified' && (
                      <span title={tr.correction_reason ?? undefined} className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">Audited</span>
                    )}
                    {tr.incident_ref && (
                      <button type="button" onClick={() => openIncidentByRef(tr.incident_ref, tr.incident_id)} className="font-mono text-primary-400 hover:underline">
                        {tr.incident_ref}
                      </button>
                    )}
                    {tr.failure_reason && (
                      <span className={`${isOutage ? 'text-error-400' : 'text-amber-400'} truncate max-w-xs`} title={tr.failure_reason}>
                        {tr.failure_reason}
                      </span>
                    )}
                  </div>
                  <span className="dark:text-slate-500 text-slate-400 whitespace-nowrap">
                    {formatTimestamp(tr.transitioned_at, timeZone)} {timeZone.id}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}
      {rows.length === 0 ? (
        <EmptyBox text="No monitoring incident lifecycle events match your filters." />
      ) : (
        <div className="divide-y dark:divide-slate-800 divide-slate-200 overflow-hidden rounded-2xl border dark:border-slate-800 dark:bg-slate-900/50 border-slate-200 bg-white">
          {rows.map((ev) => {
            const recipient = typeof ev.details?.recipient === 'string' ? ev.details.recipient : null;
            const deliveryStatus = typeof ev.details?.delivery_status === 'string' ? ev.details.delivery_status : null;
            return (
              <div key={ev.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs">
                <div className="flex min-w-0 flex-wrap items-center gap-2.5">
                  <span className="rounded bg-slate-800/80 px-2 py-0.5 font-mono text-[10px] text-slate-200">
                    {ev.event_type}
                  </span>
                  <span className="font-mono font-semibold dark:text-primary-400 text-primary-600">{ev.domain_name}</span>
                  <span className="dark:text-slate-200 text-slate-700">{ev.title}</span>
                  {recipient && <span className="break-all text-slate-400">To: {recipient}</span>}
                  {deliveryStatus && <span className="text-slate-400">{deliveryStatus}</span>}
                  {ev.incident_ref && (
                    <button
                      type="button"
                      onClick={() => openIncidentByRef(ev.incident_ref, ev.incident_id)}
                      className="font-mono text-primary-400 hover:underline shrink-0"
                    >
                      {ev.incident_ref}
                    </button>
                  )}
                </div>
                <span className="dark:text-slate-500 text-slate-400 whitespace-nowrap">
                  {formatTimestamp(ev.created_at, timeZone)} {timeZone.id}
                </span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );

  return (
    <div className="space-y-6">
      {/* Header + Refresh */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2.5 text-2xl font-bold dark:text-white text-slate-900">
            <Bell className="h-6 w-6 text-primary-500" />
            {adminMode ? 'Platform Email Alerts & Incident Operations' : 'Membership & Email Alert Center'}
          </h1>
          <p className="mt-1 text-sm dark:text-slate-400 text-slate-600">
            {adminMode
              ? 'Platform-wide view of incident alerts, provider delivery states, recovery notices, and downtime screenshot evidence.'
              : 'Configure monitoring email notifications, inspect active downtime incidents, verify provider delivery, and review screenshot evidence.'}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {failedAlertsList.length > 0 && (
            <button
              type="button"
              onClick={() => void handleRetryAllFailedEmails()}
              disabled={retryingAllFailed || loading}
              className="flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs font-semibold text-amber-300 transition-colors hover:bg-amber-500/20 disabled:opacity-50"
            >
              <RotateCw className={`h-3.5 w-3.5 ${retryingAllFailed ? 'animate-spin' : ''}`} />
              {retryingAllFailed
                ? `Retrying (${failedAlertsList.length})...`
                : `Retry Failed Emails (${failedAlertsList.length})`}
            </button>
          )}
          <button
            type="button"
            onClick={() => void loadAll()}
            disabled={loading}
            className="flex items-center gap-1.5 rounded-lg border dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800 border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* Provider, Sender, Recipient & Delivery Lifecycle Summary Cards */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-6">
        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="flex items-center justify-between text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">
            <span>Notification Status</span>
            <span className="inline-flex items-center gap-1 rounded bg-primary-500/15 px-1.5 py-0.5 text-[10px] text-primary-400">
              <Crown className="h-3 w-3" /> {profile?.membership_status ?? 'FREE'}
            </span>
          </div>
          <div className="mt-2 flex items-center gap-2">
            <span className={`h-2.5 w-2.5 rounded-full ${alertsEnabled ? 'bg-accent-500' : 'bg-amber-400'}`} />
            <span className="text-base font-bold dark:text-white text-slate-900">
              {alertsEnabled ? 'Enabled' : 'Disabled'}
            </span>
          </div>
          <p className="mt-1 text-[11px] dark:text-slate-500 text-slate-400">
            {openIncidentsCount} active {openIncidentsCount === 1 ? 'incident' : 'incidents'}
          </p>
        </div>

        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">
            Provider &amp; Sender
          </div>
          <div className="mt-2 truncate text-xs font-bold dark:text-white text-slate-900" title={resendDiag?.from_email ?? 'Not configured'}>
            {resendDiag?.from_email ?? 'Not configured (RESEND_FROM_EMAIL missing)'}
          </div>
          <p className={`mt-1 text-[11px] font-medium ${resendDiag?.domain_verified ? 'text-accent-400' : 'text-amber-400'}`}>
            Resend · {resendDiag?.domain_verified ? 'Domain Verified' : resendDiag?.using_default_onboarding ? 'Sender Missing' : `Domain: ${resendDiag?.domain_status ?? 'Checking'}`}
          </p>
        </div>

        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">
            Recipient Email
          </div>
          <div className="mt-2 break-words text-sm font-semibold dark:text-white text-slate-900" title={effectiveRecipient}>
            {effectiveRecipient}
          </div>
          <p className="mt-1 text-[11px] dark:text-slate-500 text-slate-400">
            {recipientDraft.trim() ? (recipientDirty ? 'Custom recipient (unsaved)' : 'Saved notification address') : 'Using account email'}
          </p>
        </div>

        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">
            Last Provider Acceptance
          </div>
          <div className="mt-2 truncate text-xs font-semibold text-primary-400">
            {lastAcceptedAlert ? formatTimestamp(lastAcceptedAlert.accepted_at ?? lastAcceptedAlert.created_at, timeZone) : 'None recorded'}
          </div>
          <p className="mt-1 truncate text-[11px] dark:text-slate-500 text-slate-400" title={lastAcceptedAlert?.provider_message_id ?? undefined}>
            {lastAcceptedAlert?.provider_message_id ? `ID: ${lastAcceptedAlert.provider_message_id.slice(0, 14)}…` : 'API acceptance ≠ delivery'}
          </p>
        </div>

        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">
            Last Confirmed Delivery
          </div>
          <div className="mt-2 truncate text-xs font-semibold text-accent-400">
            {lastDeliveredAlert ? formatTimestamp(lastDeliveredAlert.delivered_at ?? lastDeliveredAlert.created_at, timeZone) : 'Not confirmed yet'}
          </div>
          <p className="mt-1 truncate text-[11px] dark:text-slate-500 text-slate-400">
            {lastDeliveredAlert
              ? `${ALERT_TYPE_LABELS[lastDeliveredAlert.alert_type] ?? lastDeliveredAlert.alert_type}`
              : resendDiag?.webhook_secret_configured
              ? 'Awaiting email.delivered webhook'
              : 'Configure Resend webhook secret'}
          </p>
        </div>

        <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wide dark:text-slate-400 text-slate-500">
            Last Failure &amp; Reason
          </div>
          <div className="mt-2 truncate text-xs font-semibold dark:text-error-400 text-error-600">
            {lastFailedAlert ? formatTimestamp(lastFailedAlert.failed_at ?? lastFailedAlert.created_at, timeZone) : 'No failures'}
          </div>
          <p className="mt-1 truncate text-[11px] dark:text-slate-500 text-slate-400" title={lastFailedAlert?.error ?? undefined}>
            {lastFailedAlert?.error ?? 'All recorded dispatches healthy'}
          </p>
        </div>
      </div>

      {/* Email Provider Diagnostic Banner */}
      {resendDiag && (!resendDiag.domain_verified || !resendDiag.webhook_secret_configured || resendDiag.diagnostic_error) && (
        <div className="rounded-2xl border border-amber-500/30 bg-amber-500/10 p-4 text-xs space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-amber-300">
              <AlertCircle className="h-4 w-4 shrink-0" />
              Email Configuration Status: {!resendDiag.domain_verified ? 'Domain Verification Required (HTTP 403 Prevention)' : 'Webhook Signature Verification Incomplete'}
            </div>
            <a
              href="https://resend.com/domains"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 rounded-lg border border-amber-400/40 px-2.5 py-1 text-[11px] font-semibold text-amber-200 hover:bg-amber-500/20"
            >
              Verify Domain at resend.com/domains <ExternalLink className="h-3 w-3" />
            </a>
          </div>
          <p className="dark:text-slate-300 text-slate-700 leading-relaxed">
            {resendDiag.diagnostic_error ??
              'External recipient delivery requires a verified sending domain and RESEND_FROM_EMAIL configured in Supabase Edge Function Secrets.'}
          </p>
          <div className="grid gap-2 pt-1 sm:grid-cols-3 text-[11px]">
            <div className="rounded-lg dark:bg-slate-950/60 bg-white/70 px-3 py-2">
              <span className="text-slate-400">Sender Domain:</span>{' '}
              <span className="font-mono font-semibold dark:text-white text-slate-900">{resendDiag.sender_domain ?? 'resend.dev (testing only)'}</span>
              <span className={`ml-1.5 font-semibold ${resendDiag.domain_verified ? 'text-accent-400' : 'text-error-400'}`}>
                ({resendDiag.domain_status})
              </span>
            </div>
            <div className="rounded-lg dark:bg-slate-950/60 bg-white/70 px-3 py-2">
              <span className="text-slate-400">Webhook Secret:</span>{' '}
              <span className={`font-semibold ${resendDiag.webhook_secret_configured ? 'text-accent-400' : 'text-amber-300'}`}>
                {resendDiag.webhook_secret_configured ? 'Configured (Svix Verified)' : 'Missing RESEND_WEBHOOK_SECRET'}
              </span>
            </div>
            <div className="rounded-lg dark:bg-slate-950/60 bg-white/70 px-3 py-2 truncate" title={resendDiag.webhook_url}>
              <span className="text-slate-400">Webhook URL:</span>{' '}
              <span className="font-mono dark:text-slate-200 text-slate-800">{resendDiag.webhook_url}</span>
            </div>
          </div>
        </div>
      )}

      {/* Section 1: Alert Configuration */}
      <section className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/60 border-slate-200 bg-white p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-base font-semibold dark:text-white text-slate-900">
              <ShieldCheck className="h-4 w-4 text-primary-500" />
              Alert Configuration
            </h2>
            <p className="mt-0.5 text-xs dark:text-slate-400 text-slate-500">
              Control uptime, recovery, SSL expiry, and threat notifications for your monitored domains.
            </p>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={alertsEnabled}
            onClick={() => setAlertsEnabled((v) => !v)}
            className={`inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-semibold transition-colors ${
              alertsEnabled
                ? 'border-accent-500/30 bg-accent-500/15 text-accent-500'
                : 'dark:border-slate-700 dark:bg-slate-800 dark:text-slate-400 border-slate-300 bg-slate-100 text-slate-600'
            }`}
          >
            <span className={`h-2 w-2 rounded-full ${alertsEnabled ? 'bg-accent-500' : 'bg-slate-400'}`} />
            {alertsEnabled ? 'Notifications Enabled' : 'Notifications Disabled'}
          </button>
        </div>

        <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-end">
          <div className="flex-1">
            <label htmlFor="alertRecipientInput" className="mb-1 block text-xs font-semibold dark:text-slate-300 text-slate-700">
              Notification Recipient Email
            </label>
            <input
              id="alertRecipientInput"
              type="email"
              value={accountEmail ?? ''}
              readOnly
              disabled
              placeholder={accountEmail ?? 'Verified account email'}
              aria-describedby="alertRecipientState"
              className="w-full cursor-not-allowed rounded-xl border border-slate-300 bg-slate-100 px-3 py-2 text-sm text-slate-500 outline-none dark:border-slate-700 dark:bg-slate-900/70 dark:text-slate-300"
            />
            <p id="alertRecipientState" className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
              Alerts are locked to your verified account email only. Other recipient emails are disabled.
            </p>
            <p id={recipientInvalid ? 'alertRecipientError' : 'alertRecipientState'} className={`mt-1 text-[11px] ${recipientInvalid ? 'text-error-500' : recipientDirty ? 'text-amber-400' : 'dark:text-slate-500 text-slate-400'}`}>
              {recipientInvalid ? 'Enter a valid email address (for example, name@company.com).' : recipientDirty ? 'Unsaved recipient changes' : 'Recipient settings saved'}
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => void handleSaveConfig()}
              disabled={configSaving}
              className="inline-flex items-center gap-1.5 rounded-xl bg-primary-600 px-4 py-2 text-xs font-semibold text-white hover:bg-primary-700 disabled:opacity-50"
            >
              {configSaving ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Save className="h-3.5 w-3.5" />}
              Save Settings
            </button>
            <button
              type="button"
              onClick={() => void handleSendTest()}
              disabled={testingEmail}
              className="inline-flex items-center gap-1.5 rounded-xl border dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700 border-slate-300 bg-slate-100 px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-200 disabled:opacity-50"
            >
              {testingEmail ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Send className="h-3.5 w-3.5" />}
              Test Email
            </button>
          </div>
        </div>

        {configAck && (
          <div
            role="status"
            className={`mt-3 flex items-start gap-2 rounded-xl border px-3.5 py-2.5 text-xs ${
              configAck.ok
                ? 'border-accent-500/30 bg-accent-500/10 text-accent-700 dark:text-accent-300'
                : 'border-error-500/30 bg-error-500/10 text-error-600 dark:text-error-400'
            }`}
          >
            {configAck.ok ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" /> : <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />}
            <span>{configAck.text}</span>
          </div>
        )}
      </section>

      {/* Section Navigation */}
      <div className="flex flex-wrap gap-2 border-b dark:border-slate-800 border-slate-200 pb-3">
        {([
          { id: 'overview', label: 'All Sections', icon: Bell },
          { id: 'incidents', label: `Current Incidents (${filteredIncidents.length})`, icon: ShieldAlert },
          { id: 'screenshots', label: `Screenshot Evidence (${filteredIncidents.length})`, icon: Camera },
          { id: 'notifications', label: `Email History (${filteredAlerts.length})`, icon: Mail },
          { id: 'history', label: `Incident Event Log (${filteredEvents.length})`, icon: Activity },
        ] as const).map((t) => {
          const Icon = t.icon;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => setSectionTab(t.id)}
              className={`flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors ${
                sectionTab === t.id
                  ? 'bg-primary-600 text-white'
                  : 'dark:text-slate-400 dark:hover:bg-slate-800 text-slate-600 hover:bg-slate-100'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {t.label}
            </button>
          );
        })}
      </div>

      {/* Filters & search */}
      <div className="space-y-3">
        <div className="flex flex-wrap gap-1.5">
          {([
            { id: 'all', label: 'All types' },
            { id: 'downtime', label: 'Domain Offline' },
            { id: 'recovery', label: 'Domain Recovered' },
            { id: 'ssl', label: 'SSL Alerts' },
            { id: 'threat', label: 'Threat Intelligence' },
            { id: 'additions', label: 'Domain Additions' },
            { id: 'failed', label: 'Failed Delivery' },
          ] as const).map((pill) => (
            <button
              key={pill.id}
              type="button"
              onClick={() => setCategory(pill.id)}
              className={`rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors ${
                category === pill.id
                  ? 'dark:bg-slate-800 dark:text-white bg-slate-900 text-white'
                  : 'dark:text-slate-400 dark:hover:bg-slate-800/60 text-slate-600 hover:bg-slate-200'
              }`}
            >
              {pill.label}
            </button>
          ))}
        </div>

        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search domain, recipient, subject, or incident ID (DP-INC-...)..."
              className="w-full rounded-xl border dark:border-slate-800 dark:bg-slate-900 dark:text-white border-slate-300 bg-white py-2 pl-9 pr-3 text-sm outline-none focus:border-primary-500"
            />
          </div>
          <select
            aria-label="Incident status filter"
            value={incidentFilter}
            onChange={(e) => setIncidentFilter(e.target.value as 'all' | 'OPEN' | 'RESOLVED')}
            className="rounded-xl border dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white px-3 py-2 text-xs font-medium outline-none focus:border-primary-500"
          >
            <option value="all">All incident states</option>
            <option value="OPEN">Open (Offline)</option>
            <option value="RESOLVED">Resolved (Recovered)</option>
          </select>
          <select
            aria-label="Date range filter"
            value={dateFilter}
            onChange={(e) => setDateFilter(e.target.value as DateFilter)}
            className="rounded-xl border dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white px-3 py-2 text-xs font-medium outline-none focus:border-primary-500"
          >
            <option value="all">All dates</option>
            <option value="24h">Last 24 hours</option>
            <option value="7d">Last 7 days</option>
            <option value="30d">Last 30 days</option>
            <option value="custom">Custom date</option>
          </select>
          {dateFilter === 'custom' && (
            <div className="flex items-center gap-1.5">
              <input
                type="date"
                value={customFrom}
                onChange={(e) => setCustomFrom(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-slate-200 outline-none focus:border-primary-500"
                aria-label="From date"
              />
              <span className="text-xs text-slate-500">to</span>
              <input
                type="date"
                value={customTo}
                onChange={(e) => setCustomTo(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-slate-200 outline-none focus:border-primary-500"
                aria-label="To date"
              />
            </div>
          )}
          <select
            aria-label="Delivery status filter"
            value={deliveryFilter}
            onChange={(e) => setDeliveryFilter(e.target.value as DeliveryFilter)}
            className="rounded-xl border dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 border-slate-300 bg-white px-3 py-2 text-xs font-medium outline-none focus:border-primary-500"
          >
            <option value="all">All delivery states</option>
            <option value="pending">Pending</option>
            <option value="queued">Queued</option>
            <option value="accepted">Accepted (Awaiting Webhook)</option>
            <option value="delivered">Delivered (Confirmed)</option>
            <option value="retry_scheduled">Retry Scheduled</option>
            <option value="failed">Failed</option>
            <option value="bounced">Bounced</option>
            <option value="not_configured">Not Configured</option>
            <option value="disabled">Disabled</option>
          </select>
        </div>
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded-xl border border-error-500/20 bg-error-500/10 px-4 py-3 text-sm text-error-500">
          <AlertCircle className="h-4 w-4 shrink-0" />
          {error}
        </div>
      )}

      {loading ? (
        <div className="flex items-center justify-center py-16">
          <Loader2 className="h-7 w-7 animate-spin text-primary-500" />
        </div>
      ) : (
        <div className="space-y-8">
          {(sectionTab === 'overview' || sectionTab === 'incidents') && (
            <section className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold dark:text-slate-200 text-slate-800">
                  Current &amp; Recent Incidents ({filteredIncidents.length})
                </h2>
                {filteredIncidents.length > 0 && (
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={toggleSelectAllIncidents}
                      className="rounded-lg border border-slate-700 bg-slate-900/70 px-2.5 py-1 text-xs font-medium text-slate-300 transition-colors hover:bg-slate-800"
                    >
                      {allFilteredIncidentsSelected
                        ? `Clear (${selectedIncidentIds.size})`
                        : selectedIncidentIds.size > 0
                        ? `Select All (${selectedIncidentIds.size} selected)`
                        : 'Select All'}
                    </button>
                    <button
                      type="button"
                      onClick={handleExportIncidentsCsv}
                      className="rounded-lg border border-slate-700 bg-slate-900/70 px-2.5 py-1 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800"
                    >
                      {selectedIncidentIds.size > 0 ? `Export CSV (${selectedIncidentIds.size})` : 'Export CSV'}
                    </button>
                    <button
                      type="button"
                      onClick={() => void loadAll()}
                      disabled={loading}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900/70 px-2.5 py-1 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800 disabled:opacity-50"
                    >
                      <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
                      Refresh
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleDeleteSelectedIncidents()}
                      disabled={selectedIncidentIds.size === 0 || deletingIncidents}
                      className="rounded-lg border border-error-500/40 bg-error-500/10 px-2.5 py-1 text-xs font-semibold text-error-400 transition-colors hover:bg-error-500/20 disabled:cursor-not-allowed disabled:opacity-45"
                    >
                      {deletingIncidents
                        ? 'Deleting...'
                        : selectedIncidentIds.size > 0
                        ? `Delete Logs (${selectedIncidentIds.size})`
                        : 'Delete Logs'}
                    </button>
                  </div>
                )}
              </div>
              {renderIncidentsSection(sectionTab === 'overview' ? filteredIncidents.slice(0, 8) : filteredIncidents)}
            </section>
          )}

          {(sectionTab === 'overview' || sectionTab === 'screenshots') && (
            <section className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold dark:text-slate-200 text-slate-800">
                  Screenshot Evidence ({filteredIncidents.length})
                </h2>
                <div className="flex items-center gap-2">
                  {filteredIncidents.length > 0 && (
                    <button
                      type="button"
                      onClick={toggleSelectAllIncidents}
                      className="rounded-lg border border-slate-700 bg-slate-900/70 px-2.5 py-1 text-xs font-medium text-slate-300 transition-colors hover:bg-slate-800"
                    >
                      {allFilteredIncidentsSelected
                        ? `Clear (${selectedIncidentIds.size})`
                        : selectedIncidentIds.size > 0
                        ? `Select All (${selectedIncidentIds.size} selected)`
                        : 'Select All'}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => void loadAll()}
                    disabled={loading}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900/70 px-2.5 py-1 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800 disabled:opacity-50"
                  >
                    <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
                    Refresh
                  </button>
                </div>
              </div>
              {renderScreenshotsSection(sectionTab === 'overview' ? filteredIncidents.slice(0, 6) : filteredIncidents)}
            </section>
          )}

          {(sectionTab === 'overview' || sectionTab === 'notifications') && (
            <section className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold dark:text-slate-200 text-slate-800">
                  Email Notification History ({filteredAlerts.length})
                </h2>
                {(() => {
                  const failedAlerts = filteredAlerts.filter((a) => {
                    const st = getEffectiveDeliveryStatus(a);
                    return st === 'failed' || st === 'not_configured' || st === 'bounced';
                  });
                  if (failedAlerts.length === 0) return null;
                  return (
                    <button
                      type="button"
                      onClick={async () => {
                        if (!window.confirm(`Delete ${failedAlerts.length} failed notification log${failedAlerts.length === 1 ? '' : 's'}?`)) return;
                        const { error: delErr } = await supabase
                          .from('email_alerts')
                          .delete()
                          .in('id', failedAlerts.map((a) => a.id));
                        if (delErr) {
                          setError(delErr.message);
                        } else {
                          await loadAll();
                        }
                      }}
                      className="rounded-lg border border-error-500/40 bg-error-500/10 px-2.5 py-1 text-xs font-semibold text-error-400 transition-colors hover:bg-error-500/20"
                    >
                      Clear Failed ({failedAlerts.length})
                    </button>
                  );
                })()}
              </div>
              {renderNotificationsTable(sectionTab === 'overview' ? filteredAlerts.slice(0, 20) : filteredAlerts)}
            </section>
          )}

          {(sectionTab === 'overview' || sectionTab === 'history') && (
            <section className="space-y-3">
              <h2 className="text-sm font-semibold dark:text-slate-200 text-slate-800">
                Monitoring Incident History ({filteredEvents.length})
              </h2>
              {renderEventsSection(sectionTab === 'overview' ? filteredEvents.slice(0, 25) : filteredEvents)}
            </section>
          )}
        </div>
      )}

      {selectedIncident && (
        <IncidentDetailModal
          incident={selectedIncident}
          adminMode={adminMode}
          signedUrl={
            selectedIncident.screenshot_path
              ? signedUrls[selectedIncident.screenshot_path] ?? null
              : selectedIncident.last_good_screenshot_path
              ? signedUrls[selectedIncident.last_good_screenshot_path] ?? null
              : null
          }
          recoverySignedUrl={
            selectedIncident.recovery_screenshot_path
              ? signedUrls[selectedIncident.recovery_screenshot_path] ?? null
              : null
          }
          capturingScreenshot={retryingScreenshotId === selectedIncident.id}
          onCaptureScreenshot={() => void handleCaptureScreenshot(selectedIncident)}
          onClose={() => setSelectedIncident(null)}
        />
      )}

      {providerModalAlert && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
          onClick={() => setProviderModalAlert(null)}
        >
          <div
            role="dialog"
            aria-modal="true"
            className="w-full max-w-xl rounded-2xl border dark:border-slate-800 dark:bg-slate-900 border-slate-200 bg-white shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b dark:border-slate-800 border-slate-200 px-5 py-3.5">
              <div>
                <h3 className="text-sm font-bold dark:text-white text-slate-900">Provider Delivery Inspection</h3>
                <p className="text-[11px] dark:text-slate-400 text-slate-500">
                  {ALERT_TYPE_LABELS[providerModalAlert.alert_type] ?? providerModalAlert.alert_type} · {providerModalAlert.domain_name ?? 'Console'}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setProviderModalAlert(null)}
                className="flex h-8 w-8 items-center justify-center rounded-lg dark:text-slate-400 dark:hover:bg-slate-800 text-slate-500 hover:bg-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="p-5 space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-2.5">
                <DiagTile label="Provider" value={providerModalAlert.provider ?? 'resend'} />
                <DiagTile label="Delivery State" value={DELIVERY_LABELS[getEffectiveDeliveryStatus(providerModalAlert)] ?? getEffectiveDeliveryStatus(providerModalAlert)} />
                <DiagTile label="Sender" value={providerModalAlert.sender_email ?? resendDiag?.from_email ?? '—'} />
                <DiagTile label="Recipient" value={providerModalAlert.recipient ?? '—'} />
                <DiagTile label="Message ID" value={providerModalAlert.provider_message_id ?? 'None'} />
                <DiagTile label="Permanent Failure" value={providerModalAlert.permanent_failure ? 'Yes (no auto-retry)' : 'No'} />
                <DiagTile label="Accepted At" value={providerModalAlert.accepted_at ? formatTimestamp(providerModalAlert.accepted_at, timeZone) : '—'} />
                <DiagTile label="Confirmed Delivered At" value={providerModalAlert.delivered_at ? formatTimestamp(providerModalAlert.delivered_at, timeZone) : '—'} />
              </div>
              {providerModalAlert.error && (
                <div className="rounded-xl border border-error-500/30 bg-error-500/10 p-3 text-error-400">
                  <div className="font-semibold">Actual Failure Reason</div>
                  <p className="mt-1 break-words">{providerModalAlert.error}</p>
                </div>
              )}
              <div>
                <div className="mb-1 font-semibold dark:text-slate-300 text-slate-700">Raw Provider Payload</div>
                <pre className="max-h-52 overflow-auto rounded-xl border dark:border-slate-800 dark:bg-slate-950 border-slate-200 bg-slate-50 p-3 font-mono text-[11px] dark:text-slate-300 text-slate-800">
                  {JSON.stringify(
                    providerModalAlert.provider_response ?? {
                      provider: providerModalAlert.provider ?? 'resend',
                      provider_message_id: providerModalAlert.provider_message_id ?? null,
                      delivery_status: getEffectiveDeliveryStatus(providerModalAlert),
                      error: providerModalAlert.error ?? null,
                    },
                    null,
                    2,
                  )}
                </pre>
              </div>
            </div>
          </div>
        </div>
      )}

      {previewUrl && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
          onClick={() => setPreviewUrl(null)}
        >
          <div
            className="w-full max-w-4xl rounded-2xl border dark:border-slate-800 dark:bg-slate-900 border-slate-200 bg-white p-4 shadow-2xl space-y-3"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between gap-3">
              <span className="text-sm font-semibold dark:text-white text-slate-900">{previewUrl.title}</span>
              <div className="flex items-center gap-2">
                <a
                  href={previewUrl.url}
                  download={previewUrl.filename}
                  className="inline-flex items-center gap-1 rounded-lg bg-primary-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-primary-700"
                >
                  <Download className="h-3.5 w-3.5" /> Download PNG
                </a>
                <button
                  type="button"
                  onClick={() => setPreviewUrl(null)}
                  className="rounded-lg p-1.5 dark:text-slate-400 dark:hover:bg-slate-800 text-slate-500 hover:bg-slate-100"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>
            <img src={previewUrl.url} alt={previewUrl.title} className="w-full max-h-[75vh] object-contain rounded-xl border dark:border-slate-800 border-slate-200" />
          </div>
        </div>
      )}
    </div>
  );
}

function ScreenshotStatusBadge({ status, error }: { status: MonitoringIncident['screenshot_status']; error?: string | null }) {
  if (status === 'captured') {
    return (
      <span className="inline-flex items-center gap-1 rounded-md bg-accent-500/15 px-2 py-0.5 text-[11px] font-semibold text-accent-500">
        <Camera className="h-3 w-3" /> Screenshot Captured
      </span>
    );
  }
  if (status === 'error_page_captured') {
    return (
      <span className="inline-flex items-center gap-1 rounded-md bg-primary-500/15 px-2 py-0.5 text-[11px] font-semibold text-primary-400">
        <Camera className="h-3 w-3" /> Browser Error Captured
      </span>
    );
  }
  if (status === 'retry_scheduled') {
    return (
      <span title={error ?? undefined} className="inline-flex items-center gap-1 rounded-md bg-amber-500/15 px-2 py-0.5 text-[11px] font-semibold text-amber-400">
        <RotateCw className="h-3 w-3" /> Retry Scheduled
      </span>
    );
  }
  if (status === 'pending') {
    return (
      <span className="inline-flex items-center gap-1 rounded-md bg-slate-500/15 px-2 py-0.5 text-[11px] font-semibold text-slate-400">
        <Clock className="h-3 w-3" /> Capture Pending
      </span>
    );
  }
  return (
    <span title={error ?? undefined} className="inline-flex items-center gap-1 rounded-md bg-error-500/15 px-2 py-0.5 text-[11px] font-semibold text-error-400">
      <AlertCircle className="h-3 w-3" /> Capture Failed
    </span>
  );
}

function EmptyBox({ text }: { text: string }) {
  return (
    <div className="rounded-2xl border dark:border-slate-800 dark:bg-slate-900/40 border-slate-200 bg-white py-10 text-center text-sm dark:text-slate-400 text-slate-500">
      {text}
    </div>
  );
}

function IncidentDetailModal({
  incident,
  adminMode,
  signedUrl,
  recoverySignedUrl,
  capturingScreenshot,
  onCaptureScreenshot,
  onClose,
}: {
  incident: MonitoringIncident;
  adminMode: boolean;
  signedUrl: string | null;
  recoverySignedUrl: string | null;
  capturingScreenshot: boolean;
  onCaptureScreenshot: () => void;
  onClose: () => void;
}) {
  const { timeZone } = useApp();
  const [timeline, setTimeline] = useState<IncidentEvent[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    fetchIncidentEvents(incident.id, adminMode)
      .then((rows) => { if (active) setTimeline(rows); })
      .catch(() => { /* ignore */ })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [incident.id, adminMode, incident.screenshot_completed_at]);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm animate-fade-in"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-2xl border dark:border-slate-800 dark:bg-slate-900 border-slate-200 bg-white shadow-2xl animate-slide-up"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3 border-b dark:border-slate-800 border-slate-200 px-6 py-4">
          <div>
            <div className="flex items-center gap-2">
              <span className="font-mono text-xs font-bold text-primary-400">{incident.incident_ref}</span>
              <span className={`rounded px-2 py-0.5 text-[10px] font-bold ${
                incident.status === 'OPEN' ? 'bg-error-500/15 text-error-400' : 'bg-accent-500/15 text-accent-400'
              }`}>
                {incident.status}
              </span>
            </div>
            <h3 className="mt-1 flex items-center gap-2 text-lg font-bold dark:text-white text-slate-900">
              <Globe className="h-4 w-4 text-primary-400" />
              {incident.domain_name}
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="flex h-8 w-8 items-center justify-center rounded-lg dark:text-slate-400 dark:hover:bg-slate-800 text-slate-500 hover:bg-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="p-6 space-y-5 text-xs">
          {(() => {
            const trDisp = formatTransitionDisplay(incident);
            const failureDisp = incident.failure_reason ? formatFailureReasonDisplay(incident) : null;
            return (
              <>
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
                  <DiagTile label="Transition" value={`${trDisp.prevPart} → ${trDisp.endState}`} />
                  <DiagTile label="Detected At" value={`${formatTimestamp(incident.detected_at, timeZone)} ${timeZone.id}`} />
                  <DiagTile label="Recovered At" value={incident.recovered_at ? `${formatTimestamp(incident.recovered_at, timeZone)} ${timeZone.id}` : 'Ongoing / N/A'} />
                  <DiagTile label="Last HTTP 200 Check" value={incident.last_success_at ? formatTimestamp(incident.last_success_at, timeZone) : 'Never recorded'} />
                  <DiagTile label="HTTP Response Code" value={incident.http_status !== null ? `HTTP ${incident.http_status}` : incident.recovery_http_status !== null ? `Recovery HTTP ${incident.recovery_http_status}` : 'No HTTP response'} />
                  <DiagTile label="DNS / TLS" value={`${incident.dns_status ?? 'Unavailable'} · ${incident.tls_status ?? 'Unavailable'}`} />
                  <DiagTile label="Downtime Duration" value={incident.duration_seconds !== null ? formatDuration(incident.duration_seconds) : 'Ongoing'} />
                  <DiagTile label="Notification Status" value={incident.email_notification_status ? incident.email_notification_status.toUpperCase() : incident.downtime_email_sent ? 'ACCEPTED' : 'NOT SENT'} />
                  <DiagTile label="Screenshot Provider" value={SCREENSHOT_PROVIDER_LABELS[incident.screenshot_provider ?? 'none'] ?? incident.screenshot_provider ?? 'Not configured'} />
                  <DiagTile label="Screenshot Requested" value={incident.screenshot_requested_at ? formatTimestamp(incident.screenshot_requested_at, timeZone) : '—'} />
                  <DiagTile label="Screenshot Completed" value={(incident.screenshot_completed_at || incident.screenshot_captured_at) ? formatTimestamp(incident.screenshot_completed_at ?? incident.screenshot_captured_at, timeZone) : '—'} />
                </div>

                {incident.correction_reason && (
                  <div className="rounded-xl border border-amber-500/20 bg-amber-500/10 px-4 py-3 text-amber-300">
                    <div className="font-semibold">
                      Audit Record ({incident.review_status === 'needs_review' ? 'Flagged for Review' : 'Reclassified'})
                    </div>
                    <p className="mt-1">{incident.correction_reason}</p>
                    {(incident.original_previous_status || incident.original_new_status) && (
                      <p className="mt-1 text-[11px] text-amber-200/80">
                        Original recorded state: {incident.original_previous_status ?? '—'} → {incident.original_new_status ?? '—'}
                      </p>
                    )}
                  </div>
                )}

                {failureDisp && (
                  <div
                    className={`rounded-xl border px-4 py-3 ${
                      failureDisp.reclassified4xx
                        ? 'border-accent-500/20 bg-accent-500/10 text-accent-400'
                        : 'border-error-500/20 bg-error-500/10 text-error-400'
                    }`}
                  >
                    <div className="font-semibold flex items-center gap-1.5">
                      <ShieldAlert className="h-3.5 w-3.5" />
                      {failureDisp.reclassified4xx ? 'Reachability Classification' : 'Failure Reason'}
                    </div>
                    <p className="mt-1">{failureDisp.label}</p>
                  </div>
                )}
              </>
            );
          })()}

          <div>
            <h4 className="mb-2 flex items-center gap-1.5 text-sm font-semibold dark:text-white text-slate-900">
              <Clock className="h-4 w-4 text-primary-400" />
              Incident Timeline
            </h4>
            {loading ? (
              <div className="py-4 text-slate-400">Loading timeline...</div>
            ) : timeline.length === 0 ? (
              <p className="text-slate-500">No timeline events stored for this incident.</p>
            ) : (
              <ol className="space-y-2 rounded-xl border dark:border-slate-800 dark:bg-slate-950/60 border-slate-200 bg-slate-50 p-4">
                {timeline.map((step, i) => (
                  <li key={step.id} className="flex items-start gap-3">
                    <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-primary-600/20 font-mono text-[10px] font-bold text-primary-400">
                      {i + 1}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="font-medium dark:text-slate-200 text-slate-800">{step.title}</div>
                      <div className="text-[11px] dark:text-slate-500 text-slate-500">
                        {formatTimestamp(step.created_at, timeZone)} {timeZone.id}
                      </div>
                    </div>
                  </li>
                ))}
              </ol>
            )}
          </div>

          <div>
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <h4 className="flex items-center gap-1.5 text-sm font-semibold dark:text-white text-slate-900">
                <Camera className="h-4 w-4 text-primary-400" />
                Screenshot Evidence
              </h4>
              {!signedUrl && (
                <button
                  type="button"
                  onClick={onCaptureScreenshot}
                  disabled={capturingScreenshot}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-primary-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-primary-700 disabled:opacity-50"
                >
                  {capturingScreenshot ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Camera className="h-3.5 w-3.5" />
                  )}
                  {capturingScreenshot ? 'Capturing Screenshot...' : 'Capture Screenshot'}
                </button>
              )}
            </div>
            {signedUrl ? (
              <div className="space-y-2">
                {!incident.screenshot_path && incident.last_good_screenshot_path && (
                  <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-[11px] text-amber-300">
                    Historical screenshot (captured {incident.last_good_screenshot_at ? formatTimestamp(incident.last_good_screenshot_at, timeZone) : 'earlier'}) — current offline capture status: {incident.screenshot_status}.
                  </div>
                )}
                <img
                  src={signedUrl}
                  alt={`Screenshot for ${incident.domain_name}`}
                  className="w-full rounded-xl border dark:border-slate-800 border-slate-200"
                />
                <div className="flex gap-3">
                  <a
                    href={signedUrl}
                    download={`${incident.domain_name}-${incident.incident_ref}.png`}
                    className="inline-flex items-center gap-1 text-primary-400 hover:underline"
                  >
                    <Download className="h-3.5 w-3.5" /> Download PNG
                  </a>
                </div>
              </div>
            ) : (
              <div className="rounded-xl border dark:border-slate-800 dark:bg-slate-950/60 border-slate-200 bg-slate-50 p-3 dark:text-slate-400 text-slate-600">
                <strong>Screenshot Capture Failed</strong> ({incident.screenshot_status}) — {formatScreenshotFailureText(incident.screenshot_error)}
              </div>
            )}

            {recoverySignedUrl && (
              <div className="mt-4 space-y-2 border-t dark:border-slate-800 border-slate-200 pt-4">
                <div className="flex items-center justify-between text-xs">
                  <span className="inline-flex items-center gap-1 font-semibold text-accent-400">
                    <CheckCircle2 className="h-3.5 w-3.5" /> Online Recovery Screenshot
                  </span>
                  {incident.recovery_screenshot_captured_at && (
                    <span className="text-[11px] dark:text-slate-400 text-slate-500">
                      {formatTimestamp(incident.recovery_screenshot_captured_at, timeZone)} {timeZone.id}
                    </span>
                  )}
                </div>
                <img
                  src={recoverySignedUrl}
                  alt={`Online recovery screenshot for ${incident.domain_name}`}
                  className="w-full rounded-xl border border-accent-500/30"
                />
                <a
                  href={recoverySignedUrl}
                  download={`${incident.domain_name}-${incident.incident_ref}-online.png`}
                  className="inline-flex items-center gap-1 text-xs text-accent-400 hover:underline"
                >
                  <Download className="h-3.5 w-3.5" /> Download Recovery PNG
                </a>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

function DiagTile({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-xl border dark:border-slate-800 dark:bg-slate-950/50 border-slate-200 bg-slate-50 p-3">
      <div className="text-[10px] font-semibold uppercase tracking-wide dark:text-slate-500 text-slate-400">{label}</div>
      <div className="mt-1 font-medium dark:text-slate-200 text-slate-800 break-words">{value}</div>
    </div>
  );
}
