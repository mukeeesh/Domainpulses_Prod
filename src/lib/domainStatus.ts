import type { Check, Domain, DomainHealthStatus, DomainTransportStatus, HttpClassification, TransportAvailability } from '@/lib/supabase';

export type NetworkStatusLabel = 'ONLINE' | 'OFFLINE' | 'UNKNOWN';
export type HttpStatusLayerLabel =
  | 'UP'
  | 'REDIRECTED'
  | 'RESTRICTED'
  | 'DEGRADED'
  | 'RATE_LIMITED'
  | 'SERVER_ERROR'
  | 'DOWN'
  | 'SSL_ERROR'
  | 'UNKNOWN';

export const TWENTY_FOUR_HOURS_MS = 24 * 60 * 60 * 1000;

export function isNewlyAddedWithin24h(domain: Pick<Domain, 'created_at'>, nowMs = Date.now()): boolean {
  const createdMs = new Date(domain.created_at).getTime();
  if (Number.isNaN(createdMs)) return false;
  const ageMs = nowMs - createdMs;
  return ageMs >= 0 && ageMs < TWENTY_FOUR_HOURS_MS;
}

export function getNextNewlyAddedExpiryMs(domains: Array<Pick<Domain, 'created_at'>>, nowMs = Date.now()): number | null {
  let nextExpiry: number | null = null;
  for (const d of domains) {
    const createdMs = new Date(d.created_at).getTime();
    if (Number.isNaN(createdMs)) continue;
    const expiryMs = createdMs + TWENTY_FOUR_HOURS_MS;
    if (expiryMs > nowMs && (nextExpiry === null || expiryMs < nextExpiry)) {
      nextExpiry = expiryMs;
    }
  }
  return nextExpiry;
}

export function isTransportReachable(
  domain: Pick<Domain, 'last_status' | 'last_status_code' | 'transport_status' | 'transport_availability'>,
): boolean {
  if (domain.transport_availability === 'REACHABLE') return true;
  if (domain.transport_availability === 'UNREACHABLE') return false;
  const code = domain.last_status_code;
  if (code !== null && code >= 200 && code < 600) return true;
  if (domain.transport_status?.startsWith('REACHABLE') || domain.transport_status === 'SERVER_ERROR') return true;
  return domain.last_status === 'up';
}

export function isConfirmedOffline(
  domain: Pick<Domain, 'last_status' | 'last_status_code' | 'transport_status' | 'transport_availability'>,
): boolean {
  if (isTransportReachable(domain)) return false;
  if (domain.transport_availability === 'UNREACHABLE') return true;
  return domain.last_status === 'down';
}

export function classifyHttpCodeAuthoritative(code: number | null | undefined): HttpClassification {
  if (code === null || code === undefined) return 'NO_HTTP_RESPONSE';
  if (code >= 200 && code <= 299) return 'SUCCESS';
  if (code >= 300 && code <= 399) return 'REDIRECT';
  if (code === 429) return 'RATE_LIMITED';
  if (code >= 400 && code <= 499) return 'CLIENT_ERROR';
  if (code >= 500 && code <= 599) return 'SERVER_ERROR';
  return 'NO_HTTP_RESPONSE';
}

export interface DomainMonitorPresentation {
  networkStatus: NetworkStatusLabel;
  transportAvailability: TransportAvailability;
  httpClassification: HttpClassification;
  httpStatusLabel: HttpStatusLayerLabel;
  transportStatus: DomainTransportStatus;
  healthStatus: DomainHealthStatus;
  label: string;
  httpLabel: string | null;
  dot: string;
  text: string;
  bg: string;
  healthPillClass: string;
  isHealthy: boolean;
  isOffline: boolean;
  diagnosticNote: string | null;
}

export interface LayerUptimeMetrics {
  totalChecks: number;
  networkAvailabilityPct: number;
  httpSuccessRatePct: number;
  restrictedResponseRatePct: number;
}

export function computeLayerUptimeMetrics(checks: Array<Pick<Check, 'status' | 'status_code' | 'transport_status' | 'network_status' | 'http_status_label'>>): LayerUptimeMetrics {
  if (checks.length === 0) {
    return {
      totalChecks: 0,
      networkAvailabilityPct: 0,
      httpSuccessRatePct: 0,
      restrictedResponseRatePct: 0,
    };
  }

  let networkOnline = 0;
  let httpSuccess = 0;
  let restrictedCount = 0;

  for (const c of checks) {
    const code = c.status_code;
    const isOnline =
      c.network_status === 'ONLINE' ||
      (code !== null && code !== undefined && code >= 200 && code < 600) ||
      Boolean(c.transport_status?.startsWith('REACHABLE')) ||
      c.transport_status === 'SERVER_ERROR' ||
      c.status === 'up';
    if (isOnline) networkOnline += 1;

    // Only HTTP 200-299 counts as successful HTTP health (never count 403/400+ as HTTP healthy!)
    const isHttp2xx =
      (code !== null && code !== undefined && code >= 200 && code <= 299) ||
      ((code === null || code === undefined) && c.status === 'up' && c.http_status_label === 'UP');
    if (isHttp2xx) httpSuccess += 1;

    const isRestricted =
      c.http_status_label === 'RESTRICTED' ||
      c.http_status_label === 'RATE_LIMITED' ||
      code === 401 ||
      code === 403 ||
      code === 429;
    if (isRestricted) restrictedCount += 1;
  }

  const total = checks.length;
  return {
    totalChecks: total,
    networkAvailabilityPct: Math.round((networkOnline / total) * 100),
    httpSuccessRatePct: Math.round((httpSuccess / total) * 100),
    restrictedResponseRatePct: Math.round((restrictedCount / total) * 100),
  };
}

function healthPillClass(health: DomainHealthStatus): string {
  switch (health) {
    case 'HEALTHY':
      return 'bg-accent-500/15 text-accent-700 dark:text-accent-400 ring-accent-500/30';
    case 'RESTRICTED':
      return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 ring-amber-500/30';
    case 'DEGRADED':
      return 'bg-warning-500/15 text-warning-700 dark:text-warning-300 ring-warning-500/30';
    case 'ERROR':
      return 'bg-error-500/15 text-error-700 dark:text-error-400 ring-error-500/30';
    default:
      return 'bg-slate-500/15 text-slate-600 dark:text-slate-400 ring-slate-500/30';
  }
}

export function deriveDomainMonitorPresentation(
  domain: Pick<Domain, 'enabled' | 'last_status' | 'last_status_code' | 'transport_status' | 'health_status' | 'last_error' | 'network_status' | 'http_status_label' | 'transport_availability' | 'http_classification'>,
  options?: { showParked?: boolean; showForSale?: boolean },
): DomainMonitorPresentation {
  const code = domain.last_status_code;
  const httpLabel = code !== null && code !== undefined ? `HTTP ${code}` : null;

  let transportStatus: DomainTransportStatus = domain.transport_status ?? 'UNKNOWN';
  let healthStatus: DomainHealthStatus = domain.health_status ?? 'UNKNOWN';
  let networkStatus: NetworkStatusLabel = domain.network_status ?? 'UNKNOWN';
  let transportAvailability: TransportAvailability = domain.transport_availability ?? 'UNKNOWN';
  let httpClassification: HttpClassification = domain.http_classification ?? classifyHttpCodeAuthoritative(code);
  let httpStatusLabel: HttpStatusLayerLabel = domain.http_status_label ?? 'UNKNOWN';

  // Derive authoritative 3-layer classification from exact HTTP code & transport when present
  if (code !== null && code !== undefined) {
    networkStatus = 'ONLINE';
    transportAvailability = 'REACHABLE';
    httpClassification = classifyHttpCodeAuthoritative(code);
    if (code >= 200 && code <= 299) {
      transportStatus = 'REACHABLE';
      httpStatusLabel = 'UP';
      if (!domain.health_status || domain.health_status === 'UNKNOWN') healthStatus = 'HEALTHY';
    } else if (code >= 300 && code <= 399) {
      transportStatus = 'REACHABLE_REDIRECTED';
      httpStatusLabel = 'REDIRECTED';
      healthStatus = 'DEGRADED';
    } else if (code === 400) {
      transportStatus = 'REACHABLE_BAD_REQUEST';
      httpStatusLabel = 'DEGRADED';
      healthStatus = 'DEGRADED';
    } else if (code === 401) {
      transportStatus = 'REACHABLE_AUTH_REQUIRED';
      httpStatusLabel = 'RESTRICTED';
      healthStatus = 'RESTRICTED';
    } else if (code === 403) {
      transportStatus = 'REACHABLE_RESTRICTED';
      httpStatusLabel = 'RESTRICTED';
      healthStatus = 'RESTRICTED';
    } else if (code === 404) {
      transportStatus = 'REACHABLE_NOT_FOUND';
      httpStatusLabel = 'DEGRADED';
      healthStatus = 'DEGRADED';
    } else if (code === 405) {
      transportStatus = 'REACHABLE_METHOD_NOT_ALLOWED';
      httpStatusLabel = 'RESTRICTED';
      healthStatus = 'RESTRICTED';
    } else if (code === 429) {
      transportStatus = 'REACHABLE_RATE_LIMITED';
      httpStatusLabel = 'RATE_LIMITED';
      healthStatus = 'RESTRICTED';
    } else if (code >= 400 && code <= 499) {
      transportStatus = 'REACHABLE_CLIENT_ERROR';
      httpStatusLabel = 'DEGRADED';
      healthStatus = 'DEGRADED';
    } else if (code >= 500 && code <= 599) {
      transportStatus = 'SERVER_ERROR';
      httpStatusLabel = 'SERVER_ERROR';
      healthStatus = 'ERROR';
    }
  } else if (domain.last_status === 'down' || domain.transport_availability === 'UNREACHABLE') {
    networkStatus = 'OFFLINE';
    transportAvailability = 'UNREACHABLE';
    httpClassification = 'NO_HTTP_RESPONSE';
    if (transportStatus === 'UNKNOWN') transportStatus = 'CONNECTION_FAILURE';
    httpStatusLabel = transportStatus === 'TLS_ERROR' ? 'SSL_ERROR' : 'DOWN';
    healthStatus = 'ERROR';
  } else if (domain.last_status === 'up' || domain.transport_availability === 'REACHABLE') {
    networkStatus = 'ONLINE';
    transportAvailability = 'REACHABLE';
    transportStatus = 'REACHABLE';
    httpStatusLabel = 'UP';
    if (healthStatus === 'UNKNOWN') healthStatus = 'HEALTHY';
  }

  if (options?.showParked || options?.showForSale) {
    return {
      networkStatus,
      transportAvailability,
      httpClassification,
      httpStatusLabel,
      transportStatus,
      healthStatus,
      label: options.showForSale && !options.showParked ? 'On Sale' : 'Parked',
      httpLabel,
      dot: 'bg-warning-500',
      text: 'text-warning-400',
      bg: 'bg-warning-500/10',
      healthPillClass: healthPillClass(healthStatus),
      isHealthy: false,
      isOffline: false,
      diagnosticNote: domain.last_error ?? null,
    };
  }

  if (!domain.enabled) {
    // Keep monitoring state (PAUSED badge) separate from actual website health color:
    // HTTP 2xx/3xx → Green (Operational), HTTP 4xx/5xx → Amber (Degraded),
    // confirmed unreachable → Red (Offline), never checked → Grey (Unknown).
    const isOkHttp =
      (code !== null && code >= 200 && code <= 399) ||
      (code === null && domain.last_status === 'up');
    const isWarnHttp = code !== null && code >= 400 && code <= 599;
    const isDown = !isOkHttp && !isWarnHttp && (transportAvailability === 'UNREACHABLE' || domain.last_status === 'down');

    return {
      networkStatus,
      transportAvailability,
      httpClassification,
      httpStatusLabel,
      transportStatus,
      healthStatus,
      label: 'Paused',
      httpLabel,
      dot: isOkHttp
        ? 'bg-accent-500'
        : isWarnHttp
          ? 'bg-warning-500'
          : isDown
            ? 'bg-error-500'
            : 'bg-slate-500',
      text: isOkHttp
        ? 'text-accent-400'
        : isWarnHttp
          ? 'text-warning-400'
          : isDown
            ? 'text-error-400'
            : 'text-slate-400',
      bg: isOkHttp
        ? 'bg-accent-500/10'
        : isWarnHttp
          ? 'bg-warning-500/10'
          : isDown
            ? 'bg-error-500/10'
            : 'bg-slate-500/10',
      healthPillClass: healthPillClass(healthStatus),
      isHealthy: isOkHttp,
      isOffline: isDown,
      diagnosticNote: null,
    };
  }

  if (transportStatus === 'REACHABLE_RESTRICTED' || code === 403) {
    return {
      networkStatus: 'ONLINE',
      transportAvailability: 'REACHABLE',
      httpClassification: 'CLIENT_ERROR',
      httpStatusLabel: 'RESTRICTED',
      transportStatus,
      healthStatus: 'RESTRICTED',
      label: 'Reachable · Access Restricted',
      httpLabel: httpLabel ?? 'HTTP 403',
      dot: 'bg-warning-500',
      text: 'text-amber-400',
      bg: 'bg-amber-500/10',
      healthPillClass: healthPillClass('RESTRICTED'),
      isHealthy: false,
      isOffline: false,
      diagnosticNote: 'Host is reachable and responding, but access to the requested resource is restricted by the server.',
    };
  }

  if (transportStatus === 'REACHABLE_BAD_REQUEST' || code === 400) {
    return {
      networkStatus: 'ONLINE',
      transportAvailability: 'REACHABLE',
      httpClassification: 'CLIENT_ERROR',
      httpStatusLabel: 'DEGRADED',
      transportStatus,
      healthStatus: 'DEGRADED',
      label: 'Reachable · Bad Request',
      httpLabel: httpLabel ?? 'HTTP 400',
      dot: 'bg-warning-500',
      text: 'text-amber-400',
      bg: 'bg-amber-500/10',
      healthPillClass: healthPillClass('DEGRADED'),
      isHealthy: false,
      isOffline: false,
      diagnosticNote: 'Server responded HTTP 400 (Bad Request). Network is reachable; endpoint rejected the request.',
    };
  }

  if (
    transportStatus === 'REACHABLE_AUTH_REQUIRED' ||
    transportStatus === 'REACHABLE_RATE_LIMITED' ||
    transportStatus === 'REACHABLE_METHOD_NOT_ALLOWED'
  ) {
    const sub =
      code === 401 ? 'Auth Required' : code === 429 ? 'Rate Limited' : 'Method Not Allowed';
    return {
      networkStatus: 'ONLINE',
      transportAvailability: 'REACHABLE',
      httpClassification: code === 429 ? 'RATE_LIMITED' : 'CLIENT_ERROR',
      httpStatusLabel: code === 429 ? 'RATE_LIMITED' : 'RESTRICTED',
      transportStatus,
      healthStatus: 'RESTRICTED',
      label: `Reachable · ${sub}`,
      httpLabel,
      dot: 'bg-warning-500',
      text: 'text-amber-400',
      bg: 'bg-amber-500/10',
      healthPillClass: healthPillClass('RESTRICTED'),
      isHealthy: false,
      isOffline: false,
      diagnosticNote: `Host is reachable (HTTP ${code ?? ''}), but access is ${sub.toLowerCase()}.`,
    };
  }

  if (transportStatus === 'REACHABLE_NOT_FOUND' || transportStatus === 'REACHABLE_CLIENT_ERROR') {
    const sub = code === 404 ? 'Resource Not Found' : 'Client Error';
    return {
      networkStatus: 'ONLINE',
      transportAvailability: 'REACHABLE',
      httpClassification: 'CLIENT_ERROR',
      httpStatusLabel: 'DEGRADED',
      transportStatus,
      healthStatus: 'DEGRADED',
      label: `Reachable · ${sub}`,
      httpLabel,
      dot: 'bg-warning-500',
      text: 'text-amber-400',
      bg: 'bg-amber-500/10',
      healthPillClass: healthPillClass('DEGRADED'),
      isHealthy: false,
      isOffline: false,
      diagnosticNote: `Host is reachable, returning HTTP ${code ?? ''} (${sub}).`,
    };
  }

  if (transportStatus === 'REACHABLE_REDIRECTED') {
    return {
      networkStatus: 'ONLINE',
      transportAvailability: 'REACHABLE',
      httpClassification: 'REDIRECT',
      httpStatusLabel: 'REDIRECTED',
      transportStatus,
      healthStatus,
      label: 'Reachable · Redirected',
      httpLabel,
      dot: 'bg-warning-500',
      text: 'text-amber-400',
      bg: 'bg-amber-500/10',
      healthPillClass: healthPillClass(healthStatus),
      isHealthy: false,
      isOffline: false,
      diagnosticNote: `Endpoint returned redirect HTTP ${code ?? '3xx'}.`,
    };
  }

  if (transportStatus === 'SERVER_ERROR') {
    return {
      networkStatus: 'ONLINE',
      transportAvailability: 'REACHABLE',
      httpClassification: 'SERVER_ERROR',
      httpStatusLabel: 'SERVER_ERROR',
      transportStatus,
      healthStatus: 'ERROR',
      label: 'Reachable · Server Error',
      httpLabel,
      dot: 'bg-error-500',
      text: 'text-error-400',
      bg: 'bg-error-500/10',
      healthPillClass: healthPillClass('ERROR'),
      isHealthy: false,
      isOffline: false,
      diagnosticNote: domain.last_error ?? `Host is transport-reachable, server returned HTTP ${code ?? '5xx'}.`,
    };
  }

  if (transportStatus === 'REACHABLE') {
    const healthy = healthStatus === 'HEALTHY';
    return {
      networkStatus: 'ONLINE',
      transportAvailability: 'REACHABLE',
      httpClassification,
      httpStatusLabel: 'UP',
      transportStatus,
      healthStatus,
      label: healthy ? 'Operational' : 'Reachable',
      httpLabel,
      dot: healthy ? 'bg-accent-500' : 'bg-warning-500',
      text: healthy ? 'text-accent-400' : 'text-amber-400',
      bg: healthy ? 'bg-accent-500/10' : 'bg-amber-500/10',
      healthPillClass: healthPillClass(healthStatus),
      isHealthy: healthy,
      isOffline: false,
      diagnosticNote: null,
    };
  }

  if (isConfirmedOffline(domain)) {
    const isTls = transportStatus === 'TLS_ERROR';
    const failLabel =
      transportStatus === 'DNS_FAILURE' || transportStatus === 'DNS_ERROR'
        ? 'Offline · DNS Failure'
        : transportStatus === 'TIMEOUT'
        ? 'Offline · Timeout'
        : isTls
        ? 'Offline · SSL Error'
        : 'Offline · Connection Failure';
    return {
      networkStatus: 'OFFLINE',
      transportAvailability: 'UNREACHABLE',
      httpClassification: 'NO_HTTP_RESPONSE',
      httpStatusLabel: isTls ? 'SSL_ERROR' : 'DOWN',
      transportStatus,
      healthStatus: 'ERROR',
      label: failLabel,
      httpLabel,
      dot: 'bg-error-500',
      text: 'text-error-400',
      bg: 'bg-error-500/10',
      healthPillClass: healthPillClass('ERROR'),
      isHealthy: false,
      isOffline: true,
      diagnosticNote: domain.last_error ?? 'Confirmed DNS/TCP connection failure.',
    };
  }

  return {
    networkStatus: 'UNKNOWN',
    transportAvailability: 'UNKNOWN',
    httpClassification: 'NO_HTTP_RESPONSE',
    httpStatusLabel: 'UNKNOWN',
    transportStatus: 'UNKNOWN',
    healthStatus: 'UNKNOWN',
    label: 'Pending',
    httpLabel,
    dot: 'bg-slate-500',
    text: 'text-slate-400',
    bg: 'bg-slate-500/10',
    healthPillClass: healthPillClass('UNKNOWN'),
    isHealthy: false,
    isOffline: false,
    diagnosticNote: null,
  };
}

export function getHttpStatusBadgeStyle(code: number | null | undefined): {
  pillClass: string;
  textClass: string;
} {
  if (code === null || code === undefined) {
    return {
      pillClass: 'bg-slate-500/15 text-slate-600 dark:text-slate-400 ring-slate-500/30',
      textClass: 'text-slate-500 dark:text-slate-400',
    };
  }
  if (code >= 200 && code < 300) {
    return {
      pillClass: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 ring-emerald-500/35',
      textClass: 'text-emerald-600 dark:text-emerald-400',
    };
  }
  if (code >= 300 && code < 400) {
    return {
      pillClass: 'bg-sky-500/15 text-sky-700 dark:text-sky-400 ring-sky-500/35',
      textClass: 'text-sky-600 dark:text-sky-400',
    };
  }
  if (code >= 400) {
    return {
      pillClass: 'bg-red-700/15 text-red-700 dark:text-red-500 ring-red-600/35',
      textClass: 'text-red-700 dark:text-red-500',
    };
  }
  return {
    pillClass: 'bg-slate-500/15 text-slate-600 dark:text-slate-400 ring-slate-500/30',
    textClass: 'text-slate-500 dark:text-slate-400',
  };
}
