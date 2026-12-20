import { createClient } from "npm:@supabase/supabase-js@2.57.4";
import {
  captureIncidentScreenshot,
  safePublicHttpFetch,
} from "../_shared/screenshot.ts";
import {
  type DeliveryLifecycleStatus,
  sendViaResend,
} from "../_shared/resend.ts";
import { assertUserEmailVerified } from "../_shared/authGuard.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
};

type MonitorState =
  | "UP"
  | "DOWN"
  | "UNKNOWN"
  | "PAUSED"
  | "RECOVERED"
  | "REDIRECTED"
  | "RESTRICTED"
  | "DEGRADED"
  | "RATE_LIMITED"
  | "SERVER_ERROR"
  | "SSL_ERROR"
  | "REACHABLE"
  | "UNREACHABLE";
type TransportAvailability = "REACHABLE" | "UNREACHABLE" | "UNKNOWN";
type HttpClassification =
  | "SUCCESS"
  | "REDIRECT"
  | "CLIENT_ERROR"
  | "RATE_LIMITED"
  | "SERVER_ERROR"
  | "NO_HTTP_RESPONSE";
type HealthStatus = "HEALTHY" | "RESTRICTED" | "DEGRADED" | "ERROR" | "UNKNOWN";
type NetworkStatus = "ONLINE" | "OFFLINE" | "UNKNOWN";
type HttpStatusLabel =
  | "UP"
  | "REDIRECTED"
  | "RESTRICTED"
  | "DEGRADED"
  | "RATE_LIMITED"
  | "SERVER_ERROR"
  | "DOWN"
  | "SSL_ERROR";

interface DomainRow {
  id: string;
  name: string;
  url: string;
  alert_email?: string | null;
  enabled: boolean;
  user_id: string | null;
  last_status: string | null;
  last_status_code?: number | null;
  transport_availability?: string | null;
  http_classification?: string | null;
  http_status_label?: string | null;
  network_status?: string | null;
  first_monitored_at?: string | null;
  consecutive_failures?: number | null;
  failure_threshold?: number | null;
  last_success_at?: string | null;
  downtime_started_at?: string | null;
  health_check_url?: string | null;
  custom_headers?: Record<string, string> | null;
  latest_screenshot_path?: string | null;
}

interface IncidentRow {
  id: string;
  incident_ref: string;
  detected_at: string;
  last_success_at: string | null;
  http_status?: number | null;
  tcp_status?: string | null;
  downtime_email_sent: boolean;
  recovery_email_sent?: boolean;
  screenshot_path: string | null;
  screenshot_status?: string;
}

interface ProbeOutcome {
  domain_id: string;
  status: "up" | "down";
  network_status: NetworkStatus;
  transport_availability: TransportAvailability;
  http_classification: HttpClassification;
  http_status_label: HttpStatusLabel;
  transport_status: string;
  health_status: HealthStatus;
  status_code: number | null;
  initial_status_code: number | null;
  response_time_ms: number | null;
  dns_status: string;
  tls_status: string;
  error_kind: string;
  attempt_count: number;
  error: string | null;
}

function classifyNetworkFailure(message: string): {
  kind: string;
  networkStatus: NetworkStatus;
  transportAvailability: TransportAvailability;
  httpClassification: HttpClassification;
  httpLabel: HttpStatusLabel;
  transport: string;
  tlsStatus: string;
  readable: string;
} {
  const lower = message.toLowerCase();
  if (lower.includes("timed out") || lower.includes("abort") || lower.includes("timeout")) {
    return {
      kind: "timeout",
      networkStatus: "OFFLINE",
      transportAvailability: "UNREACHABLE",
      httpClassification: "NO_HTTP_RESPONSE",
      httpLabel: "DOWN",
      transport: "CONNECTION_TIMEOUT",
      tlsStatus: "Unverified (connection timed out)",
      readable: "Request timed out",
    };
  }
  if (/tls|ssl|cert|handshake|x509|self[- ]signed|certificate/.test(lower)) {
    return {
      kind: "tls",
      networkStatus: "OFFLINE",
      transportAvailability: "UNREACHABLE",
      httpClassification: "NO_HTTP_RESPONSE",
      httpLabel: "SSL_ERROR",
      transport: "TLS_ERROR",
      tlsStatus: `TLS/SSL error: ${message.slice(0, 120)}`,
      readable: `SSL/TLS error: ${message.slice(0, 160)}`,
    };
  }
  if (/dns|resolve|name or service|getaddrinfo|nxdomain/.test(lower)) {
    const isNx = lower.includes("nxdomain");
    return {
      kind: "dns",
      networkStatus: "OFFLINE",
      transportAvailability: "UNREACHABLE",
      httpClassification: "NO_HTTP_RESPONSE",
      httpLabel: "DOWN",
      transport: isNx ? "DNS_FAILURE" : "DNS_ERROR",
      tlsStatus: "Unavailable (DNS failure)",
      readable: `DNS resolution error: ${message.slice(0, 160)}`,
    };
  }
  return {
    kind: "network",
    networkStatus: "OFFLINE",
    transportAvailability: "UNREACHABLE",
    httpClassification: "NO_HTTP_RESPONSE",
    httpLabel: "DOWN",
    transport: "CONNECTION_FAILURE",
    tlsStatus: "Unverified (connection failed)",
    readable: message.slice(0, 180),
  };
}

function classifyHttpResponse(code: number): {
  status: "up" | "down";
  networkStatus: NetworkStatus;
  transportAvailability: TransportAvailability;
  httpClassification: HttpClassification;
  httpLabel: HttpStatusLabel;
  transport: string;
  health: HealthStatus;
  errorKind: string;
  error: string | null;
} {
  if (code >= 200 && code <= 299) {
    return {
      status: "up",
      networkStatus: "ONLINE",
      transportAvailability: "REACHABLE",
      httpClassification: "SUCCESS",
      httpLabel: "UP",
      transport: "REACHABLE",
      health: "HEALTHY",
      errorKind: "ok",
      error: null,
    };
  }
  if (code >= 300 && code <= 399) {
    return {
      status: "up",
      networkStatus: "ONLINE",
      transportAvailability: "REACHABLE",
      httpClassification: "REDIRECT",
      httpLabel: "REDIRECTED",
      transport: "REACHABLE_REDIRECTED",
      health: "DEGRADED",
      errorKind: "redirect",
      error: `HTTP ${code} (Redirected — host reachable)`,
    };
  }
  if (code === 401) {
    return {
      status: "up",
      networkStatus: "ONLINE",
      transportAvailability: "REACHABLE",
      httpClassification: "CLIENT_ERROR",
      httpLabel: "RESTRICTED",
      transport: "REACHABLE_AUTH_REQUIRED",
      health: "RESTRICTED",
      errorKind: "restricted",
      error: "HTTP 401 (Authentication Required — host reachable, credentials needed)",
    };
  }
  if (code === 403) {
    return {
      status: "up",
      networkStatus: "ONLINE",
      transportAvailability: "REACHABLE",
      httpClassification: "CLIENT_ERROR",
      httpLabel: "RESTRICTED",
      transport: "REACHABLE_RESTRICTED",
      health: "RESTRICTED",
      errorKind: "restricted",
      error: "Host is reachable and responding, but access to the requested resource is restricted by the server (HTTP 403 Forbidden).",
    };
  }
  if (code === 429) {
    return {
      status: "up",
      networkStatus: "ONLINE",
      transportAvailability: "REACHABLE",
      httpClassification: "RATE_LIMITED",
      httpLabel: "RATE_LIMITED",
      transport: "REACHABLE_RATE_LIMITED",
      health: "RESTRICTED",
      errorKind: "rate_limited",
      error: "HTTP 429 (Rate Limited — host reachable, automated requests throttled)",
    };
  }
  if (code === 404) {
    return {
      status: "up",
      networkStatus: "ONLINE",
      transportAvailability: "REACHABLE",
      httpClassification: "CLIENT_ERROR",
      httpLabel: "DEGRADED",
      transport: "REACHABLE_NOT_FOUND",
      health: "DEGRADED",
      errorKind: "http_404",
      error: "HTTP 404 (Resource Not Found — host reachable)",
    };
  }
  if (code >= 400 && code <= 499) {
    return {
      status: "up",
      networkStatus: "ONLINE",
      transportAvailability: "REACHABLE",
      httpClassification: "CLIENT_ERROR",
      httpLabel: "DEGRADED",
      transport: code === 400 ? "REACHABLE_BAD_REQUEST" : code === 405 ? "REACHABLE_METHOD_NOT_ALLOWED" : "REACHABLE_CLIENT_ERROR",
      health: code === 405 ? "RESTRICTED" : "DEGRADED",
      errorKind: "http_4xx",
      error: `HTTP ${code} (${code === 400 ? "Bad Request" : code === 405 ? "Method Not Allowed" : "Client Error"} — host reachable)`,
    };
  }
  return {
    status: "up",
    networkStatus: "ONLINE",
    transportAvailability: "REACHABLE",
    httpClassification: "SERVER_ERROR",
    httpLabel: "SERVER_ERROR",
    transport: "SERVER_ERROR",
    health: "ERROR",
    errorKind: "http_5xx",
    error: `HTTP ${code} (Server Error — host reachable, application failing)`,
  };
}

function formatDurationHuman(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const remS = s % 60;
  if (m < 60) return `${m}m ${remS}s`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  return `${h}h ${remM}m`;
}

function dbTransportToAvailability(domain: DomainRow): TransportAvailability {
  if (domain.transport_availability === "REACHABLE" || domain.transport_availability === "UNREACHABLE") {
    return domain.transport_availability;
  }
  if (
    domain.network_status === "ONLINE" ||
    (domain.last_status_code !== null && domain.last_status_code !== undefined && domain.last_status_code >= 200 && domain.last_status_code < 600) ||
    domain.last_status === "up"
  ) {
    return "REACHABLE";
  }
  if (domain.network_status === "OFFLINE" || domain.last_status === "down") {
    return "UNREACHABLE";
  }
  return "UNKNOWN";
}

function classifyStoredHttpCode(code: number | null | undefined): HttpClassification {
  if (code === null || code === undefined) return "NO_HTTP_RESPONSE";
  if (code >= 200 && code <= 299) return "SUCCESS";
  if (code >= 300 && code <= 399) return "REDIRECT";
  if (code === 429) return "RATE_LIMITED";
  if (code >= 400 && code <= 499) return "CLIENT_ERROR";
  if (code >= 500 && code <= 599) return "SERVER_ERROR";
  return "NO_HTTP_RESPONSE";
}

function dbStatusToPolicyState(domain: DomainRow): MonitorState {
  if (!domain.enabled) return "PAUSED";
  const avail = dbTransportToAvailability(domain);
  if (avail === "REACHABLE") return "REACHABLE";
  if (avail === "UNREACHABLE") return "UNREACHABLE";
  return "UNKNOWN";
}

async function resolveOwnerRecipient(
  admin: ReturnType<typeof createClient>,
  domain: DomainRow,
): Promise<{ recipient: string | null; fullName: string; alertsEnabled: boolean }> {
  let fullName = "Customer";
  let recipient: string | null = null;
  let alertsEnabled = true;

  if (domain.user_id) {
    const { data: profile } = await admin
      .from("profiles")
      .select("alert_email, email, full_name, email_alerts_enabled")
      .eq("id", domain.user_id)
      .maybeSingle();
    const p = profile as {
      alert_email?: string | null;
      email?: string | null;
      full_name?: string | null;
      email_alerts_enabled?: boolean | null;
    } | null;
    if (p?.email_alerts_enabled === false) alertsEnabled = false;
    if (p?.full_name?.trim()) fullName = p.full_name.trim();
    recipient = p?.alert_email?.trim() || domain.alert_email?.trim() || p?.email?.trim() || null;
  }

  if (!recipient && !domain.user_id) {
    const { data: setting } = await admin
      .from("app_settings")
      .select("email")
      .eq("id", "alert_email")
      .maybeSingle();
    recipient = (setting as { email: string | null } | null)?.email ?? null;
  }

  return { recipient, fullName, alertsEnabled };
}

async function dispatchEmailAndLog(
  admin: ReturnType<typeof createClient>,
  params: {
    domain: DomainRow;
    incidentId: string;
    incidentRef: string;
    alertType: "website_offline" | "website_recovered";
    previousStatus: string;
    newStatus: string;
    recipient: string | null;
    alertsEnabled: boolean;
    subject: string;
    html: string;
    attachments?: Array<{ filename: string; content: string }>;
  },
): Promise<{ delivered: boolean; status: DeliveryLifecycleStatus; messageId: string | null; senderEmail: string | null; error: string | null }> {
  const idempotencyKey = `incident:${params.incidentId}:${params.alertType}`;
  const nowIso = new Date().toISOString();

  const { data: existingAlert } = await admin
    .from("email_alerts")
    .select("id, delivery_status, provider_message_id, sender_email")
    .eq("idempotency_key", idempotencyKey)
    .maybeSingle();

  const prev = existingAlert as {
    id?: string;
    delivery_status?: DeliveryLifecycleStatus;
    provider_message_id?: string | null;
    sender_email?: string | null;
  } | null;
  if (prev?.id && (prev.delivery_status === "accepted" || prev.delivery_status === "delivered")) {
    return {
      delivered: true,
      status: prev.delivery_status,
      messageId: prev.provider_message_id ?? null,
      senderEmail: prev.sender_email ?? null,
      error: null,
    };
  }

  const recordAlert = async (opts: {
    accepted: boolean;
    deliveryStatus: DeliveryLifecycleStatus;
    senderEmail: string | null;
    providerMessageId: string | null;
    providerResponse: Record<string, unknown> | null;
    httpStatus: number | null;
    permanentFailure: boolean;
    errorText: string | null;
  }) => {
    const isRetryScheduled = opts.deliveryStatus === "retry_scheduled";
    await admin.from("email_alerts").upsert(
      {
        user_id: params.domain.user_id,
        domain_id: params.domain.id,
        domain_name: params.domain.name,
        incident_id: params.incidentId,
        incident_ref: params.incidentRef,
        idempotency_key: idempotencyKey,
        alert_type: params.alertType,
        previous_status: params.previousStatus,
        new_status: params.newStatus,
        subject: params.subject,
        recipient: params.recipient,
        sender_email: opts.senderEmail,
        provider: "resend",
        provider_message_id: opts.providerMessageId,
        provider_response: opts.providerResponse,
        http_status: opts.httpStatus,
        sent_ok: opts.accepted,
        delivery_status: opts.deliveryStatus,
        last_attempt_at: nowIso,
        accepted_at: opts.accepted ? nowIso : null,
        failed_at: !opts.accepted && (opts.deliveryStatus === "failed" || opts.deliveryStatus === "bounced" || opts.deliveryStatus === "not_configured") ? nowIso : null,
        next_retry_at: isRetryScheduled ? new Date(Date.now() + 5 * 60 * 1000).toISOString() : null,
        permanent_failure: opts.permanentFailure,
        error: opts.errorText,
      },
      { onConflict: "idempotency_key" },
    );

    if (opts.deliveryStatus !== "disabled") {
      await admin
        .from("email_provider_config")
        .update({
          ...(opts.senderEmail ? { from_email: opts.senderEmail } : {}),
          ...(opts.accepted ? { last_accepted_at: nowIso, last_error: null } : { last_failed_at: nowIso, last_error: opts.errorText }),
          updated_at: nowIso,
        })
        .eq("id", 1);
    }
  };

  if (!params.alertsEnabled) {
    const msg = "Email notifications are disabled in account settings.";
    await recordAlert({
      accepted: false,
      deliveryStatus: "disabled",
      senderEmail: null,
      providerMessageId: null,
      providerResponse: { reason: msg },
      httpStatus: null,
      permanentFailure: false,
      errorText: msg,
    });
    return { delivered: false, status: "disabled", messageId: null, senderEmail: null, error: msg };
  }

  if (!params.recipient) {
    const msg = "No recipient email configured for this domain or account";
    await recordAlert({
      accepted: false,
      deliveryStatus: "not_configured",
      senderEmail: null,
      providerMessageId: null,
      providerResponse: { reason: msg },
      httpStatus: null,
      permanentFailure: true,
      errorText: msg,
    });
    return { delivered: false, status: "not_configured", messageId: null, senderEmail: null, error: msg };
  }

  // Centralized pre-dispatch eligibility recheck (DP-027):
  // Never dispatch an automated monitoring alert if the domain was paused, removed,
  // or reassigned after the check started.
  const { data: liveDomain, error: liveDomainErr } = await admin
    .from("domains")
    .select("id, user_id, enabled")
    .eq("id", params.domain.id)
    .maybeSingle();

  if (liveDomainErr || !liveDomain) {
    const msg = "Alert suppressed — domain was removed from monitoring before dispatch.";
    await recordAlert({
      accepted: false,
      deliveryStatus: "suppressed",
      senderEmail: null,
      providerMessageId: null,
      providerResponse: { reason: msg, code: "DOMAIN_NOT_FOUND" },
      httpStatus: null,
      permanentFailure: true,
      errorText: msg,
    });
    return { delivered: false, status: "suppressed", messageId: null, senderEmail: null, error: msg };
  }

  if (liveDomain.user_id !== params.domain.user_id) {
    const msg = "Alert suppressed — domain ownership mismatch detected before dispatch.";
    await recordAlert({
      accepted: false,
      deliveryStatus: "suppressed",
      senderEmail: null,
      providerMessageId: null,
      providerResponse: { reason: msg, code: "OWNERSHIP_MISMATCH" },
      httpStatus: null,
      permanentFailure: true,
      errorText: msg,
    });
    return { delivered: false, status: "suppressed", messageId: null, senderEmail: null, error: msg };
  }

  if (liveDomain.enabled !== true) {
    const msg = "Alert suppressed — monitoring is PAUSED for this domain.";
    await recordAlert({
      accepted: false,
      deliveryStatus: "suppressed",
      senderEmail: null,
      providerMessageId: null,
      providerResponse: { reason: msg, code: "MONITORING_PAUSED" },
      httpStatus: null,
      permanentFailure: true,
      errorText: msg,
    });
    return { delivered: false, status: "suppressed", messageId: null, senderEmail: null, error: msg };
  }

  // Enforce account & paid-plan eligibility before dispatching email alerts.
  // Free/guest users must create/upgrade an account and do not trigger automated alerts.
  if (!liveDomain.user_id) {
    const msg = "Alert suppressed — authenticated account required for email alerts.";
    await recordAlert({
      accepted: false,
      deliveryStatus: "suppressed",
      senderEmail: null,
      providerMessageId: null,
      providerResponse: { reason: msg, code: "ACCOUNT_REQUIRED" },
      httpStatus: null,
      permanentFailure: true,
      errorText: msg,
    });
    return { delivered: false, status: "suppressed", messageId: null, senderEmail: null, error: msg };
  }

  const { data: ownerProfile } = await admin
    .from("profiles")
    .select("role, membership_status, paid_until, verified_by_admin, email_alerts_enabled")
    .eq("id", liveDomain.user_id)
    .maybeSingle();

  const op = ownerProfile as {
    role?: string | null;
    membership_status?: string | null;
    paid_until?: string | null;
    verified_by_admin?: boolean | null;
    email_alerts_enabled?: boolean | null;
  } | null;

  if (!op) {
    const msg = "Alert suppressed — account profile not found.";
    await recordAlert({
      accepted: false,
      deliveryStatus: "suppressed",
      senderEmail: null,
      providerMessageId: null,
      providerResponse: { reason: msg, code: "ACCOUNT_REQUIRED" },
      httpStatus: null,
      permanentFailure: true,
      errorText: msg,
    });
    return { delivered: false, status: "suppressed", messageId: null, senderEmail: null, error: msg };
  }

  if (op.email_alerts_enabled === false) {
    const msg = "Alert suppressed — email notifications are disabled in account settings.";
    await recordAlert({
      accepted: false,
      deliveryStatus: "suppressed",
      senderEmail: null,
      providerMessageId: null,
      providerResponse: { reason: msg, code: "ALERTS_DISABLED" },
      httpStatus: null,
      permanentFailure: false,
      errorText: msg,
    });
    return { delivered: false, status: "suppressed", messageId: null, senderEmail: null, error: msg };
  }

  const isAdminOwner = op.role === "admin";
  const paidUntilMs = op.paid_until ? new Date(op.paid_until).getTime() : NaN;
  const isActivePaidOwner =
    op.membership_status === "PAID" &&
    op.verified_by_admin === true &&
    Number.isFinite(paidUntilMs) &&
    paidUntilMs > Date.now();

  if (!isAdminOwner && !isActivePaidOwner) {
    const msg = "Alert suppressed — free or expired account does not receive automated email alerts.";
    await recordAlert({
      accepted: false,
      deliveryStatus: "suppressed",
      senderEmail: null,
      providerMessageId: null,
      providerResponse: { reason: msg, code: "FREE_PLAN_RESTRICTED" },
      httpStatus: null,
      permanentFailure: true,
      errorText: msg,
    });
    return { delivered: false, status: "suppressed", messageId: null, senderEmail: null, error: msg };
  }

  const sendRes = await sendViaResend({
    to: [params.recipient],
    subject: params.subject,
    html: params.html,
    attachments: params.attachments,
    idempotencyHeaderKey: idempotencyKey,
  });

  await recordAlert({
    accepted: sendRes.accepted,
    deliveryStatus: sendRes.status,
    senderEmail: sendRes.fromEmail,
    providerMessageId: sendRes.messageId,
    providerResponse: sendRes.providerResponse,
    httpStatus: sendRes.httpStatus,
    permanentFailure: sendRes.permanentFailure,
    errorText: sendRes.error,
  });

  return {
    delivered: sendRes.accepted,
    status: sendRes.status,
    messageId: sendRes.messageId,
    senderEmail: sendRes.fromEmail,
    error: sendRes.error,
  };
}

async function logIncidentEvent(
  db: ReturnType<typeof createClient>,
  params: {
    userId: string | null;
    domainId: string;
    domainName: string;
    incidentId?: string | null;
    incidentRef?: string | null;
    eventType: string;
    title: string;
    details?: Record<string, unknown>;
  },
): Promise<void> {
  if (!params.userId) return;
  await db.from("incident_events").insert({
    user_id: params.userId,
    domain_id: params.domainId,
    domain_name: params.domainName,
    incident_id: params.incidentId ?? null,
    incident_ref: params.incidentRef ?? null,
    event_type: params.eventType,
    title: params.title,
    details: params.details ?? null,
  });
}

async function recordStatusTransition(
  db: ReturnType<typeof createClient>,
  params: {
    userId: string | null;
    domainId: string;
    domainName: string;
    incidentId?: string | null;
    incidentRef?: string | null;
    previousStatus: MonitorState;
    newStatus: MonitorState;
    previousHttpStatus: number | null;
    newHttpStatus: number | null;
    transitionKind?: "availability_transition" | "http_response_change" | "initial_check";
    failureReason?: string | null;
  },
): Promise<void> {
  if (!params.userId) return;
  await db.from("domain_status_transitions").insert({
    user_id: params.userId,
    domain_id: params.domainId,
    domain_name: params.domainName,
    incident_id: params.incidentId ?? null,
    incident_ref: params.incidentRef ?? null,
    previous_status: params.previousStatus,
    new_status: params.newStatus,
    previous_http_status: params.previousHttpStatus,
    new_http_status: params.newHttpStatus,
    transition_kind: params.transitionKind ?? "availability_transition",
    failure_reason: params.failureReason ?? null,
  });
}

async function probeDomainAvailability(domain: DomainRow): Promise<ProbeOutcome> {
  const outcome: ProbeOutcome = {
    domain_id: domain.id,
    status: "down",
    network_status: "OFFLINE",
    transport_availability: "UNREACHABLE",
    http_classification: "NO_HTTP_RESPONSE",
    http_status_label: "DOWN",
    transport_status: "CONNECTION_FAILURE",
    health_status: "ERROR",
    status_code: null,
    initial_status_code: null,
    response_time_ms: null,
    dns_status: "Pending",
    tls_status: "Unverified",
    error_kind: "network",
    attempt_count: 0,
    error: null,
  };

  const maxAttempts = 2;
  const probeUrl = domain.health_check_url?.trim() || domain.url;
  const customHeaders = domain.custom_headers ?? null;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    outcome.attempt_count = attempt;
    const started = Date.now();
    try {
      let fetchRes = await safePublicHttpFetch(probeUrl, "GET", 12000, 5, customHeaders);
      if (fetchRes.ssrfError) {
        outcome.response_time_ms = Date.now() - started;
        outcome.dns_status = fetchRes.dnsSummary;
        outcome.network_status = "OFFLINE";
        outcome.http_status_label = "DOWN";
        outcome.transport_status = fetchRes.dnsSummary.includes("NXDOMAIN") ? "DNS_FAILURE" : "CONNECTION_FAILURE";
        outcome.health_status = "ERROR";
        outcome.error_kind = "ssrf_blocked";
        outcome.error = fetchRes.ssrfError;
        return outcome;
      }

      if ((!fetchRes.response || fetchRes.response.status === 405) && attempt === 1) {
        try {
          const headRes = await safePublicHttpFetch(probeUrl, "HEAD", 10000, 5, customHeaders);
          if (headRes.ssrfError) {
            outcome.response_time_ms = Date.now() - started;
            outcome.dns_status = headRes.dnsSummary;
            outcome.network_status = "OFFLINE";
            outcome.http_status_label = "DOWN";
            outcome.error_kind = "ssrf_blocked";
            outcome.error = headRes.ssrfError;
            return outcome;
          }
          if (headRes.response) fetchRes = headRes;
        } catch {
          // Handled cleanly below
        }
      }

      outcome.response_time_ms = Date.now() - started;
      outcome.dns_status = fetchRes.dnsSummary;

      if (fetchRes.response) {
        const resp = fetchRes.response;
        outcome.status_code = resp.status;
        outcome.initial_status_code = fetchRes.initialStatusCode;
        outcome.tls_status = fetchRes.finalUrl.startsWith("https://") ? "Valid HTTPS handshake" : "HTTP (no TLS)";

        const classified = classifyHttpResponse(resp.status);
        outcome.status = classified.status;
        outcome.network_status = classified.networkStatus;
        outcome.transport_availability = classified.transportAvailability;
        outcome.http_classification = classified.httpClassification;
        outcome.http_status_label = classified.httpLabel;
        outcome.transport_status = classified.transport;
        outcome.health_status = classified.health;
        outcome.error_kind = classified.errorKind;
        outcome.error = classified.error;

        // Never retry HTTP 403/429 WAF restrictions unnecessarily — only transient 5xx
        if (resp.status >= 500 && attempt < maxAttempts) {
          await new Promise((r) => setTimeout(r, 600));
          continue;
        }
        return outcome;
      }

      const dnsFailed = fetchRes.dnsSummary.includes("NXDOMAIN") || fetchRes.dnsSummary.includes("No A/AAAA");
      const classified = classifyNetworkFailure(dnsFailed ? `DNS NXDOMAIN (${fetchRes.dnsSummary})` : "Request failed");
      outcome.status = "down";
      outcome.network_status = classified.networkStatus;
      outcome.transport_availability = classified.transportAvailability;
      outcome.http_classification = classified.httpClassification;
      outcome.http_status_label = classified.httpLabel;
      outcome.transport_status = classified.transport;
      outcome.health_status = "ERROR";
      outcome.error_kind = classified.kind;
      outcome.tls_status = classified.tlsStatus;
      outcome.error = classified.readable;
      if (attempt < maxAttempts) {
        await new Promise((r) => setTimeout(r, 600));
        continue;
      }
    } catch (err) {
      outcome.response_time_ms = Date.now() - started;
      const classified = classifyNetworkFailure(err instanceof Error ? err.message : String(err));
      outcome.status = "down";
      outcome.network_status = classified.networkStatus;
      outcome.transport_availability = classified.transportAvailability;
      outcome.http_classification = classified.httpClassification;
      outcome.http_status_label = classified.httpLabel;
      outcome.transport_status = classified.transport;
      outcome.health_status = "ERROR";
      outcome.error_kind = classified.kind;
      outcome.tls_status = classified.tlsStatus;
      outcome.error = classified.readable;
      if (attempt < maxAttempts) {
        await new Promise((r) => setTimeout(r, 600));
        continue;
      }
    }
  }

  return outcome;
}

async function verifyCallerUser(
  supabaseUrl: string,
  adminClient: ReturnType<typeof createClient>,
  anonKey: string,
  token: string,
): Promise<string | null> {
  try {
    const { data, error } = await adminClient.auth.getUser(token);
    if (!error && data?.user?.id) return data.user.id;
  } catch { /* fall through */ }

  if (!anonKey) return null;
  try {
    const resp = await fetch(`${supabaseUrl}/auth/v1/user`, {
      headers: { apikey: anonKey, Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(5000),
    });
    if (!resp.ok) return null;
    const u = await resp.json() as { id?: unknown };
    return typeof u?.id === "string" && u.id ? u.id : null;
  } catch {
    return null;
  }
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 200, headers: corsHeaders });
  }

  try {
    const supabaseUrl = Deno.env.get("SUPABASE_URL") as string;
    const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") as string;
    const anonKey = req.headers.get("apikey")?.trim() || Deno.env.get("SUPABASE_ANON_KEY") || "";
    const adminClient = createClient(supabaseUrl, serviceRoleKey);

    let reqBody: { domain_id?: string; trigger?: string; guest?: boolean; urls?: string[] } = {};
    try {
      const raw = await req.text();
      if (raw) reqBody = JSON.parse(raw) as { domain_id?: string; trigger?: string; guest?: boolean; urls?: string[] };
    } catch { /* empty body is allowed */ }

    // Guest mode: allow unauthenticated reachability checks for up to 5 domains (no DB writes)
    if (reqBody.guest === true && Array.isArray(reqBody.urls)) {
      const guestUrls = reqBody.urls
        .map((u) => String(u ?? "").trim())
        .filter(Boolean)
        .slice(0, 5);
      const nowIso = new Date().toISOString();
      const vtApiKey = Deno.env.get("VIRUSTOTAL_API_KEY") || "";
      const apiVoidKey = (Deno.env.get("APIVOID_API_KEY") || "").trim();
      const results = await Promise.all(
        guestUrls.map(async (rawUrl) => {
          const targetUrl = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
          const hostname = targetUrl.replace(/^https?:\/\//i, "").replace(/\/.*$/, "").toLowerCase();
          const start = Date.now();

          // Parallel: HTTP reachability + SSL expiry (APIVoid v2 -> crt.sh fallback) + Reputation (APIVoid v2 -> VirusTotal fallback)
          const sslPromise = (async (): Promise<string | null> => {
            if (apiVoidKey) {
              try {
                const av = await fetch("https://api.apivoid.com/v2/ssl-info", {
                  method: "POST",
                  headers: { "Content-Type": "application/json", "X-API-Key": apiVoidKey },
                  body: JSON.stringify({ host: hostname }),
                  signal: AbortSignal.timeout(3500),
                });
                if (av.ok) {
                  const json = await av.json() as {
                    certificate?: { details?: { validity?: { valid_to?: string } } };
                  };
                  const validTo = json?.certificate?.details?.validity?.valid_to;
                  if (validTo) {
                    const ms = Date.parse(validTo);
                    if (Number.isFinite(ms)) return new Date(ms).toISOString();
                  }
                }
              } catch { /* fall through to crt.sh */ }
            }
            try {
              const r = await fetch(`https://crt.sh/?q=${encodeURIComponent(hostname)}&output=json`, {
                signal: AbortSignal.timeout(3000),
              });
              if (!r.ok) return null;
              const rows = await r.json() as Array<{ not_after?: string }>;
              if (!Array.isArray(rows) || rows.length === 0) return null;
              let latest: string | null = null;
              let latestMs = 0;
              for (const row of rows) {
                if (!row?.not_after) continue;
                const ms = Date.parse(row.not_after);
                if (Number.isFinite(ms) && ms > latestMs) {
                  latestMs = ms;
                  latest = new Date(ms).toISOString();
                }
              }
              return latest;
            } catch {
              return null;
            }
          })();

          const repPromise = (async (): Promise<{
            badge: "CLEAN" | "MALICIOUS" | "SUSPICIOUS" | "UNKNOWN";
            harmless: number | null;
            malicious: number | null;
          }> => {
            if (vtApiKey) {
              try {
                const r = await fetch(`https://www.virustotal.com/api/v3/domains/${encodeURIComponent(hostname)}`, {
                  headers: { "x-apikey": vtApiKey },
                  signal: AbortSignal.timeout(3500),
                });
                if (r.ok) {
                  const data = await r.json() as {
                    data?: { attributes?: { last_analysis_stats?: { harmless?: number; malicious?: number; suspicious?: number } } };
                  };
                  const stats = data?.data?.attributes?.last_analysis_stats;
                  if (stats) {
                    const harmless = Number(stats.harmless ?? 0);
                    const malicious = Number(stats.malicious ?? 0);
                    const suspicious = Number(stats.suspicious ?? 0);
                    const badge = malicious > 0 ? "MALICIOUS" : suspicious > 0 ? "SUSPICIOUS" : "CLEAN";
                    return { badge, harmless, malicious };
                  }
                }
              } catch { /* fall through to APIVoid */ }
            }
            if (apiVoidKey) {
              try {
                const av = await fetch("https://api.apivoid.com/v2/domain-reputation", {
                  method: "POST",
                  headers: { "Content-Type": "application/json", "X-API-Key": apiVoidKey },
                  body: JSON.stringify({ host: hostname }),
                  signal: AbortSignal.timeout(3500),
                });
                if (av.ok) {
                  const json = await av.json() as {
                    blacklists?: { detections?: number; engines_count?: number };
                    risk_score?: { result?: number };
                  };
                  const detections = Number(json?.blacklists?.detections ?? 0);
                  const engines = Number(json?.blacklists?.engines_count ?? 0);
                  const risk = Number(json?.risk_score?.result ?? 0);
                  const badge = detections > 0 || risk >= 70
                    ? "MALICIOUS"
                    : risk >= 30
                    ? "SUSPICIOUS"
                    : "CLEAN";
                  return {
                    badge,
                    harmless: Math.max(0, engines - detections),
                    malicious: detections,
                  };
                }
              } catch { /* ignore */ }
            }
            return { badge: "UNKNOWN", harmless: null, malicious: null };
          })();

          const parkedPromise = (async (): Promise<{
            is_parked: boolean;
            is_for_sale: boolean;
            parked_reason: string | null;
          }> => {
            if (!apiVoidKey) return { is_parked: false, is_for_sale: false, parked_reason: null };
            try {
              const av = await fetch("https://api.apivoid.com/v2/parked-domain", {
                method: "POST",
                headers: { "Content-Type": "application/json", "X-API-Key": apiVoidKey },
                body: JSON.stringify({ host: hostname }),
                signal: AbortSignal.timeout(3000),
              });
              if (!av.ok) return { is_parked: false, is_for_sale: false, parked_reason: null };
              const json = await av.json() as {
                parked_domain?: boolean;
                for_sale?: boolean;
                data?: { parked_domain?: boolean; for_sale?: boolean };
              };
              const isParked = json?.parked_domain === true || json?.data?.parked_domain === true;
              const isForSale = json?.for_sale === true || json?.data?.for_sale === true;
              const reason = isForSale
                ? "Domain listed for sale"
                : isParked
                  ? "Parked domain"
                  : null;
              return { is_parked: isParked, is_for_sale: isForSale, parked_reason: reason };
            } catch {
              return { is_parked: false, is_for_sale: false, parked_reason: null };
            }
          })();

          const [sslExpiresAt, rep, parked] = await Promise.all([sslPromise, repPromise, parkedPromise]);

          const browserHeaders = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
          };

          const fetchWithFallback = async (): Promise<Response> => {
            try {
              return await fetch(targetUrl, {
                method: "GET",
                headers: browserHeaders,
                redirect: "follow",
                signal: AbortSignal.timeout(5000),
              });
            } catch (firstErr) {
              if (!/^https:\/\/www\./i.test(targetUrl) && /^https:\/\//i.test(targetUrl)) {
                const wwwUrl = targetUrl.replace(/^https:\/\//i, "https://www.");
                return await fetch(wwwUrl, {
                  method: "GET",
                  headers: browserHeaders,
                  redirect: "follow",
                  signal: AbortSignal.timeout(4000),
                });
              }
              throw firstErr;
            }
          };

          try {
            const resp = await fetchWithFallback();
            const ms = Date.now() - start;
            const statusCode = resp.status;
            // Any HTTP response < 500 means the host is reachable (401/403/405/429 are WAF/auth gates, not offline)
            const isUp = statusCode >= 200 && statusCode < 500;
            // Detect "for sale" / marketplace / actual parking wording from HTML body
            let detectedForSale = parked.is_for_sale;
            let detectedParkedBody = false;
            let finalParkedReason: string | null = null;
            let bodyLength = 0;
            try {
              const bodyText = await resp.text();
              bodyLength = bodyText.length;
              const bodySnippet = bodyText.slice(0, 16000);
              if (
                /domain\s+(is\s+)?for\s+sale|buy\s+this\s+domain|make\s+an\s+offer|inquire\s+about\s+this\s+domain|dan\.com|afternic|sedo\.com|hugedomains|godaddy\.com\/domainsearch|sav\.com|bodis\.com|squadhelp|brandbucket/i.test(
                  bodySnippet,
                ) ||
                /dan\.com|afternic|sedo|hugedomains|bodis/i.test(resp.url || "")
              ) {
                detectedForSale = true;
                finalParkedReason = "Domain listed for sale";
              }
              if (
                /parked\s+free|this\s+domain\s+is\s+parked|sedoparking|parkingcrew|bodis\.com|domain\s+parking|courtesy\s+of\s+godaddy/i.test(
                  bodySnippet,
                )
              ) {
                detectedParkedBody = true;
                if (!finalParkedReason) finalParkedReason = "Parked domain";
              }
            } catch { /* ignore body read errors */ }

            // Only trust APIVoid's parked flag when the response is small or confirms parking/for-sale.
            // Prevents false positives on full live web apps like morningstar.cn (HTTP 200).
            const isActuallyParked = detectedForSale || detectedParkedBody || (parked.is_parked && bodyLength > 0 && bodyLength < 6000);
            if (isActuallyParked && !finalParkedReason) {
              finalParkedReason = parked.parked_reason ?? "Parked domain";
            }

            return {
              url: targetUrl,
              name: hostname,
              last_status: isUp ? "up" : "down",
              last_status_code: statusCode,
              last_response_time_ms: ms,
              last_checked_at: nowIso,
              ssl_expires_at: sslExpiresAt,
              reputation_badge: rep.badge,
              rep_harmless: rep.harmless,
              rep_malicious: rep.malicious,
              is_parked: isActuallyParked,
              is_for_sale: detectedForSale,
              parked_reason: isActuallyParked ? finalParkedReason : null,
              parked_checked_at: nowIso,
              transport_availability: "REACHABLE",
              http_classification: statusCode >= 500 ? "SERVER_ERROR" : statusCode >= 400 ? "CLIENT_ERROR" : statusCode >= 300 ? "REDIRECT" : "SUCCESS",
              http_status_label: statusCode >= 500 ? "SERVER_ERROR" : statusCode === 429 ? "RATE_LIMITED" : statusCode >= 400 ? "RESTRICTED" : statusCode >= 300 ? "REDIRECTED" : "UP",
              network_status: "ONLINE",
              last_error: isUp ? null : `HTTP ${statusCode}`,
            };
          } catch (err) {
            const ms = Date.now() - start;
            return {
              url: targetUrl,
              name: hostname,
              last_status: "down",
              last_status_code: null,
              last_response_time_ms: ms,
              last_checked_at: nowIso,
              ssl_expires_at: sslExpiresAt,
              reputation_badge: rep.badge,
              rep_harmless: rep.harmless,
              rep_malicious: rep.malicious,
              // Never mark an unreachable / timed-out / geo-blocked host as parked
              is_parked: false,
              is_for_sale: false,
              parked_reason: null,
              parked_checked_at: nowIso,
              transport_availability: "UNREACHABLE",
              http_classification: "NO_HTTP_RESPONSE",
              http_status_label: "DOWN",
              network_status: "OFFLINE",
              last_error: err instanceof Error ? err.message : "Connection failed",
            };
          }
        }),
      );
      const up = results.filter((r) => r.last_status === "up").length;
      const down = results.length - up;
      return new Response(
        JSON.stringify({ checked: results.length, up, down, guest: true, results }),
        { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } },
      );
    }

    const authHeader = req.headers.get("Authorization") ?? "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    let scopedUserId: string | null = null;
    if (token && token !== serviceRoleKey && token !== anonKey) {
      scopedUserId = await verifyCallerUser(supabaseUrl, adminClient, anonKey, token);
    }

    if (!scopedUserId && token !== serviceRoleKey && reqBody.trigger !== "cron") {
      return new Response(
        JSON.stringify({ error: "Authentication required" }),
        { status: 401, headers: { ...corsHeaders, "Content-Type": "application/json" } },
      );
    }

    if (scopedUserId) {
      const unverifiedResp = await assertUserEmailVerified(adminClient, scopedUserId, corsHeaders);
      if (unverifiedResp) return unverifiedResp;
    }

    const userClient = scopedUserId && anonKey
      ? createClient(supabaseUrl, anonKey, {
          global: { headers: { Authorization: `Bearer ${token}` } },
          auth: { autoRefreshToken: false, persistSession: false },
        })
      : null;

    const buildQuery = (client: ReturnType<typeof createClient>) => {
      const targetDomainId =
        typeof reqBody.domain_id === "string" && reqBody.domain_id.trim()
          ? reqBody.domain_id.trim()
          : null;
      let q = client
        .from("domains")
        .select("id, name, url, alert_email, enabled, user_id, last_status, last_status_code, transport_availability, http_classification, http_status_label, network_status, first_monitored_at, consecutive_failures, failure_threshold, last_success_at, downtime_started_at, health_check_url, custom_headers, latest_screenshot_path");
      // Scheduled batch runs only probe actively monitored domains (enabled = true).
      // Explicit single-domain requests (domain_id) may run one-time reachability and
      // screenshot checks on PAUSED domains; alert dispatch remains suppressed at line 528.
      if (!targetDomainId) {
        q = q.eq("enabled", true);
      }
      if (scopedUserId) q = q.eq("user_id", scopedUserId);
      if (targetDomainId) {
        q = q.eq("id", targetDomainId);
      }
      return q;
    };

    let db = adminClient;
    let { data: domains, error: fetchError } = await buildQuery(db);
    if (fetchError && userClient) {
      db = userClient;
      ({ data: domains, error: fetchError } = await buildQuery(db));
    }
    if (fetchError) throw fetchError;
    const supabase = db;

    const results: ProbeOutcome[] = [];

    const checkPromises = (domains ?? []).map(async (domain: DomainRow) => {
      const result = await probeDomainAvailability(domain);
      results.push(result);
      const nowIso = new Date().toISOString();
      const prevState = dbStatusToPolicyState(domain);
      const prevTransport = dbTransportToAvailability(domain);
      const prevHttpCode = domain.last_status_code ?? null;
      const prevHttpClass = (domain.http_classification as HttpClassification | undefined) ?? classifyStoredHttpCode(prevHttpCode);
      const threshold = Math.max(1, domain.failure_threshold ?? 2);

      if (result.transport_availability === "REACHABLE") {
        const isHttp2xx = result.status_code !== null && result.status_code >= 200 && result.status_code <= 299;
        const { data: openIncData } = await adminClient
          .from("monitoring_incidents")
          .select("id, incident_ref, detected_at, last_success_at, http_status, tcp_status, downtime_email_sent, recovery_email_sent, screenshot_path, screenshot_status")
          .eq("domain_id", domain.id)
          .eq("status", "OPEN")
          .order("detected_at", { ascending: false })
          .limit(1)
          .maybeSingle();

        const openInc = openIncData as IncidentRow | null;
        // A genuine transport outage has no HTTP response (http_status === null) or non-REACHABLE tcp_status
        const isGenuineTransportOutage = Boolean(openInc && (openInc.http_status === null || openInc.tcp_status !== "REACHABLE"));
        const isTransportRecovery = isGenuineTransportOutage || prevTransport === "UNREACHABLE";
        const newState: MonitorState = isTransportRecovery
          ? (isHttp2xx ? "RECOVERED" : "REACHABLE")
          : result.http_status_label;

        await supabase.from("checks").insert({
          domain_id: result.domain_id,
          status: "up",
          network_status: "ONLINE",
          transport_availability: "REACHABLE",
          http_classification: result.http_classification,
          http_status_label: result.http_status_label,
          transport_status: result.transport_status,
          health_status: result.health_status,
          status_code: result.status_code,
          initial_status_code: result.initial_status_code,
          previous_status: prevState,
          new_status: newState,
          response_time_ms: result.response_time_ms,
          dns_status: result.dns_status,
          tls_status: result.tls_status,
          error_kind: result.error_kind,
          attempt_count: result.attempt_count,
          error: result.error,
        });

        await supabase
          .from("domains")
          .update({
            last_status: "up",
            network_status: "ONLINE",
            transport_availability: "REACHABLE",
            http_classification: result.http_classification,
            http_status_label: result.http_status_label,
            transport_status: result.transport_status,
            health_status: result.health_status,
            last_status_code: result.status_code,
            last_response_time_ms: result.response_time_ms,
            last_checked_at: nowIso,
            first_monitored_at: domain.first_monitored_at ?? nowIso,
            ...(isHttp2xx ? { last_success_at: nowIso } : {}),
            consecutive_failures: 0,
            downtime_started_at: null,
            last_error: result.error,
          })
          .eq("id", domain.id);

        // If a legacy false-positive HTTP 4xx/5xx OPEN incident exists, reclassify & close it cleanly
        if (openInc && !isGenuineTransportOutage) {
          await adminClient
            .from("monitoring_incidents")
            .update({
              original_previous_status: "UP",
              original_new_status: "DOWN",
              status: "RESOLVED",
              new_status: "REACHABLE",
              transition_type: "HTTP_RESPONSE_CHANGE",
              tcp_status: "REACHABLE",
              transport_availability: "REACHABLE",
              http_classification: result.http_classification,
              application_health: result.health_status,
              recovered_at: nowIso,
              duration_seconds: 0,
              recovery_http_status: result.status_code,
              recovery_response_time_ms: result.response_time_ms,
              review_status: "reclassified",
              corrected_at: nowIso,
              correction_reason: `Reclassified automatically: HTTP ${openInc.http_status} was transport-reachable, not a network outage.`,
              updated_at: nowIso,
            })
            .eq("id", openInc.id);
        }

        if (prevTransport === "UNKNOWN") {
          await recordStatusTransition(adminClient, {
            userId: domain.user_id,
            domainId: domain.id,
            domainName: domain.name,
            previousStatus: "UNKNOWN",
            newStatus: "REACHABLE",
            previousHttpStatus: prevHttpCode,
            newHttpStatus: result.status_code,
            transitionKind: "initial_check",
            failureReason: result.error,
          });
          await logIncidentEvent(adminClient, {
            userId: domain.user_id,
            domainId: domain.id,
            domainName: domain.name,
            eventType: "initial_check",
            title: `Initial check completed — REACHABLE · ${result.http_classification} (HTTP ${result.status_code ?? "N/A"})`,
            details: {
              status_code: result.status_code,
              transport_availability: "REACHABLE",
              http_classification: result.http_classification,
              health_status: result.health_status,
              response_time_ms: result.response_time_ms,
              dns: result.dns_status,
            },
          });

          if (!domain.latest_screenshot_path && domain.user_id) {
            try {
              const initShot = await captureIncidentScreenshot(adminClient, {
                domainUrl: domain.url,
                domainName: domain.name,
                ownerId: domain.user_id,
                incidentRef: `INIT-${domain.id.slice(0, 6).toUpperCase()}`,
                targetHttpStatus: result.status_code,
              });
              await adminClient.from("domains").update({
                latest_screenshot_path: initShot.path,
                latest_screenshot_at: initShot.completedAt,
                latest_screenshot_status: initShot.status,
                latest_screenshot_event: "initial",
                latest_screenshot_error: initShot.error,
              }).eq("id", domain.id);
            } catch { /* non-blocking baseline screenshot */ }
          }
        } else if (isTransportRecovery) {
          const outageStartedIso = openInc?.detected_at ?? domain.downtime_started_at ?? nowIso;
          const startedAtMs = new Date(outageStartedIso).getTime();
          const durationSec = Math.max(1, Math.round((Date.now() - startedAtMs) / 1000));
          const durationLabel = formatDurationHuman(durationSec);
          let incId = openInc?.id ?? null;
          let incRef = openInc?.incident_ref ?? `DP-INC-${domain.id.slice(0, 6).toUpperCase()}`;

          if (openInc) {
            await adminClient
              .from("monitoring_incidents")
              .update({
                status: "RESOLVED",
                new_status: isHttp2xx ? "RECOVERED" : "REACHABLE",
                transition_type: "UNREACHABLE_TO_REACHABLE",
                transport_availability: "REACHABLE",
                http_classification: result.http_classification,
                application_health: result.health_status,
                recovered_at: nowIso,
                duration_seconds: durationSec,
                recovery_http_status: result.status_code,
                recovery_response_time_ms: result.response_time_ms,
                review_status: "verified",
                updated_at: nowIso,
              })
              .eq("id", openInc.id);
          } else if (domain.user_id) {
            const { data: createdRecInc } = await adminClient
              .from("monitoring_incidents")
              .insert({
                user_id: domain.user_id,
                domain_id: domain.id,
                domain_name: domain.name,
                status: "RESOLVED",
                previous_status: "UNREACHABLE",
                new_status: isHttp2xx ? "RECOVERED" : "REACHABLE",
                transition_type: "UNREACHABLE_TO_REACHABLE",
                previous_http_status: null,
                detected_at: outageStartedIso,
                recovered_at: nowIso,
                duration_seconds: durationSec,
                last_success_at: isHttp2xx ? nowIso : domain.last_success_at ?? null,
                http_status: null,
                recovery_http_status: result.status_code,
                recovery_response_time_ms: result.response_time_ms,
                response_time_ms: result.response_time_ms,
                dns_status: result.dns_status,
                tcp_status: "REACHABLE",
                transport_availability: "REACHABLE",
                http_classification: result.http_classification,
                application_health: result.health_status,
                tls_status: result.tls_status,
                screenshot_status: "unavailable",
                review_status: "verified",
              })
              .select("id, incident_ref")
              .maybeSingle();
            const recRow = createdRecInc as { id?: string; incident_ref?: string } | null;
            if (recRow?.id) incId = recRow.id;
            if (recRow?.incident_ref) incRef = recRow.incident_ref;
          }

          await recordStatusTransition(adminClient, {
            userId: domain.user_id,
            domainId: domain.id,
            domainName: domain.name,
            incidentId: incId,
            incidentRef: incRef,
            previousStatus: "UNREACHABLE",
            newStatus: isHttp2xx ? "RECOVERED" : "REACHABLE",
            previousHttpStatus: openInc?.http_status ?? null,
            newHttpStatus: result.status_code,
            transitionKind: "availability_transition",
          });

          await logIncidentEvent(adminClient, {
            userId: domain.user_id,
            domainId: domain.id,
            domainName: domain.name,
            incidentId: incId,
            incidentRef: incRef,
            eventType: "recovered",
            title: `Website reachable/recovered — HTTP ${result.status_code} (${result.http_classification}) after ${durationLabel}`,
            details: {
              duration_seconds: durationSec,
              http_status: result.status_code,
              http_classification: result.http_classification,
              response_time_ms: result.response_time_ms,
            },
          });

          // Capture online recovery screenshot for both Domain Card & Email Alert Tab
          let recShot: {
            status: string;
            provider: string;
            path: string | null;
            completedAt: string;
            error: string | null;
            signedUrl: string | null;
            base64Png: string | null;
          } = {
            status: "unavailable",
            provider: "none",
            path: null,
            completedAt: nowIso,
            error: "Owner required",
            signedUrl: null,
            base64Png: null,
          };

          if (domain.user_id) {
            await logIncidentEvent(adminClient, {
              userId: domain.user_id,
              domainId: domain.id,
              domainName: domain.name,
              incidentId: incId,
              incidentRef: incRef,
              eventType: "recovery_screenshot_initiated",
              title: `Online recovery screenshot capture initiated for ${domain.name}`,
            });
            try {
              recShot = await captureIncidentScreenshot(adminClient, {
                domainUrl: domain.url,
                domainName: domain.name,
                ownerId: domain.user_id,
                incidentRef: `${incRef}-ONLINE`,
                targetHttpStatus: result.status_code,
              });
            } catch (shotErr) {
              recShot = {
                status: "failed",
                provider: "none",
                path: null,
                completedAt: new Date().toISOString(),
                error: shotErr instanceof Error ? shotErr.message : String(shotErr),
                signedUrl: null,
                base64Png: null,
              };
            }

            if (incId) {
              await adminClient
                .from("monitoring_incidents")
                .update({
                  recovery_screenshot_path: recShot.path,
                  recovery_screenshot_provider: recShot.provider,
                  recovery_screenshot_status: recShot.status,
                  recovery_screenshot_captured_at: recShot.path ? recShot.completedAt : null,
                  recovery_screenshot_error: recShot.error,
                  ...(recShot.path ? { last_good_screenshot_path: recShot.path, last_good_screenshot_at: recShot.completedAt } : {}),
                  updated_at: new Date().toISOString(),
                })
                .eq("id", incId);
            }

            await adminClient
              .from("domains")
              .update({
                recovery_screenshot_path: recShot.path,
                recovery_screenshot_at: recShot.completedAt,
                recovery_screenshot_status: recShot.status,
                recovery_screenshot_error: recShot.error,
                recovery_incident_ref: incRef,
                latest_screenshot_path: recShot.path,
                latest_screenshot_at: recShot.completedAt,
                latest_screenshot_status: recShot.status,
                latest_screenshot_event: "recovered",
                latest_screenshot_error: recShot.error,
              })
              .eq("id", domain.id);

            await logIncidentEvent(adminClient, {
              userId: domain.user_id,
              domainId: domain.id,
              domainName: domain.name,
              incidentId: incId,
              incidentRef: incRef,
              eventType: recShot.path ? "recovery_screenshot_captured" : "recovery_screenshot_failed",
              title: recShot.path
                ? `Online recovery screenshot captured via ${recShot.provider}`
                : `Recovery screenshot ${recShot.status}: ${recShot.error ?? "Unavailable"}`,
              details: { screenshot_path: recShot.path, provider: recShot.provider, error: recShot.error },
            });
          }

          if (incId && !openInc?.recovery_email_sent) {
            const { recipient, fullName, alertsEnabled } = await resolveOwnerRecipient(adminClient, domain);
            const appUrl = (Deno.env.get("APP_PUBLIC_URL") ?? "https://domainpulses.netlify.app").replace(/\/+$/, "");
            const incidentUrl = `${appUrl}/#/alerts?incident=${encodeURIComponent(incRef)}`;
            const subject = `[DomainPulses] Domain Recovered — ${domain.name} is LIVE`;
            const recScreenshotHtml = recShot.signedUrl
              ? `<p><strong>ONLINE Recovery Screenshot (${recShot.provider}):</strong> Captured at ${recShot.completedAt}. <a href="${recShot.signedUrl}">View secure recovery screenshot</a></p>`
              : `<p><strong>ONLINE Recovery Screenshot:</strong> ${recShot.error ?? "Screenshot capture failed."}</p>`;
            const html = `<div style="font-family:sans-serif;max-width:560px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px">
              <h2 style="color:#059669;margin-top:0">DomainPulses – Domain Recovered</h2>
              <p style="color:#334155;font-size:14px">Hello ${fullName},</p>
              <p style="color:#334155;font-size:14px">Your monitored domain <strong>${domain.name}</strong> is back ONLINE and returning <strong>HTTP ${result.status_code ?? 200}</strong>.</p>
              <table style="width:100%;font-size:13px;color:#334155;border-collapse:collapse;margin:16px 0">
                <tr><td style="padding:4px 0;font-weight:600">Domain:</td><td>${domain.name}</td></tr>
                <tr><td style="padding:4px 0;font-weight:600">Previous Status:</td><td>OFFLINE</td></tr>
                <tr><td style="padding:4px 0;font-weight:600">Current Status:</td><td>ONLINE</td></tr>
                <tr><td style="padding:4px 0;font-weight:600">HTTP Status:</td><td>${result.status_code ?? 200}</td></tr>
                <tr><td style="padding:4px 0;font-weight:600">Outage Timestamp:</td><td>${outageStartedIso}</td></tr>
                <tr><td style="padding:4px 0;font-weight:600">Recovery Timestamp:</td><td>${nowIso}</td></tr>
                <tr><td style="padding:4px 0;font-weight:600">Total Downtime:</td><td>${durationLabel}</td></tr>
                <tr><td style="padding:4px 0;font-weight:600">Response Time:</td><td>${result.response_time_ms ?? 0}ms</td></tr>
                <tr><td style="padding:4px 0;font-weight:600">Incident ID:</td><td>${incRef}</td></tr>
              </table>
              ${recScreenshotHtml}
              <p style="margin:14px 0"><a href="${incidentUrl}" style="display:inline-block;background:#059669;color:#ffffff;padding:8px 14px;border-radius:8px;text-decoration:none;font-size:13px">View Incident ${incRef}</a></p>
              <p style="color:#64748b;font-size:12px">Incident ${incRef} has been marked RECOVERED in your Email Alert Center.</p>
            </div>`;

            await logIncidentEvent(adminClient, {
              userId: domain.user_id,
              domainId: domain.id,
              domainName: domain.name,
              incidentId: incId,
              incidentRef: incRef,
              eventType: "email_queued",
              title: alertsEnabled ? `Recovery email queued for ${recipient ?? "configured recipient"}` : "Recovery email skipped — notifications disabled",
            });

            const mailRes = await dispatchEmailAndLog(adminClient, {
              domain,
              incidentId: incId,
              incidentRef: incRef,
              alertType: "website_recovered",
              previousStatus: "UNREACHABLE",
              newStatus: isHttp2xx ? "RECOVERED" : "REACHABLE",
              recipient,
              alertsEnabled,
              subject,
              html,
              attachments: recShot.base64Png
                ? [{ filename: `${domain.name}-${incRef}-online.png`, content: recShot.base64Png }]
                : undefined,
            });
            await adminClient
              .from("monitoring_incidents")
              .update({
                ...(mailRes.delivered ? { recovery_email_sent: true } : {}),
                email_notification_status: mailRes.status,
                updated_at: new Date().toISOString(),
              })
              .eq("id", incId);
            await logIncidentEvent(adminClient, {
              userId: domain.user_id,
              domainId: domain.id,
              domainName: domain.name,
              incidentId: incId,
              incidentRef: incRef,
              eventType: mailRes.status === "disabled" ? "email_skipped_disabled" : "recovery_email_dispatched",
              title: mailRes.delivered
                ? `Recovery email accepted by provider for ${recipient}`
                : `Recovery email ${mailRes.status}: ${mailRes.error ?? mailRes.status}`,
              details: {
                recipient,
                sender_email: mailRes.senderEmail,
                delivery_status: mailRes.status,
                provider_message_id: mailRes.messageId,
                error: mailRes.error,
              },
            });
          }
        } else if (prevHttpCode !== result.status_code || prevHttpClass !== result.http_classification) {
          // Host was already REACHABLE and remains REACHABLE — HTTP response/health changed (not downtime, not network recovery)
          const prevClassLabel = prevHttpClass === "NO_HTTP_RESPONSE" ? "REACHABLE" : prevHttpClass;
          await recordStatusTransition(adminClient, {
            userId: domain.user_id,
            domainId: domain.id,
            domainName: domain.name,
            previousStatus: prevClassLabel as MonitorState,
            newStatus: result.http_classification as MonitorState,
            previousHttpStatus: prevHttpCode,
            newHttpStatus: result.status_code,
            transitionKind: "http_response_change",
            failureReason: result.error,
          });
          await logIncidentEvent(adminClient, {
            userId: domain.user_id,
            domainId: domain.id,
            domainName: domain.name,
            eventType: "http_response_change",
            title: `HTTP response changed: REACHABLE (HTTP ${prevHttpCode ?? "N/A"}) → REACHABLE · ${result.http_classification} (HTTP ${result.status_code})`,
            details: {
              previous_http_status: prevHttpCode,
              new_http_status: result.status_code,
              previous_http_classification: prevHttpClass,
              new_http_classification: result.http_classification,
              health_status: result.health_status,
            },
          });
        }
      } else {
        // Genuine UNREACHABLE transport failure (DNS/TCP/TLS/Timeout — no HTTP response)
        const nextFailures = (domain.consecutive_failures ?? 0) + 1;
        const confirmedOffline = nextFailures >= threshold || prevTransport === "UNREACHABLE";
        const transitionNewState: MonitorState = !confirmedOffline
          ? prevState
          : result.http_status_label === "SSL_ERROR"
          ? "SSL_ERROR"
          : "UNREACHABLE";

        await supabase.from("checks").insert({
          domain_id: result.domain_id,
          status: "down",
          network_status: "OFFLINE",
          transport_availability: "UNREACHABLE",
          http_classification: "NO_HTTP_RESPONSE",
          http_status_label: result.http_status_label,
          transport_status: result.transport_status,
          health_status: "ERROR",
          status_code: null,
          initial_status_code: result.initial_status_code,
          previous_status: prevState,
          new_status: transitionNewState,
          response_time_ms: result.response_time_ms,
          dns_status: result.dns_status,
          tls_status: result.tls_status,
          error_kind: result.error_kind,
          attempt_count: result.attempt_count,
          error: result.error,
        });

        await supabase
          .from("domains")
          .update({
            last_status: confirmedOffline ? "down" : (domain.last_status ?? "unknown"),
            network_status: confirmedOffline ? "OFFLINE" : (domain.network_status ?? "UNKNOWN"),
            transport_availability: confirmedOffline ? "UNREACHABLE" : (domain.transport_availability ?? "UNKNOWN"),
            http_classification: confirmedOffline ? "NO_HTTP_RESPONSE" : (domain.http_classification ?? "NO_HTTP_RESPONSE"),
            http_status_label: result.http_status_label,
            transport_status: result.transport_status,
            health_status: "ERROR",
            last_status_code: null,
            last_response_time_ms: result.response_time_ms,
            last_checked_at: nowIso,
            first_monitored_at: domain.first_monitored_at ?? nowIso,
            last_failure_at: nowIso,
            consecutive_failures: nextFailures,
            downtime_started_at: confirmedOffline ? (domain.downtime_started_at ?? nowIso) : domain.downtime_started_at ?? null,
            last_error: result.error,
          })
          .eq("id", domain.id);

        if (!confirmedOffline) {
          await logIncidentEvent(adminClient, {
            userId: domain.user_id,
            domainId: domain.id,
            domainName: domain.name,
            eventType: result.attempt_count > 1 ? "retry_failed" : "check_failed",
            title: `Check failed (${nextFailures}/${threshold} before transition): ${result.error ?? "Unavailable"}`,
            details: { http_status: result.status_code, network_status: result.network_status, http_status_label: result.http_status_label, attempt_count: result.attempt_count, dns: result.dns_status, tls: result.tls_status },
          });
        } else {
          const { data: existingIncData } = await adminClient
            .from("monitoring_incidents")
            .select("id, incident_ref, detected_at, last_success_at, downtime_email_sent, screenshot_path, screenshot_status")
            .eq("domain_id", domain.id)
            .eq("status", "OPEN")
            .order("detected_at", { ascending: false })
            .limit(1)
            .maybeSingle();

          const existingInc = existingIncData as IncidentRow | null;
          if (existingInc) {
            const elapsedSec = Math.max(1, Math.round((Date.now() - new Date(existingInc.detected_at).getTime()) / 1000));
            const patch: Record<string, unknown> = {
              duration_seconds: elapsedSec,
              http_status: result.status_code,
              failure_reason: result.error,
              updated_at: nowIso,
            };

            // Bounded screenshot retry once if previously marked retry_scheduled
            if (existingInc.screenshot_status === "retry_scheduled" && !existingInc.screenshot_path) {
              try {
                const retryShot = await captureIncidentScreenshot(adminClient, {
                  domainUrl: domain.url,
                  domainName: domain.name,
                  ownerId: domain.user_id,
                  incidentRef: existingInc.incident_ref,
                  targetHttpStatus: result.status_code,
                });
                patch.screenshot_provider = retryShot.provider;
                patch.screenshot_requested_at = retryShot.requestedAt;
                patch.screenshot_completed_at = retryShot.completedAt;
                patch.screenshot_status = retryShot.status === "retry_scheduled" ? "failed" : retryShot.status;
                patch.screenshot_path = retryShot.path;
                patch.screenshot_captured_at = retryShot.path ? retryShot.completedAt : null;
                patch.screenshot_error = retryShot.error;
                if (retryShot.status === "captured" && retryShot.path) {
                  patch.last_good_screenshot_path = retryShot.path;
                  patch.last_good_screenshot_at = retryShot.completedAt;
                }
                await adminClient.from("domains").update({
                  latest_screenshot_path: retryShot.path ?? domain.latest_screenshot_path ?? null,
                  latest_screenshot_at: retryShot.completedAt,
                  latest_screenshot_status: patch.screenshot_status,
                  latest_screenshot_event: "offline",
                  latest_screenshot_error: retryShot.error,
                }).eq("id", domain.id);
              } catch {
                patch.screenshot_status = "failed";
                patch.screenshot_error = "Screenshot retry failed safely without blocking monitor.";
              }
            }

            await adminClient.from("monitoring_incidents").update(patch).eq("id", existingInc.id);

            await logIncidentEvent(adminClient, {
              userId: domain.user_id,
              domainId: domain.id,
              domainName: domain.name,
              incidentId: existingInc.id,
              incidentRef: existingInc.incident_ref,
              eventType: "repeated_failure",
              title: `Ongoing ${result.http_status_label} #${nextFailures} (${formatDurationHuman(elapsedSec)}): ${result.error ?? "Unavailable"}`,
              details: { consecutive_failures: nextFailures, http_status: result.status_code, network_status: result.network_status },
            });
          } else if (domain.user_id) {
            const { data: prevShot } = await adminClient
              .from("monitoring_incidents")
              .select("last_good_screenshot_path, last_good_screenshot_at")
              .eq("domain_id", domain.id)
              .not("last_good_screenshot_path", "is", null)
              .order("detected_at", { ascending: false })
              .limit(1)
              .maybeSingle();

            const prevGood = prevShot as { last_good_screenshot_path?: string | null; last_good_screenshot_at?: string | null } | null;
            const prevHttp = domain.last_status_code ?? null;
            const prevAvail = prevTransport === "PAUSED" ? "UNKNOWN" : prevTransport;
            const transitionType = prevAvail === "REACHABLE" ? "REACHABLE_TO_UNREACHABLE" : "INITIAL_UNREACHABLE";
            const tcpStatusValue = result.transport_status;

            const { data: insertedInc, error: insertIncErr } = await adminClient
              .from("monitoring_incidents")
              .insert({
                user_id: domain.user_id,
                domain_id: domain.id,
                domain_name: domain.name,
                status: "OPEN",
                previous_status: prevAvail,
                new_status: "UNREACHABLE",
                transition_type: transitionType,
                previous_http_status: prevHttp,
                detected_at: nowIso,
                last_success_at: domain.last_success_at ?? null,
                http_status: null,
                response_time_ms: result.response_time_ms,
                dns_status: result.dns_status,
                tcp_status: tcpStatusValue,
                transport_availability: "UNREACHABLE",
                http_classification: "NO_HTTP_RESPONSE",
                application_health: "ERROR",
                tls_status: result.tls_status,
                failure_reason: result.error,
                screenshot_status: "pending",
                email_notification_status: "queued",
                review_status: "verified",
                last_good_screenshot_path: prevGood?.last_good_screenshot_path ?? null,
                last_good_screenshot_at: prevGood?.last_good_screenshot_at ?? null,
              })
              .select("id, incident_ref, detected_at, last_success_at, downtime_email_sent, screenshot_path")
              .maybeSingle();

            if (insertIncErr && insertIncErr.code === "23505") {
              return result;
            }

            const incident = insertedInc as IncidentRow | null;
            if (incident) {
              await recordStatusTransition(adminClient, {
                userId: domain.user_id,
                domainId: domain.id,
                domainName: domain.name,
                incidentId: incident.id,
                incidentRef: incident.incident_ref,
                previousStatus: prevAvail,
                newStatus: transitionNewState,
                previousHttpStatus: prevHttp,
                newHttpStatus: null,
                transitionKind: "availability_transition",
                failureReason: result.error,
              });

              const transitionTitle = `Transition ${prevAvail}${prevHttp ? ` (HTTP ${prevHttp})` : ""} → UNREACHABLE (${result.error ?? "Connection failed"})`;

              await logIncidentEvent(adminClient, {
                userId: domain.user_id,
                domainId: domain.id,
                domainName: domain.name,
                incidentId: incident.id,
                incidentRef: incident.incident_ref,
                eventType: "downtime_confirmed",
                title: transitionTitle,
                details: {
                  previous_status: prevState,
                  previous_http_status: prevHttp,
                  http_status: result.status_code,
                  network_status: result.network_status,
                  http_status_label: result.http_status_label,
                  response_time_ms: result.response_time_ms,
                  dns: result.dns_status,
                  tls: result.tls_status,
                },
              });

              await logIncidentEvent(adminClient, {
                userId: domain.user_id,
                domainId: domain.id,
                domainName: domain.name,
                incidentId: incident.id,
                incidentRef: incident.incident_ref,
                eventType: "screenshot_initiated",
                title: `Screenshot capture initiated for ${domain.name}`,
              });

              let shot;
              try {
                shot = await captureIncidentScreenshot(adminClient, {
                  domainUrl: domain.url,
                  domainName: domain.name,
                  ownerId: domain.user_id,
                  incidentRef: incident.incident_ref,
                  targetHttpStatus: result.status_code,
                });
              } catch (shotErr) {
                const nowErrIso = new Date().toISOString();
                shot = {
                  status: "failed" as const,
                  provider: "none" as const,
                  path: null,
                  requestedAt: nowIso,
                  completedAt: nowErrIso,
                  error: shotErr instanceof Error ? shotErr.message : String(shotErr),
                  signedUrl: null,
                  base64Png: null,
                  transientRetryable: false,
                };
              }

              await adminClient
                .from("monitoring_incidents")
                .update({
                  screenshot_provider: shot.provider,
                  screenshot_requested_at: shot.requestedAt,
                  screenshot_completed_at: shot.completedAt,
                  screenshot_status: shot.status,
                  screenshot_path: shot.path,
                  screenshot_captured_at: shot.path ? shot.completedAt : null,
                  screenshot_error: shot.error,
                  ...(shot.status === "captured" && shot.path
                    ? { last_good_screenshot_path: shot.path, last_good_screenshot_at: shot.completedAt }
                    : {}),
                  updated_at: new Date().toISOString(),
                })
                .eq("id", incident.id);

              await adminClient
                .from("domains")
                .update({
                  outage_screenshot_path: shot.path,
                  outage_screenshot_at: shot.completedAt,
                  outage_screenshot_status: shot.status,
                  outage_screenshot_error: shot.error,
                  outage_incident_ref: incident.incident_ref,
                  latest_screenshot_path: shot.path,
                  latest_screenshot_at: shot.completedAt,
                  latest_screenshot_status: shot.status,
                  latest_screenshot_event: "offline",
                  latest_screenshot_error: shot.error,
                })
                .eq("id", domain.id);

              await logIncidentEvent(adminClient, {
                userId: domain.user_id,
                domainId: domain.id,
                domainName: domain.name,
                incidentId: incident.id,
                incidentRef: incident.incident_ref,
                eventType: shot.path ? "screenshot_captured" : "screenshot_failed",
                title: shot.path
                  ? `Screenshot captured via ${shot.provider} (${shot.status})`
                  : `Screenshot ${shot.status} (${shot.provider}): ${shot.error ?? "Unavailable"}`,
                details: {
                  screenshot_provider: shot.provider,
                  screenshot_status: shot.status,
                  screenshot_path: shot.path,
                  error: shot.error,
                },
              });

              const { recipient, fullName, alertsEnabled } = await resolveOwnerRecipient(adminClient, domain);
              const appUrl = (Deno.env.get("APP_PUBLIC_URL") ?? "https://domainpulses.netlify.app").replace(/\/+$/, "");
              const incidentUrl = `${appUrl}/#/alerts?incident=${encodeURIComponent(incident.incident_ref)}`;
              const isNetworkOnlineHttpIssue = result.network_status === "ONLINE" && result.status_code !== null && result.status_code >= 500;
              const subject = isNetworkOnlineHttpIssue
                ? `[DomainPulses] Domain Server Error — ${domain.name} (HTTP ${result.status_code})`
                : `[DomainPulses] Domain Offline — ${domain.name} is DOWN`;
              const screenshotSection = shot.signedUrl
                ? `<p><strong>Screenshot Evidence (${shot.provider}):</strong> Captured at ${shot.completedAt}. <a href="${shot.signedUrl}">View authenticated screenshot</a></p>`
                : `<p><strong>Screenshot Evidence:</strong> ${shot.error ?? "Website unreachable for screenshot capture."}</p>`;

              const html = `<div style="font-family:sans-serif;max-width:560px;margin:0 auto;padding:24px;border:1px solid #fecaca;border-radius:12px">
                <h2 style="color:#dc2626;margin-top:0">DomainPulses – ${isNetworkOnlineHttpIssue ? `HTTP ${result.status_code} ${result.http_status_label} Alert` : "Website Downtime Alert"}</h2>
                <p style="color:#334155;font-size:14px">Hello ${fullName},</p>
                <p style="color:#334155;font-size:14px">Your monitored website transitioned from <strong>${prevState}</strong> to <strong>${transitionNewState}</strong>.</p>
                <table style="width:100%;font-size:13px;color:#334155;border-collapse:collapse;margin:16px 0">
                  <tr><td style="padding:4px 0;font-weight:600">Domain:</td><td>${domain.name}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">Network Status:</td><td>${result.network_status}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">Previous Status:</td><td>${prevState}${prevHttp ? ` (HTTP ${prevHttp})` : ""}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">New HTTP Status:</td><td><strong>${result.http_status_label}</strong>${result.status_code !== null ? ` (HTTP ${result.status_code})` : ""}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">Incident ID:</td><td>${incident.incident_ref}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">Last Successful HTTP 200 Check:</td><td>${domain.last_success_at ?? "Never recorded"}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">Failure Detected At:</td><td>${nowIso}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">DNS Status:</td><td>${result.dns_status}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">SSL/TLS Status:</td><td>${result.tls_status}</td></tr>
                  <tr><td style="padding:4px 0;font-weight:600">Reason:</td><td>${result.error ?? "Connection failed"}</td></tr>
                </table>
                ${screenshotSection}
                <p style="margin:14px 0"><a href="${incidentUrl}" style="display:inline-block;background:#dc2626;color:#ffffff;padding:8px 14px;border-radius:8px;text-decoration:none;font-size:13px">View Incident ${incident.incident_ref}</a></p>
                <p style="color:#64748b;font-size:12px">Regards,<br/>DomainPulses Security Monitoring</p>
              </div>`;

              await logIncidentEvent(adminClient, {
                userId: domain.user_id,
                domainId: domain.id,
                domainName: domain.name,
                incidentId: incident.id,
                incidentRef: incident.incident_ref,
                eventType: "email_queued",
                title: alertsEnabled ? `Alert email queued for ${recipient ?? "configured recipient"}` : "Alert email skipped — notifications disabled",
              });

              const mailRes = await dispatchEmailAndLog(adminClient, {
                domain,
                incidentId: incident.id,
                incidentRef: incident.incident_ref,
                alertType: "website_offline",
                previousStatus: prevState,
                newStatus: transitionNewState,
                recipient,
                alertsEnabled,
                subject,
                html,
                attachments: shot.base64Png
                  ? [{ filename: `${domain.name}-${incident.incident_ref}.png`, content: shot.base64Png }]
                  : undefined,
              });

              await adminClient
                .from("monitoring_incidents")
                .update({
                  ...(mailRes.delivered ? { downtime_email_sent: true } : {}),
                  email_notification_status: mailRes.status,
                  updated_at: new Date().toISOString(),
                })
                .eq("id", incident.id);
              await logIncidentEvent(adminClient, {
                userId: domain.user_id,
                domainId: domain.id,
                domainName: domain.name,
                incidentId: incident.id,
                incidentRef: incident.incident_ref,
                eventType: mailRes.status === "disabled" ? "email_skipped_disabled" : "email_dispatched",
                title: mailRes.delivered
                  ? `Alert email accepted by provider for ${recipient}`
                  : `Alert email ${mailRes.status}: ${mailRes.error ?? "not delivered"}`,
                details: {
                  recipient,
                  sender_email: mailRes.senderEmail,
                  delivery_status: mailRes.status,
                  provider_message_id: mailRes.messageId,
                  error: mailRes.error,
                },
              });
            }
          }
        }
      }

      return result;
      // Capture a baseline/refresh screenshot for explicit single-domain checks
      // whenever the domain does not yet have a screenshot stored.
      if (
        typeof reqBody.domain_id === "string" &&
        reqBody.domain_id.trim() &&
        !domain.latest_screenshot_path &&
        domain.user_id &&
        result.transport_availability === "REACHABLE"
      ) {
        try {
          const refreshShot = await captureIncidentScreenshot(adminClient, {
            domainUrl: domain.url,
            domainName: domain.name,
            ownerId: domain.user_id,
            incidentRef: `SNAP-${domain.id.slice(0, 6).toUpperCase()}`,
            targetHttpStatus: result.status_code,
          });
          if (refreshShot.path) {
            await adminClient.from("domains").update({
              latest_screenshot_path: refreshShot.path,
              latest_screenshot_at: refreshShot.completedAt,
              latest_screenshot_status: refreshShot.status,
              latest_screenshot_event: "initial",
              latest_screenshot_error: refreshShot.error,
            }).eq("id", domain.id);
          } else if (refreshShot.error) {
            await adminClient.from("domains").update({
              latest_screenshot_status: refreshShot.status,
              latest_screenshot_error: refreshShot.error,
            }).eq("id", domain.id);
          }
        } catch { /* non-blocking snapshot capture */ }
      }
    });

    await Promise.all(checkPromises);

    // Bounded transient-only email retry processor (never retries permanent 4xx/403 errors)
    if (!reqBody.domain_id) {
      try {
        const retryNowIso = new Date().toISOString();
        const { data: dueAlerts } = await adminClient
          .from("email_alerts")
          .select("id, user_id, domain_id, domain_name, incident_id, incident_ref, idempotency_key, alert_type, subject, recipient, retry_count")
          .eq("delivery_status", "retry_scheduled")
          .eq("permanent_failure", false)
          .lt("retry_count", 3)
          .lte("next_retry_at", retryNowIso)
          .limit(5);

        for (const row of (dueAlerts ?? []) as Array<{
          id: string;
          user_id: string | null;
          domain_id: string | null;
          domain_name: string | null;
          incident_id: string | null;
          incident_ref: string | null;
          idempotency_key: string | null;
          alert_type: string;
          subject: string | null;
          recipient: string | null;
          retry_count: number;
        }>) {
          if (!row.recipient) continue;
          const sendRes = await sendViaResend({
            to: [row.recipient],
            subject: row.subject || `[DomainPulses] ${row.alert_type} – ${row.domain_name ?? "Account"}`,
            html: `<p>Scheduled retry notification for <strong>${row.domain_name ?? "your monitored domain"}</strong> (${row.alert_type}${row.incident_ref ? ` · ${row.incident_ref}` : ""}).</p>`,
            idempotencyHeaderKey: row.idempotency_key ? `${row.idempotency_key}:retry:${row.retry_count + 1}` : undefined,
          });
          await adminClient
            .from("email_alerts")
            .update({
              delivery_status: sendRes.status,
              sent_ok: sendRes.accepted,
              sender_email: sendRes.fromEmail,
              provider_message_id: sendRes.messageId,
              provider_response: sendRes.providerResponse,
              http_status: sendRes.httpStatus,
              permanent_failure: sendRes.permanentFailure,
              retry_count: (row.retry_count ?? 0) + 1,
              last_attempt_at: retryNowIso,
              accepted_at: sendRes.accepted ? retryNowIso : null,
              failed_at: !sendRes.accepted && sendRes.permanentFailure ? retryNowIso : null,
              next_retry_at: !sendRes.accepted && !sendRes.permanentFailure && row.retry_count + 1 < 3
                ? new Date(Date.now() + 10 * 60 * 1000).toISOString()
                : null,
              error: sendRes.error,
            })
            .eq("id", row.id);
          if (row.incident_id) {
            await adminClient
              .from("monitoring_incidents")
              .update({
                email_notification_status: sendRes.status,
                ...(sendRes.accepted && row.alert_type === "website_recovered" ? { recovery_email_sent: true } : {}),
                ...(sendRes.accepted && row.alert_type === "website_offline" ? { downtime_email_sent: true } : {}),
                updated_at: retryNowIso,
              })
              .eq("id", row.incident_id);
          }
        }
      } catch { /* non-blocking scheduled retry */ }
    }

    const upCount = results.filter((r) => r.status === "up").length;
    const downCount = results.filter((r) => r.status === "down").length;

    return new Response(
      JSON.stringify({
        policy: "Authoritative availability & health (Transport: REACHABLE/UNREACHABLE/UNKNOWN; HTTP: SUCCESS/REDIRECT/CLIENT_ERROR/RATE_LIMITED/SERVER_ERROR/NO_HTTP_RESPONSE; Health: HEALTHY/RESTRICTED/DEGRADED/ERROR/UNKNOWN; only REACHABLE<->UNREACHABLE transitions create downtime/recovery incidents)",
        checked: results.length,
        up: upCount,
        down: downCount,
        results,
      }),
      { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } },
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return new Response(
      JSON.stringify({ error: message }),
      { status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" } },
    );
  }
});
