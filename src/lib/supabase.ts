import { createClient } from '@supabase/supabase-js';
import { getSupabaseConfig } from './supabaseConfig';

const config = getSupabaseConfig();
if (!config) {
  throw new Error('Supabase is not configured. Set VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY.');
}

const AUTH_PERSISTENCE_KEY = 'dp_auth_persistence';

export function getAuthPersistence(): boolean {
  if (typeof window === 'undefined') return true;
  try {
    return window.localStorage.getItem(AUTH_PERSISTENCE_KEY) !== 'session';
  } catch {
    return true;
  }
}

export function setAuthPersistence(remember: boolean): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(AUTH_PERSISTENCE_KEY, remember ? 'local' : 'session');
    // Remove auth tokens from the inactive storage tier so sessions cannot leak across modes
    const inactive = remember ? window.sessionStorage : window.localStorage;
    for (let i = inactive.length - 1; i >= 0; i--) {
      const k = inactive.key(i);
      if (k && k.startsWith('sb-')) {
        inactive.removeItem(k);
      }
    }
  } catch {
    // Ignore storage access errors in restricted frames
  }
}

export function clearAllAuthStorage(): void {
  if (typeof window === 'undefined') return;
  for (const store of [window.localStorage, window.sessionStorage]) {
    try {
      for (let i = store.length - 1; i >= 0; i--) {
        const k = store.key(i);
        if (k && k.startsWith('sb-')) {
          store.removeItem(k);
        }
      }
    } catch {
      // Ignore storage access errors
    }
  }
}

const authStorage = {
  getItem: (key: string): string | null => {
    if (typeof window === 'undefined') return null;
    try {
      const useLocal = getAuthPersistence();
      return useLocal
        ? window.localStorage.getItem(key)
        : window.sessionStorage.getItem(key);
    } catch {
      return null;
    }
  },
  setItem: (key: string, value: string): void => {
    if (typeof window === 'undefined') return;
    try {
      const useLocal = getAuthPersistence();
      if (useLocal) {
        window.sessionStorage.removeItem(key);
        window.localStorage.setItem(key, value);
      } else {
        window.localStorage.removeItem(key);
        window.sessionStorage.setItem(key, value);
      }
    } catch {
      // Ignore storage errors
    }
  },
  removeItem: (key: string): void => {
    if (typeof window === 'undefined') return;
    try {
      window.localStorage.removeItem(key);
      window.sessionStorage.removeItem(key);
    } catch {
      // Ignore storage errors
    }
  },
};

export const supabase = createClient(config.url, config.anonKey, {
  auth: {
    storage: authStorage,
    persistSession: true,
    autoRefreshToken: true,
    detectSessionInUrl: true,
  },
});

export type DomainStatus = 'up' | 'down' | 'unknown';
export type DomainHealthStatus = 'HEALTHY' | 'RESTRICTED' | 'DEGRADED' | 'ERROR' | 'UNKNOWN';
export type DomainTransportStatus =
  | 'REACHABLE'
  | 'REACHABLE_REDIRECTED'
  | 'REACHABLE_BAD_REQUEST'
  | 'REACHABLE_AUTH_REQUIRED'
  | 'REACHABLE_RESTRICTED'
  | 'REACHABLE_NOT_FOUND'
  | 'REACHABLE_METHOD_NOT_ALLOWED'
  | 'REACHABLE_RATE_LIMITED'
  | 'REACHABLE_CLIENT_ERROR'
  | 'SERVER_ERROR'
  | 'DNS_FAILURE'
  | 'DNS_ERROR'
  | 'CONNECTION_FAILURE'
  | 'TIMEOUT'
  | 'TLS_ERROR'
  | 'UNKNOWN';

export type TransportAvailability = 'REACHABLE' | 'UNREACHABLE' | 'UNKNOWN';
export type HttpClassification =
  | 'SUCCESS'
  | 'REDIRECT'
  | 'CLIENT_ERROR'
  | 'RATE_LIMITED'
  | 'SERVER_ERROR'
  | 'NO_HTTP_RESPONSE';

export interface Domain {
  id: string;
  user_id: string | null;
  name: string;
  url: string;
  alert_email?: string | null;
  enabled: boolean;
  check_interval_seconds: number;
  last_status: DomainStatus | null;
  transport_availability?: TransportAvailability;
  http_classification?: HttpClassification;
  transport_status?: DomainTransportStatus;
  health_status?: DomainHealthStatus;
  first_monitored_at?: string | null;
  last_response_time_ms: number | null;
  last_status_code: number | null;
  last_checked_at: string | null;
  ssl_expires_at: string | null;
  is_parked: boolean | null;
  parked_reason: string | null;
  parked_checked_at: string | null;
  reputation_badge: 'CLEAN' | 'MALICIOUS' | 'SUSPICIOUS' | 'UNKNOWN' | null;
  consecutive_failures?: number;
  failure_threshold?: number;
  last_success_at?: string | null;
  last_failure_at?: string | null;
  downtime_started_at?: string | null;
  last_error?: string | null;
  network_status?: 'ONLINE' | 'OFFLINE' | 'UNKNOWN' | null;
  http_status_label?: 'UP' | 'REDIRECTED' | 'RESTRICTED' | 'DEGRADED' | 'RATE_LIMITED' | 'SERVER_ERROR' | 'DOWN' | 'SSL_ERROR' | 'UNKNOWN' | null;
  latest_screenshot_path?: string | null;
  latest_screenshot_at?: string | null;
  latest_screenshot_status?: string | null;
  latest_screenshot_event?: string | null;
  latest_screenshot_error?: string | null;
  outage_screenshot_path?: string | null;
  outage_screenshot_at?: string | null;
  outage_screenshot_status?: string | null;
  outage_screenshot_error?: string | null;
  outage_incident_ref?: string | null;
  recovery_screenshot_path?: string | null;
  recovery_screenshot_at?: string | null;
  recovery_screenshot_status?: string | null;
  recovery_screenshot_error?: string | null;
  recovery_incident_ref?: string | null;
  health_check_url?: string | null;
  custom_headers?: Record<string, string> | null;
  created_at: string;
}

export interface Check {
  id: string;
  domain_id: string;
  status: DomainStatus;
  network_status?: string | null;
  transport_availability?: TransportAvailability | null;
  http_classification?: HttpClassification | null;
  http_status_label?: string | null;
  transport_status?: DomainTransportStatus | null;
  health_status?: DomainHealthStatus | null;
  previous_status?: string | null;
  new_status?: string | null;
  initial_status_code?: number | null;
  status_code: number | null;
  response_time_ms: number | null;
  error: string | null;
  checked_at: string;
}

export interface DomainWithChecks extends Domain {
  checks: Check[];
}

export interface WhoisInfo {
  registrar: string | null;
  registration_date: string | null;
  expiry_date: string | null;
  updated_date: string | null;
  status: string[];
  name_servers: string[];
  registrant_country: string | null;
}

export interface DnsRecords {
  A: string[];
  AAAA: string[];
  MX: Array<{ priority: number; host: string }>;
  NS: string[];
  TXT: string[];
  CNAME: string | null;
  SOA: { mname: string; rname: string; serial: number; refresh: number; retry: number; expire: number; minimum: number } | null;
}

export interface NetworkWhois {
  ip: string | null;
  asn: string | null;
  organization: string | null;
  cidr: string | null;
  country: string | null;
  city: string | null;
  region: string | null;
  latitude: number | null;
  longitude: number | null;
  registry: string | null;
}

export interface ServiceScanResult {
  port: number;
  protocol: string;
  state: string;
  service: string;
}

export interface TraceHop {
  hop: number;
  host: string;
  ip: string;
  rtt: number | null;
}

export interface EngineFinding {
  engine: string;
  category: string;
  result: string;
}

export interface Reputation {
  reputation: number | null;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  total_engines: number;
  last_analysis_date: string | null;
  categories: string[];
  source?: string;
  status?: 'verified' | 'not_found' | 'unavailable' | 'error';
  http_status?: number | null;
  flagged_engines?: EngineFinding[];
  malware_indicators?: string[];
  phishing_indicators?: string[];
  error: string | null;
}

export interface IpReputation {
  ip: string | null;
  reputation: number | null;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  total_engines: number;
  as_owner: string | null;
  country: string | null;
  source: string | null;
  status: 'verified' | 'not_found' | 'unavailable' | 'error';
  last_analysis_date: string | null;
  error: string | null;
}

export interface ThreatSourceStatus {
  name: string;
  role: string;
  status: 'ok' | 'not_found' | 'unavailable' | 'error';
  detail: string | null;
  checked_at: string;
}

export interface ThreatIntelSummary {
  risk_classification: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | 'UNKNOWN';
  reputation_badge: ReputationBadge;
  ip_reputation: IpReputation;
  malware_associations: {
    status: 'none_detected' | 'detected' | 'unavailable';
    detected: boolean | null;
    indicators: string[];
  };
  phishing_indicators: {
    status: 'none_detected' | 'detected' | 'unavailable';
    detected: boolean | null;
    indicators: string[];
  };
  sources: ThreatSourceStatus[];
  last_updated: string;
}

export interface SitePreview {
  title: string | null;
  description: string | null;
  og_title: string | null;
  og_description: string | null;
  og_image: string | null;
  favicon: string | null;
  html_snippet: string | null;
  status_code: number | null;
  final_url?: string | null;
  screenshot_url?: string | null;
  inspected_at?: string | null;
  error?: string | null;
}

export interface DomainIntel {
  id: string;
  domain_id: string;
  domain_name: string;
  user_id: string | null;
  whois: WhoisInfo | null;
  dns_records: DnsRecords | null;
  network_whois: NetworkWhois | null;
  service_scan: ServiceScanResult[] | null;
  traceroute: TraceHop[] | null;
  reputation: Reputation | null;
  site_preview: SitePreview | null;
  parked_check: ParkedCheck | null;
  ssl_info?: SslIntel | null;
  threat_intel?: ThreatIntelSummary | null;
  reputation_badge?: ReputationBadge;
  cached?: boolean;
  error: string | null;
  updated_at: string;
}

export interface SslIntel {
  status: 'VALID' | 'EXPIRED' | 'INVALID' | 'UNAVAILABLE' | 'ERROR';
  found: boolean;
  source: 'apivoid' | 'crtsh' | 'virustotal';
  cert_type: string | null;
  issuer: { common_name: string | null; organization: string | null; country: string | null } | null;
  subject: { common_name: string | null; organization: string | null; country: string | null } | null;
  valid_from: string | null;
  valid_to: string | null;
  days_left: number | null;
  name_match: boolean | null;
  self_signed: boolean | null;
  expired: boolean | null;
  revoked: boolean | null;
  blacklisted: boolean | null;
  alternative_names: string[] | null;
  key_algorithm: string | null;
  key_size: number | null;
  signature_type: string | null;
  fingerprint_sha256: string | null;
  error: string | null;
  checked_at: string;
}

export type ReputationBadge = 'CLEAN' | 'MALICIOUS' | 'SUSPICIOUS' | 'UNKNOWN';

export type UserRole = 'admin' | 'customer';
export type MembershipStatus = 'FREE' | 'PAID' | 'EXPIRED';

export type EmailVerificationStatus = 'PENDING' | 'VERIFIED' | 'REVERIFICATION_REQUIRED';
export type OrgVerificationStatus = 'UNVERIFIED' | 'PENDING' | 'VERIFIED';

export interface Profile {
  id: string;
  email: string;
  full_name: string | null;
  alert_email?: string | null;
  email_alerts_enabled?: boolean;
  email_verified?: boolean;
  email_verified_at?: string | null;
  verification_status?: EmailVerificationStatus;
  org_domain?: string | null;
  org_domain_verified?: boolean;
  org_domain_verified_at?: string | null;
  org_verification_status?: OrgVerificationStatus;
  role: UserRole;
  membership_status: MembershipStatus;
  paid_until: string | null;
  verified_by_admin: boolean;
  verified_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface AdminAuditLog {
  id: string;
  admin_id: string | null;
  admin_email: string | null;
  action: string;
  target_user_id: string | null;
  target_email: string | null;
  details: Record<string, unknown> | null;
  created_at: string;
}

export type TicketStatus = 'OPEN' | 'IN PROGRESS' | 'RESOLVED' | 'CLOSED';
export type TicketPriority = 'low' | 'medium' | 'high' | 'urgent';

export interface SupportTicket {
  id: string;
  ticket_id: string;
  user_id: string;
  subject: string;
  category: string;
  priority: TicketPriority;
  description: string;
  attachment_url: string | null;
  status: TicketStatus;
  admin_response: string | null;
  created_at: string;
  updated_at: string;
}

export interface TicketMessage {
  id: string;
  ticket_id: string;
  user_id: string;
  is_admin: boolean;
  body: string;
  created_at: string;
}

export type EmailDeliveryStatus =
  | 'queued'
  | 'accepted'
  | 'delivered'
  | 'bounced'
  | 'failed'
  | 'retry_scheduled'
  | 'not_configured'
  | 'disabled'
  | 'pending';

export interface EmailAlert {
  id: string;
  user_id: string | null;
  domain_id: string | null;
  domain_name: string | null;
  incident_id?: string | null;
  incident_ref?: string | null;
  idempotency_key?: string | null;
  alert_type: string;
  previous_status: string | null;
  new_status: string | null;
  subject?: string | null;
  recipient?: string | null;
  sender_email?: string | null;
  provider?: string | null;
  provider_message_id?: string | null;
  provider_response?: Record<string, unknown> | null;
  http_status?: number | null;
  provider_event_at?: string | null;
  sent_ok: boolean;
  delivery_status?: EmailDeliveryStatus;
  retry_count?: number;
  last_attempt_at?: string | null;
  accepted_at?: string | null;
  delivered_at?: string | null;
  bounced_at?: string | null;
  failed_at?: string | null;
  next_retry_at?: string | null;
  permanent_failure?: boolean;
  error: string | null;
  created_at: string;
}

export interface MonitoringIncident {
  id: string;
  incident_ref: string;
  user_id: string;
  domain_id: string | null;
  domain_name: string;
  status: 'OPEN' | 'RESOLVED';
  previous_status?: string | null;
  new_status?: string | null;
  transition_type?: string | null;
  previous_http_status?: number | null;
  tcp_status?: string | null;
  transport_availability?: TransportAvailability | null;
  http_classification?: HttpClassification | null;
  application_health?: DomainHealthStatus | null;
  email_notification_status?: string | null;
  original_previous_status?: string | null;
  original_new_status?: string | null;
  original_transition_type?: string | null;
  correction_reason?: string | null;
  corrected_at?: string | null;
  review_status?: 'verified' | 'reclassified' | 'needs_review' | null;
  detected_at: string;
  last_success_at: string | null;
  recovered_at: string | null;
  duration_seconds: number | null;
  http_status: number | null;
  response_time_ms: number | null;
  dns_status: string | null;
  tls_status: string | null;
  failure_reason: string | null;
  recovery_http_status: number | null;
  recovery_response_time_ms: number | null;
  screenshot_path: string | null;
  screenshot_provider?: string | null;
  screenshot_requested_at?: string | null;
  screenshot_completed_at?: string | null;
  screenshot_status: 'pending' | 'retry_scheduled' | 'captured' | 'error_page_captured' | 'failed' | 'unavailable';
  screenshot_captured_at: string | null;
  screenshot_error: string | null;
  recovery_screenshot_path?: string | null;
  recovery_screenshot_provider?: string | null;
  recovery_screenshot_status?: 'pending' | 'retry_scheduled' | 'captured' | 'error_page_captured' | 'failed' | 'unavailable' | null;
  recovery_screenshot_captured_at?: string | null;
  recovery_screenshot_error?: string | null;
  last_good_screenshot_path: string | null;
  last_good_screenshot_at: string | null;
  downtime_email_sent: boolean;
  recovery_email_sent: boolean;
  created_at: string;
  updated_at: string;
}

export interface DomainStatusTransition {
  id: string;
  user_id: string;
  domain_id: string | null;
  domain_name: string;
  incident_id: string | null;
  incident_ref: string | null;
  previous_status: string;
  new_status: string;
  previous_http_status: number | null;
  new_http_status: number | null;
  transition_kind?: string | null;
  original_previous_status?: string | null;
  original_new_status?: string | null;
  correction_reason?: string | null;
  corrected_at?: string | null;
  review_status?: 'verified' | 'reclassified' | 'needs_review' | null;
  failure_reason: string | null;
  transitioned_at: string;
}

export interface ApiVoidProviderConfig {
  id: number;
  provider: string;
  env_var_name: string;
  is_configured: boolean;
  connection_status: 'connected' | 'failed' | 'untested' | 'missing';
  account_auth_status: 'valid' | 'invalid' | 'unknown' | 'missing';
  parked_api_status: 'available' | 'permission_denied' | 'insufficient_credits' | 'ip_restricted' | 'error' | 'unknown' | 'missing';
  plan_name: string | null;
  available_credits: number | null;
  credits_used: number | null;
  quota_summary: {
    raw?: string | null;
    available?: number | null;
    call_usage?: number | null;
    reset?: string | null;
    overage_allowed?: boolean | null;
    overage_limit?: number | null;
    account_info_status?: number | null;
    parked_domain_status?: number | null;
  } | null;
  last_tested_at: string | null;
  last_success_at: string | null;
  last_error: string | null;
  last_error_details: {
    test_host?: string | null;
    outbound_ip?: string | null;
    checked_at?: string | null;
    account_info?: Record<string, unknown> | null;
    parked_domain?: Record<string, unknown> | null;
  } | null;
  updated_at: string;
}

export interface ScreenshotProviderConfig {
  id: number;
  provider: string;
  env_var_name: string;
  fallback_provider: string;
  fallback_env_var: string;
  is_configured: boolean;
  last_test_status: 'valid' | 'invalid' | 'missing' | 'error' | null;
  last_tested_at: string | null;
  last_success_at: string | null;
  last_error: string | null;
  usage_summary: {
    total_incidents?: number;
    captured_count?: number;
    failed_count?: number;
    last_30d_captured?: number;
    provider_quota_remaining?: string | null;
    provider_quota_limit?: string | null;
    fallback_healthy?: boolean | null;
    fallback_error?: string | null;
  } | null;
  updated_at: string;
}

export interface IncidentEvent {
  id: string;
  user_id: string;
  domain_id: string | null;
  domain_name: string;
  incident_id: string | null;
  incident_ref: string | null;
  event_type: string;
  title: string;
  details: Record<string, unknown> | null;
  created_at: string;
}

export interface FounderProfile {
  id: number;
  full_name: string;
  title: string;
  bio: string;
  photo_url: string | null;
  skills: string[];
  focus_areas: string[];
  email: string | null;
  updated_at: string;
}

export type AbuseType = 'typosquatting' | 'keyword' | 'impersonation' | 'homoglyph';
export type RiskSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface BrandAbuseEvidence {
  edit_distance?: number | null;
  keyword?: string | null;
  page_title?: string | null;
  registrar?: string | null;
  registration_date?: string | null;
  content_snippet?: string | null;
  morningstar_referenced?: boolean;
  [key: string]: unknown;
}

export interface BrandAbuseAlert {
  id: string;
  domain_id: string;
  matched_domain: string;
  abuse_type: AbuseType;
  risk_severity: RiskSeverity;
  evidence: BrandAbuseEvidence | null;
  email_sent: boolean;
  email_error: string | null;
  detected_at: string;
}

export type CveRelevanceTier =
  | 'general_intelligence'
  | 'technology_associated'
  | 'verified_service'
  | 'confirmed_validation_required';

export interface CveFinding {
  id: string;
  domain_id: string;
  user_id?: string | null;
  cve_id: string;
  description: string | null;
  cvss_score: number | null;
  severity: string | null;
  cvss_version?: string | null;
  cvss_vector?: string | null;
  published_date: string | null;
  last_modified_date: string | null;
  source_identifier: string | null;
  data_source?: string | null;
  advisory_url?: string | null;
  reference_links: string[] | null;
  relevance_tier?: CveRelevanceTier | null;
  matched_indicator?: string | null;
  cisa_kev?: boolean;
  kev_due_date?: string | null;
  first_seen_at?: string | null;
  last_scanned_at?: string | null;
  scan_change_type?: 'new' | 'updated' | 'unchanged' | 'stored' | null;
  scanned_at: string;
}

export interface CveScanRun {
  id: string;
  user_id: string;
  domain_id: string;
  domain_name: string;
  status: 'running' | 'completed' | 'failed';
  sources_queried: Array<{ name: string; status: string; queries?: string[]; error?: string | null }> | null;
  detected_technologies: Array<{ name: string; version: string | null; query: string; source: string; tier: string }> | null;
  retrieved_count: number;
  new_count: number;
  updated_count: number;
  unchanged_count: number;
  error: string | null;
  started_at: string;
  finished_at: string | null;
  duration_ms: number | null;
}

export interface ParkedCheck {
  source: 'apivoid' | 'builtin';
  status?: 'verified' | 'cached' | 'fallback' | 'unavailable';
  cached?: boolean;
  cached_at?: string | null;
  fallback_used?: boolean;
  fallback_note?: string | null;
  is_parked: boolean | null;
  is_inactive: boolean | null;
  is_for_sale: boolean | null;
  a_records_found?: boolean | null;
  ns_records_found?: boolean | null;
  mx_records_found?: boolean | null;
  txt_records_found?: boolean | null;
  elapsed_ms?: number | null;
  dns: { A: string[]; NS: string[]; MX: string[]; TXT: string[] } | null;
  reason: string | null;
  error: string | null;
  diagnosis_code?: string | null;
  last_error_at?: string | null;
  checked_at: string;
}


export interface BrandKeyword {
  id: string;
  user_id?: string | null;
  keyword: string;
  active: boolean;
  created_at: string;
}

export interface BrandWatchWhois {
  registrar: string | null;
  registration_date: string | null;
  expiry_date: string | null;
  status: string[];
  name_servers: string[];
}

export interface BrandWatchDomain {
  id: string;
  user_id?: string | null;
  run_id?: string | null;
  domain: string;
  matched_keyword: string;
  discovered_via: string;
  classification: 'likely-legitimate' | 'suspicious' | 'unknown';
  abuse_type: string | null;
  risk_severity: 'low' | 'medium' | 'high' | 'critical';
  whois: BrandWatchWhois | null;
  evidence: {
    edit_distance?: number;
    certificate_issuer?: string | null;
    certificate_not_before?: string | null;
    certificate_not_after?: string | null;
    certificate_id?: string | null;
    certificate_common_name?: string | null;
    source?: string;
  } | null;
  certificate_id?: string | null;
  certificate_common_name?: string | null;
  certificate_not_after?: string | null;
  certificate_count?: number;
  investigation_status: 'new' | 'investigating' | 'whitelisted' | 'resolved';
  email_sent: boolean;
  email_error: string | null;
  first_seen: string;
  last_seen: string;
}

export interface EmailProviderConfig {
  id: number;
  provider: string;
  from_email: string | null;
  sender_domain: string | null;
  domain_verified: boolean;
  domain_status: string;
  webhook_configured: boolean;
  last_accepted_at: string | null;
  last_delivered_at: string | null;
  last_failed_at: string | null;
  last_error: string | null;
  domains_snapshot: Array<{ name: string; status: string; region?: string }> | null;
  updated_at: string;
}

export interface BrandWatchRun {
  id: string;
  user_id?: string | null;
  started_at: string;
  finished_at: string | null;
  keywords_scanned?: number;
  results_retrieved?: number;
  domains_scanned: number;
  new_findings: number;
  duration_ms?: number | null;
  api_errors?: Array<{ keyword: string; source: string; error: string }> | null;
  sources_used?: string[] | null;
  status: string;
  error: string | null;
}
