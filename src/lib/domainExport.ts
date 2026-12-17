import ExcelJS from 'exceljs';
import type { BrandAbuseAlert, Domain, DomainIntel, EmailAlert, MonitoringIncident } from '@/lib/supabase';
import { isConfirmedOffline, isTransportReachable } from '@/lib/domainStatus';

export interface DomainExportData {
  domains: Domain[];
  intel: Map<string, DomainIntel | null>;
  incidents: MonitoringIncident[];
  emailAlerts: EmailAlert[];
  brandAlerts: BrandAbuseAlert[];
}

const value = (input: unknown): string | number | boolean | Date | null => {
  if (input === null || input === undefined || input === '') return null;
  if (typeof input === 'string' && !input.trim()) return null;
  return input as string | number | boolean | Date;
};

const jsonText = (input: unknown) => input == null ? null : JSON.stringify(input);
const duration = (seconds: number | null | undefined) => seconds == null ? null : `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;

function styleSheet(sheet: ExcelJS.Worksheet, widths: number[]) {
  sheet.views = [{ state: 'frozen', ySplit: 1 }];
  sheet.autoFilter = { from: { row: 1, column: 1 }, to: { row: 1, column: widths.length } };
  sheet.columns.forEach((column, index) => { column.width = widths[index] ?? 22; });
  const header = sheet.getRow(1);
  header.height = 30;
  header.eachCell((cell) => {
    cell.font = { bold: true, color: { argb: 'FFFFFFFF' } };
    cell.fill = { type: 'pattern', pattern: 'solid', fgColor: { argb: 'FF173B64' } };
    cell.alignment = { vertical: 'middle', wrapText: true };
  });
  sheet.eachRow((row, rowNumber) => {
    if (rowNumber > 1) row.eachCell((cell) => { cell.alignment = { vertical: 'top', wrapText: true }; });
  });
  sheet.eachRow((row, rowNumber) => {
    if (rowNumber === 1) return;
    row.eachCell((cell) => {
      const label = String(cell.value ?? '').toUpperCase();
      if (['ONLINE', 'REACHABLE', 'UP', 'HEALTHY', 'VALID', 'CLEAN', 'CAPTURED', 'RESOLVED', 'DELIVERED'].includes(label)) {
        cell.font = { color: { argb: 'FF16803C' } };
      } else if (['OFFLINE', 'DOWN', 'MALICIOUS', 'EXPIRED', 'FAILED', 'BOUNCED'].includes(label)) {
        cell.font = { color: { argb: 'FFB42318' } };
      } else if (['DEGRADED', 'SUSPICIOUS', 'WARNING', 'EXPIRING'].includes(label)) {
        cell.font = { color: { argb: 'FFB54708' } };
      }
    });
  });
}

export async function buildDomainMonitoringWorkbook(data: DomainExportData): Promise<ArrayBuffer> {
  const workbook = new ExcelJS.Workbook();
  workbook.creator = 'DomainPulses';
  workbook.created = new Date();
  const domainById = new Map(data.domains.map((domain) => [domain.id, domain]));
  const domainByName = new Map(data.domains.map((domain) => [domain.name.toLowerCase(), domain]));
  const intelFor = (domain: Domain) => data.intel.get(domain.id) ?? null;
  const incidentByDomain = new Map<string, MonitoringIncident[]>();
  data.incidents.forEach((incident) => {
    const key = incident.domain_id ?? domainByName.get(incident.domain_name.toLowerCase())?.id;
    if (!key || !domainById.has(key)) return;
    incidentByDomain.set(key, [...(incidentByDomain.get(key) ?? []), incident]);
  });

  const summary = workbook.addWorksheet('Summary');
  summary.addRow(['DomainPulses Domain Monitoring Report']);
  summary.addRow(['Generated', new Date()]);
  summary.addRow(['Total exported domains', data.domains.length]);
  summary.addRow(['Reachable domains', data.domains.filter(isTransportReachable).length]);
  summary.addRow(['Offline domains', data.domains.filter(isConfirmedOffline).length]);
  summary.addRow(['Unknown domains', data.domains.filter((domain) => !isTransportReachable(domain) && !isConfirmedOffline(domain)).length]);
  summary.addRow(['SSL active domains', data.domains.filter((domain) => intelFor(domain)?.ssl_info?.status === 'VALID').length]);
  summary.addRow(['SSL expiring domains (30 days)', data.domains.filter((domain) => {
    const days = intelFor(domain)?.ssl_info?.days_left;
    return typeof days === 'number' && days >= 0 && days <= 30;
  }).length]);
  summary.columns = [{ width: 38 }, { width: 30 }];
  summary.getRow(1).font = { bold: true, size: 16, color: { argb: 'FF173B64' } };
  summary.getRow(2).getCell(2).numFmt = 'yyyy-mm-dd hh:mm';

  const monitoring = workbook.addWorksheet('Domain Monitoring');
  monitoring.addRow(['Domain Name', 'Domain URL', 'Monitoring Status', 'Network Status', 'HTTP Status', 'HTTP Response Code', 'Response Time (ms)', 'Last Checked', 'SSL Status', 'SSL Issuer', 'SSL Issue Date', 'SSL Expiry Date', 'SSL Days Remaining', 'Registrar', 'Registration Date', 'Domain Expiry Date', 'Reputation Status', 'Reputation Score', 'Parked Domain Status', 'Domain Sale Status', 'Screenshot Status', 'Incident Status', 'Latest Incident ID', 'Downtime Duration', 'Date Added']);
  data.domains.forEach((domain) => {
    const intel = intelFor(domain);
    const ssl = intel?.ssl_info;
    const incidents = incidentByDomain.get(domain.id) ?? [];
    const latest = incidents[0];
    const rep = intel?.reputation as { score?: number; risk_score?: number } | null;
    monitoring.addRow([
      domain.name, domain.url, domain.enabled ? 'Monitoring' : 'Paused', domain.network_status ?? (isTransportReachable(domain) ? 'ONLINE' : isConfirmedOffline(domain) ? 'OFFLINE' : 'UNKNOWN'), domain.http_status_label ?? domain.last_status ?? 'UNKNOWN', value(domain.last_status_code), value(domain.last_response_time_ms), value(domain.last_checked_at),
      ssl?.status ?? (domain.ssl_expires_at ? 'Expiry known; inspection unavailable' : 'Unknown'), ssl?.issuer?.organization ?? ssl?.issuer?.common_name ?? null, value(ssl?.valid_from), value(ssl?.valid_to ?? domain.ssl_expires_at), value(ssl?.days_left), intel?.whois?.registrar ?? null, value(intel?.whois?.registration_date), value(intel?.whois?.expiry_date), domain.reputation_badge ?? intel?.reputation_badge ?? 'UNKNOWN', value(rep?.score ?? rep?.risk_score), domain.is_parked == null ? 'Unknown' : domain.is_parked ? 'Parked' : 'Not parked', /for sale|marketplace|dan\\.com|afternic|sedo|hugedomains|expireddomains|parked/i.test(domain.parked_reason ?? '') ? 'For sale / marketplace detected' : 'Unknown', domain.latest_screenshot_status ?? 'Unknown', latest?.status ?? 'No incident', latest?.incident_ref ?? latest?.id ?? null, duration(latest?.duration_seconds), value(domain.created_at),
    ]);
  });
  styleSheet(monitoring, [28, 34, 18, 18, 20, 18, 18, 23, 28, 30, 23, 23, 18, 28, 23, 23, 20, 18, 20, 30, 20, 18, 24, 22, 23]);
  monitoring.getColumn(8).numFmt = 'yyyy-mm-dd hh:mm:ss';
  [11, 12, 15, 16, 25].forEach((column) => { monitoring.getColumn(column).numFmt = 'yyyy-mm-dd hh:mm:ss'; });

  const history = workbook.addWorksheet('Incident History');
  history.addRow(['Domain Name', 'Incident ID', 'Previous Status', 'Current Status', 'Transition Type', 'Incident Started', 'Recovery Timestamp', 'Downtime Duration', 'HTTP Status', 'Failure Reason', 'Screenshot Status', 'Email Notification Status', 'Incident Resolution Status']);
  data.incidents.filter((incident) => !incident.domain_id || domainById.has(incident.domain_id)).forEach((incident) => {
    const notification = data.emailAlerts.find((alert) => alert.incident_id === incident.id || alert.incident_ref === incident.incident_ref);
    history.addRow([
      incident.domain_name, incident.incident_ref || incident.id, incident.previous_status ?? incident.original_previous_status ?? null, incident.new_status ?? incident.original_new_status ?? null, incident.transition_type ?? incident.original_transition_type ?? null, value(incident.detected_at), value(incident.recovered_at), duration(incident.duration_seconds), value(incident.http_status), incident.failure_reason, incident.screenshot_status, incident.email_notification_status ?? notification?.delivery_status ?? (incident.downtime_email_sent ? 'Sent' : 'Unknown'), incident.status,
    ]);
  });
  styleSheet(history, [28, 30, 20, 20, 24, 24, 24, 22, 16, 48, 22, 28, 26]);
  [6, 7].forEach((column) => { history.getColumn(column).numFmt = 'yyyy-mm-dd hh:mm:ss'; });

  const sslSheet = workbook.addWorksheet('SSL & Certificate Information');
  sslSheet.addRow(['Domain Name', 'SSL Status', 'Certificate Issuer', 'Certificate Subject', 'Hostname Verification', 'TLS Verification', 'Valid From', 'Expiry Date', 'Days Remaining', 'Last SSL Inspection', 'SSL Inspection Result']);
  data.domains.forEach((domain) => {
    const ssl = intelFor(domain)?.ssl_info;
    sslSheet.addRow([domain.name, ssl?.status ?? (domain.ssl_expires_at ? 'Expiry known; inspection unavailable' : 'Unknown'), ssl?.issuer?.organization ?? ssl?.issuer?.common_name ?? null, ssl?.subject?.common_name ?? ssl?.subject?.organization ?? null, ssl?.name_match == null ? 'Unknown' : ssl.name_match ? 'Verified' : 'Mismatch', ssl?.status ?? 'Unknown', value(ssl?.valid_from), value(ssl?.valid_to ?? domain.ssl_expires_at), value(ssl?.days_left), value(ssl?.checked_at), ssl?.error ?? (ssl?.status ?? 'No inspection data stored')]);
  });
  styleSheet(sslSheet, [28, 28, 30, 30, 24, 24, 23, 23, 18, 23, 44]);
  [7, 8, 10].forEach((column) => { sslSheet.getColumn(column).numFmt = 'yyyy-mm-dd hh:mm:ss'; });

  const intelligence = workbook.addWorksheet('Domain Intelligence');
  intelligence.addRow(['Domain Name', 'WHOIS Information', 'DNS Information', 'Registrar', 'Registration Date', 'Expiry Date', 'Reputation', 'Threat Intelligence', 'Brand Abuse Findings', 'Brand Watch Findings', 'Intelligence Last Updated']);
  data.domains.forEach((domain) => {
    const intel = intelFor(domain);
    const brand = data.brandAlerts.filter((alert) => alert.domain_id === domain.id);
    intelligence.addRow([domain.name, jsonText(intel?.whois), jsonText(intel?.dns_records), intel?.whois?.registrar ?? null, value(intel?.whois?.registration_date), value(intel?.whois?.expiry_date), jsonText(intel?.reputation ?? domain.reputation_badge), jsonText(intel?.threat_intel), jsonText(brand.map((alert) => ({ domain: alert.matched_domain, type: alert.abuse_type, severity: alert.risk_severity, detected_at: alert.detected_at, evidence: alert.evidence }))), null, value(intel?.updated_at)]);
  });
  styleSheet(intelligence, [28, 48, 48, 28, 23, 23, 42, 48, 55, 40, 23]);
  [5, 6, 11].forEach((column) => { intelligence.getColumn(column).numFmt = 'yyyy-mm-dd hh:mm:ss'; });

  return workbook.xlsx.writeBuffer() as Promise<ArrayBuffer>;
}

export function downloadDomainWorkbook(buffer: ArrayBuffer, filename: string) {
  const blob = new Blob([buffer], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

export function uniqueExportDomains(domains: Domain[]): Domain[] {
  return [...new Map(domains.map((domain) => [domain.id, domain])).values()];
}

export function filterDomainsForExport(domains: Domain[], selectedIds: Set<string>, visibleDomains: Domain[]): Domain[] {
  const unique = uniqueExportDomains(domains);
  const selected = unique.filter((domain) => selectedIds.has(domain.id));
  return selected.length > 0 ? selected : uniqueExportDomains(visibleDomains);
}
