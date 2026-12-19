import type { AdminUserMonitoringSummary } from '@/lib/adminMonitoringApi';
import { getMembershipBadgeLabel } from '@/lib/membership';
import { getEffectiveDomainLimit } from '@/lib/domainLimit';

export const ADMIN_TREE_EXPORT_HEADERS = [
  'Account ID',
  'Full Name',
  'Email',
  'Role',
  'Subscription',
  'Active Paid',
  'Domain Limit',
  'Email Verified',
  'Org Verified',
  'Org Domain',
  'Total Domains',
  'Online',
  'Offline',
  'Warning',
  'Pending',
  'Paused',
  'Open Incidents',
  'Total Incidents',
  'SSL Active',
  'SSL Expiring',
  'SSL Expired',
  'SSL Issues',
  'Last Checked At',
  'Created At',
] as const;

function sanitizeFormulaCell(value: string): string {
  // Neutralize spreadsheet formula injection (=, +, -, @) while keeping numbers numeric
  return /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
}

function csvEscape(value: string | number | null | undefined): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'number') return String(value);
  const safe = sanitizeFormulaCell(String(value));
  if (/[",\n\r]/.test(safe)) return `"${safe.replace(/"/g, '""')}"`;
  return safe;
}

function stripInvalidXmlChars(value: string): string {
  let out = '';
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (
      code === 0x09 ||
      code === 0x0a ||
      code === 0x0d ||
      code >= 0x20
    ) {
      out += value[i];
    }
  }
  return out;
}

function xmlEscape(value: string): string {
  return stripInvalidXmlChars(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function userToCells(u: AdminUserMonitoringSummary): Array<string | number> {
  return [
    u.id,
    u.full_name ?? '',
    u.email,
    u.role,
    getMembershipBadgeLabel(u),
    u.is_active_paid ? 'Yes' : 'No',
    getEffectiveDomainLimit(u),
    u.email_verified ? 'Yes' : 'No',
    u.org_domain_verified ? 'Yes' : 'No',
    u.org_domain ?? '',
    u.total_domains,
    u.online_domains,
    u.offline_domains,
    u.warning_domains,
    u.pending_domains,
    u.paused_domains,
    u.open_incidents_count,
    u.total_incidents_count,
    u.ssl_active_count,
    u.ssl_expiring_count,
    u.ssl_expired_count,
    u.ssl_missing_or_failed_count,
    u.last_checked_at ?? '',
    u.created_at ?? '',
  ];
}

export function adminTreeUsersToCsv(users: AdminUserMonitoringSummary[]): string {
  const lines = [ADMIN_TREE_EXPORT_HEADERS.map(csvEscape).join(',')];
  for (const u of users) {
    lines.push(userToCells(u).map(csvEscape).join(','));
  }
  return lines.join('\r\n');
}

export function adminTreeUsersToXlsx(users: AdminUserMonitoringSummary[]): ArrayBuffer {
  const renderCell = (val: string | number) => {
    if (typeof val === 'number' && Number.isFinite(val)) {
      return `<c><v>${val}</v></c>`;
    }
    const str = String(val);
    if (!str) return '<c/>';
    const safe = sanitizeFormulaCell(str);
    return `<c><is><t xml:space="preserve">${xmlEscape(safe)}</t></is></c>`;
  };

  const headerRow = `<Row ss:StyleID="hdr">${ADMIN_TREE_EXPORT_HEADERS.map((h) => renderCell(h)).join('')}</Row>`;
  const bodyRows = users
    .map((u) => `<Row>${userToCells(u).map(renderCell).join('')}</Row>`)
    .join('\n');

  const xml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet"
  xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">
 <Styles>
  <Style ss:ID="hdr"><Font ss:Bold="1"/></Style>
 </Styles>
 <Worksheet ss:Name="Users Monitoring Tree">
  <Table>
   ${headerRow}
   ${bodyRows}
  </Table>
 </Worksheet>
</Workbook>`;

  return new TextEncoder().encode(xml).buffer;
}
