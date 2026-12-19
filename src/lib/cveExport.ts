import type { CveFinding, Domain } from '@/lib/supabase';

export interface CveExportRow {
  domain: string;
  cve_id: string;
  severity: string;
  cvss_score: number | null;
  relevance_tier: string;
  cisa_kev: string;
  matched_indicator: string;
  description: string;
  published_date: string;
  last_modified: string;
  data_source: string;
  advisory_url: string;
  references: string;
}

export function buildCveRows(findings: CveFinding[], domains: Domain[]): CveExportRow[] {
  const nameById = new Map(domains.map((d) => [d.id, d.name]));
  return findings.map((f) => ({
    domain: nameById.get(f.domain_id) ?? f.domain_id,
    cve_id: f.cve_id,
    severity: f.severity ?? 'UNKNOWN',
    cvss_score: f.cvss_score,
    relevance_tier: f.relevance_tier ?? 'general_intelligence',
    cisa_kev: f.cisa_kev ? 'Yes' : 'No',
    matched_indicator: f.matched_indicator ?? '',
    description: f.description ?? '',
    published_date: f.published_date ? f.published_date.slice(0, 10) : '',
    last_modified: f.last_modified_date ? f.last_modified_date.slice(0, 10) : '',
    data_source: f.data_source ?? f.source_identifier ?? 'NIST NVD API v2.0',
    advisory_url: f.advisory_url ?? `https://nvd.nist.gov/vuln/detail/${f.cve_id}`,
    references: (f.reference_links ?? []).join(' | '),
  }));
}

function csvEscape(value: string): string {
  if (/[",\n\r]/.test(value)) return `"${value.replace(/"/g, '""')}"`;
  return value;
}

export function rowsToCsv(rows: CveExportRow[]): string {
  const header = [
    'Domain', 'CVE ID', 'Severity', 'CVSS Score', 'Relevance Tier', 'CISA KEV',
    'Matched Indicator', 'Description', 'Published', 'Last Modified', 'Data Source', 'Advisory URL', 'References',
  ];
  const lines = [header.join(',')];
  for (const r of rows) {
    lines.push([
      r.domain, r.cve_id, r.severity,
      r.cvss_score === null ? '' : String(r.cvss_score),
      r.relevance_tier, r.cisa_kev, r.matched_indicator,
      r.description, r.published_date, r.last_modified, r.data_source, r.advisory_url, r.references,
    ].map(csvEscape).join(','));
  }
  return lines.join('\r\n');
}

export function downloadFile(content: BlobPart, filename: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

const XLSX_HEADERS = [
  'Domain', 'CVE ID', 'Severity', 'CVSS Score', 'Relevance Tier', 'CISA KEV',
  'Matched Indicator', 'Description', 'Published', 'Last Modified', 'Data Source', 'Advisory URL', 'References',
];

function stripInvalidXmlChars(value: string): string {
  let out = '';
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code === 0x09 || code === 0x0a || code === 0x0d || code >= 0x20) {
      out += value[i];
    }
  }
  return out;
}

export function rowsToXlsx(rows: CveExportRow[]): ArrayBuffer {
  // Minimal SpreadsheetML (XML) workbook — opens natively in Excel, Numbers, and Sheets
  const esc = (s: string) => stripInvalidXmlChars(s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');

  const cell = (v: string | number | null) => {
    if (v === null || v === '') return '<c/>';
    if (typeof v === 'number' && Number.isFinite(v)) {
      return `<c><v>${v}</v></c>`;
    }
    const str = String(v);
    if (str === '') return '<c/>';
    const inline = `<is><t xml:space="preserve">${esc(str)}</t></is>`;
    return `<c>${inline}</c>`;
  };

  const sheetRows: string[] = [];
  sheetRows.push(`<row>${XLSX_HEADERS.map((h) => cell(h)).join('')}</row>`);
  for (const r of rows) {
    sheetRows.push(
      `<row>${[
        r.domain, r.cve_id, r.severity, r.cvss_score, r.relevance_tier, r.cisa_kev, r.matched_indicator,
        r.description, r.published_date, r.last_modified, r.data_source, r.advisory_url, r.references,
      ].map((v) => cell(v as string | number | null)).join('')}</row>`
    );
  }

  const xml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet"
  xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">
 <Styles>
  <Style ss:ID="hdr"><Font ss:Bold="1"/></Style>
 </Styles>
 <Worksheet ss:Name="CVE Findings">
  <Table>
   <Row ss:StyleID="hdr">${XLSX_HEADERS.map((h) => cell(h)).join('')}</Row>
   ${sheetRows.slice(1).join('\n')}
  </Table>
 </Worksheet>
</Workbook>`;

  const xmlBytes = new TextEncoder().encode(xml);
  // Build a minimal ZIP wrapper so the file has a valid .xlsx container
  const files: Array<{ name: string; data: Uint8Array }> = [
    { name: '[Content_Types].xml', data: new TextEncoder().encode(
      `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
 <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
 <Default Extension="xml" ContentType="application/xml"/>
 <Override PartName="/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
 <Override PartName="/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>`) },
    { name: '_rels/.rels', data: new TextEncoder().encode(
      `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
 <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="workbook.xml"/>
</Relationships>`) },
    { name: 'workbook.xml', data: new TextEncoder().encode(
      `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
 <sheets><sheet name="CVE Findings" sheetId="1" r:id="rId1"/></sheets>
</workbook>`) },
    { name: '_rels/workbook.xml.rels', data: new TextEncoder().encode(
      `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
 <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="sheet1.xml"/>
</Relationships>`) },
    { name: 'sheet1.xml', data: xmlBytes },
  ];

  return zipFiles(files);
}

// Minimal ZIP builder (stored/no compression) for the xlsx container
function zipFiles(files: Array<{ name: string; data: Uint8Array }>): ArrayBuffer {
  const encoder = new TextEncoder();
  const chunks: Uint8Array[] = [];
  const central: Uint8Array[] = [];
  let offset = 0;

  const le16 = (v: number) => new Uint8Array([v & 0xff, (v >> 8) & 0xff]);
  const le32 = (v: number) => new Uint8Array([v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >>> 24) & 0xff]);

  const crcTable = (() => {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      t[n] = c >>> 0;
    }
    return t;
  })();

  const crc32 = (data: Uint8Array): number => {
    let c = 0xffffffff;
    for (let i = 0; i < data.length; i++) c = crcTable[(c ^ data[i]) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };

  for (const file of files) {
    const nameBytes = encoder.encode(file.name);
    const crc = crc32(file.data);

    const local = new Uint8Array(30 + nameBytes.length);
    local.set(le32(0x04034b50), 0);
    local.set(le16(20), 4); // version needed
    local.set(le16(0), 6); // flags
    local.set(le16(0), 8); // method: stored
    local.set(le16(0), 10); // mod time
    local.set(le16(0), 12); // mod date
    local.set(le32(crc), 14);
    local.set(le32(file.data.length), 18);
    local.set(le32(file.data.length), 22);
    local.set(le16(nameBytes.length), 26);
    local.set(le16(0), 28);
    local.set(nameBytes, 30);
    chunks.push(local, file.data);

    const cd = new Uint8Array(46 + nameBytes.length);
    cd.set(le32(0x02014b50), 0);
    cd.set(le16(20), 4);
    cd.set(le16(20), 6);
    cd.set(le16(0), 8);
    cd.set(le16(0), 10);
    cd.set(le16(0), 12);
    cd.set(le16(0), 14);
    cd.set(le32(crc), 16);
    cd.set(le32(file.data.length), 20);
    cd.set(le32(file.data.length), 24);
    cd.set(le16(nameBytes.length), 28);
    cd.set(le32(0), 38); // offset placeholder — set below
    cd.set(nameBytes, 46);
    // record local header offset
    const offBytes = le32(offset);
    cd[38] = offBytes[0]; cd[39] = offBytes[1]; cd[40] = offBytes[2]; cd[41] = offBytes[3];
    central.push(cd);

    offset += local.length + file.data.length;
  }

  const centralSize = central.reduce((s, c) => s + c.length, 0);
  const eocd = new Uint8Array(22);
  eocd.set(le32(0x06054b50), 0);
  eocd.set(le16(files.length), 8);
  eocd.set(le16(files.length), 10);
  eocd.set(le32(centralSize), 12);
  eocd.set(le32(offset), 16);

  const all = [...chunks, ...central, eocd];
  const total = all.reduce((s, c) => s + c.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of all) { out.set(c, pos); pos += c.length; }
  return out.buffer;
}
