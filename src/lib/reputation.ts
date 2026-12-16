import type { DomainIntel, Reputation, ReputationBadge as BadgeValue } from '@/lib/supabase';

export type ReputationDisplayState = BadgeValue | 'SCANNING';

/**
 * Derive the effective reputation state from live/cached intelligence first,
 * falling back to the domain column only when intelligence is not loaded yet.
 * Never marks a domain CLEAN when verification failed or produced 0 engine results.
 */
export function deriveReputationBadge(
  intel: DomainIntel | null | undefined,
  domainBadge: BadgeValue | null | undefined,
  isScanning = false,
): ReputationDisplayState {
  if (isScanning) return 'SCANNING';

  const rep = intel?.reputation;
  if (rep) {
    if (rep.error !== null || rep.total_engines <= 0) {
      return 'UNKNOWN';
    }
    if (rep.malicious >= 3) return 'MALICIOUS';
    if (rep.malicious >= 1 || rep.suspicious >= 2) return 'SUSPICIOUS';
    if (rep.harmless + rep.undetected > 0) return 'CLEAN';
    return 'UNKNOWN';
  }

  if (intel && !rep) return 'UNKNOWN';
  return domainBadge ?? 'UNKNOWN';
}

export function deriveThreatIndicators(
  rep: Reputation | null | undefined,
  threat?: DomainIntel['threat_intel'] | null,
): {
  malware: string[];
  phishing: string[];
  malwareSummary: string;
  phishingSummary: string;
} {
  if (!rep || rep.error !== null || rep.total_engines <= 0) {
    return {
      malware: [],
      phishing: [],
      malwareSummary: 'Unavailable — reputation scan unverified',
      phishingSummary: 'Unavailable — reputation scan unverified',
    };
  }

  const malwareSet = new Set<string>([
    ...(threat?.malware_associations?.indicators ?? []),
    ...(rep.malware_indicators ?? []),
  ]);
  const phishingSet = new Set<string>([
    ...(threat?.phishing_indicators?.indicators ?? []),
    ...(rep.phishing_indicators ?? []),
  ]);

  for (const f of rep.flagged_engines ?? []) {
    const txt = `${f.result} ${f.category}`.toLowerCase();
    if (/phish|fraud|decept|credential|scam|social/.test(txt)) {
      phishingSet.add(`${f.engine}: ${f.result}`);
    } else if (/malware|trojan|ransom|botnet|c2|exploit|virus|malicious/.test(txt)) {
      malwareSet.add(`${f.engine}: ${f.result}`);
    }
  }

  for (const cat of rep.categories ?? []) {
    const lower = cat.toLowerCase();
    if (/phish|fraud/.test(lower)) phishingSet.add(`Category: ${cat}`);
    if (/malware|botnet|ransom/.test(lower)) malwareSet.add(`Category: ${cat}`);
  }

  const malware = [...malwareSet];
  const phishing = [...phishingSet];

  const malwareSummary = malware.length > 0
    ? `${malware.length} indicator(s) flagged`
    : rep.malicious > 0
    ? `Flagged malicious by ${rep.malicious} engine(s) (see categories/engines)`
    : `None detected across ${rep.total_engines} engines`;

  const phishingSummary = phishing.length > 0
    ? `${phishing.length} indicator(s) flagged`
    : rep.malicious > 0
    ? `No phishing-specific category; ${rep.malicious} malicious flag(s) reported`
    : `None detected across ${rep.total_engines} engines`;

  return { malware, phishing, malwareSummary, phishingSummary };
}
