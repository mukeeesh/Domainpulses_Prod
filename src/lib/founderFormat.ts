function normalizeForCompare(value: string): string {
  return value
    .replace(/\s+/g, ' ')
    .replace(/[|•·—–]+/g, '|')
    .trim()
    .toLowerCase();
}

/**
 * Splits a pipe-delimited founder title into clean role badges, removing
 * any segment that merely repeats the founder's full name.
 */
export function getFounderRoleTags(title: string | null | undefined, fullName?: string | null): string[] {
  if (!title) return [];
  const nameNorm = normalizeForCompare(fullName ?? '');
  const seen = new Set<string>();
  const tags: string[] = [];

  for (const part of title.split('|')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const partNorm = normalizeForCompare(trimmed);
    if (nameNorm && partNorm === nameNorm) continue;
    if (seen.has(partNorm)) continue;
    seen.add(partNorm);
    tags.push(trimmed);
  }

  return tags;
}

/**
 * Returns bio paragraphs with any duplicate leading line(s) matching the
 * founder's title or full name removed.
 */
export function getFounderBioParagraphs(
  bio: string | null | undefined,
  title?: string | null,
  fullName?: string | null,
): string[] {
  if (!bio) return [];
  const titleNorm = normalizeForCompare(title ?? '');
  const nameNorm = normalizeForCompare(fullName ?? '');
  const roleJoinedNorm = normalizeForCompare(getFounderRoleTags(title, fullName).join(' | '));

  const lines = bio.replace(/\r\n/g, '\n').split('\n');
  let startIdx = 0;

  while (startIdx < lines.length) {
    const raw = lines[startIdx].trim();
    if (!raw) {
      startIdx++;
      continue;
    }
    const lineNorm = normalizeForCompare(raw);
    const matchesTitle = titleNorm !== '' && lineNorm === titleNorm;
    const matchesName = nameNorm !== '' && lineNorm === nameNorm;
    const matchesRoles = roleJoinedNorm !== '' && lineNorm === roleJoinedNorm;
    if (matchesTitle || matchesName || matchesRoles) {
      startIdx++;
      continue;
    }
    break;
  }

  const cleaned = lines.slice(startIdx).join('\n').trim();
  if (!cleaned) return [];

  return cleaned
    .split(/\n{2,}/)
    .map((p) => p.trim())
    .filter(Boolean);
}
