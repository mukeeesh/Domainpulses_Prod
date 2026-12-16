export interface SupabaseConfig {
  url: string;
  anonKey: string;
}

export function getSupabaseConfig(): SupabaseConfig | null {
  const url = import.meta.env.VITE_SUPABASE_URL;
  const anonKey = import.meta.env.VITE_SUPABASE_ANON_KEY;

  if (typeof url !== 'string' || typeof anonKey !== 'string') return null;

  const normalizedUrl = url.trim();
  const normalizedKey = anonKey.trim();
  if (!normalizedUrl || !normalizedKey) return null;

  try {
    const parsedUrl = new URL(normalizedUrl);
    if (parsedUrl.protocol !== 'https:' && parsedUrl.hostname !== 'localhost') return null;
  } catch {
    return null;
  }

  return { url: normalizedUrl, anonKey: normalizedKey };
}
