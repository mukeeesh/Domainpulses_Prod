import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import type { Session, User } from '@supabase/supabase-js';
import { clearAllAuthStorage, supabase } from '@/lib/supabase';
import type { Profile } from '@/lib/supabase';

type Theme = 'dark' | 'light';

export type TimeZoneId = 'UTC' | 'CST' | 'CDT' | 'IST' | 'EST' | 'PST' | 'PDT' | 'GMT' | 'CET' | 'JST' | 'AEST';

export interface TimeZoneOption {
  id: TimeZoneId;
  label: string;
  iana: string;
  offset: string;
}

export const TIME_ZONES: TimeZoneOption[] = [
  { id: 'UTC', label: 'UTC', iana: 'UTC', offset: '+00:00' },
  { id: 'CST', label: 'CST (Central Standard)', iana: 'America/Chicago', offset: '-06:00' },
  { id: 'CDT', label: 'CDT (Central Daylight)', iana: 'America/Chicago', offset: '-05:00' },
  { id: 'IST', label: 'IST (India Standard)', iana: 'Asia/Kolkata', offset: '+05:30' },
  { id: 'EST', label: 'EST (Eastern Standard)', iana: 'America/New_York', offset: '-05:00' },
  { id: 'PST', label: 'PST (Pacific Standard)', iana: 'America/Los_Angeles', offset: '-08:00' },
  { id: 'PDT', label: 'PDT (Pacific Daylight)', iana: 'America/Los_Angeles', offset: '-07:00' },
  { id: 'GMT', label: 'GMT (London)', iana: 'Europe/London', offset: '+00:00' },
  { id: 'CET', label: 'CET (Central European)', iana: 'Europe/Paris', offset: '+01:00' },
  { id: 'JST', label: 'JST (Japan)', iana: 'Asia/Tokyo', offset: '+09:00' },
  { id: 'AEST', label: 'AEST (Australian East)', iana: 'Australia/Sydney', offset: '+10:00' },
];

interface AppContextValue {
  theme: Theme;
  toggleTheme: () => void;
  setTheme: (t: Theme) => void;
  timeZone: TimeZoneOption;
  setTimeZoneId: (id: TimeZoneId) => void;
  session: Session | null;
  user: User | null;
  profile: Profile | null;
  profileLoading: boolean;
  authLoading: boolean;
  isAdmin: boolean;
  refreshProfile: () => Promise<void>;
  signOut: () => Promise<void>;
}

const AppContext = createContext<AppContextValue | undefined>(undefined);

export function AppProvider({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useState<Theme>(() => {
    if (typeof window !== 'undefined') {
      const stored = localStorage.getItem('theme') as Theme | null;
      if (stored) return stored;
    }
    return 'dark';
  });

  const [timeZoneId, setTimeZoneIdState] = useState<TimeZoneId>(() => {
    if (typeof window !== 'undefined') {
      const stored = localStorage.getItem('timezone') as TimeZoneId | null;
      if (stored && TIME_ZONES.some((tz) => tz.id === stored)) return stored;
    }
    return 'IST';
  });

  const [session, setSession] = useState<Session | null>(null);
  const [profile, setProfile] = useState<Profile | null>(null);
  const [profileLoading, setProfileLoading] = useState(false);
  const [authLoading, setAuthLoading] = useState(true);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    localStorage.setItem('theme', theme);
  }, [theme]);

  useEffect(() => {
    localStorage.setItem('timezone', timeZoneId);
  }, [timeZoneId]);

  const loadProfile = async (userId: string | null) => {
    if (!userId) {
      setProfile(null);
      setProfileLoading(false);
      return;
    }
    setProfileLoading(true);
    try {
      const { data } = await supabase
        .from('profiles')
        .select('*')
        .eq('id', userId)
        .maybeSingle();
      setProfile((data as Profile | null) ?? null);
    } finally {
      setProfileLoading(false);
    }
  };

  useEffect(() => {
    let mounted = true;

    supabase.auth
      .getSession()
      .then(async ({ data, error }) => {
        if (!mounted) return;
        if (error) {
          const code = (error as { code?: string }).code;
          const isStaleRefresh =
            error.name !== 'AuthRetryableFetchError' &&
            (code === 'refresh_token_not_found' ||
              code === 'invalid_refresh_token' ||
              /invalid refresh token|refresh token not found/i.test(error.message));
          if (isStaleRefresh) {
            clearAllAuthStorage();
          }
          setSession(null);
          setProfile(null);
          setProfileLoading(false);
          setAuthLoading(false);
          return;
        }
        setSession(data.session);
        await loadProfile(data.session?.user?.id ?? null);
        setAuthLoading(false);
      })
      .catch(() => {
        if (!mounted) return;
        setSession(null);
        setProfile(null);
        setProfileLoading(false);
        setAuthLoading(false);
      });

    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((event, nextSession) => {
      // async work must run inside an IIFE to avoid onAuthStateChange deadlock
      (async () => {
        if (!mounted) return;
        setSession(nextSession);
        if (event === 'SIGNED_OUT') {
          setProfile(null);
        } else {
          await loadProfile(nextSession?.user?.id ?? null);
        }
        setAuthLoading(false);
      })();
    });

    return () => {
      mounted = false;
      subscription.unsubscribe();
    };
  }, []);

  const refreshProfile = async () => {
    await loadProfile(session?.user?.id ?? null);
  };

  const signOut = async () => {
    try {
      await supabase.auth.signOut();
    } finally {
      clearAllAuthStorage();
      setSession(null);
      setProfile(null);
    }
  };

  const toggleTheme = () => setTheme((t) => (t === 'dark' ? 'light' : 'dark'));
  const setTimeZoneId = (id: TimeZoneId) => setTimeZoneIdState(id);

  const timeZone =
    TIME_ZONES.find((tz) => tz.id === timeZoneId) ??
    TIME_ZONES.find((tz) => tz.id === 'IST') ??
    TIME_ZONES[0];

  return (
    <AppContext.Provider
      value={{
        theme,
        toggleTheme,
        setTheme,
        timeZone,
        setTimeZoneId,
        session,
        user: session?.user ?? null,
        profile,
        profileLoading,
        authLoading,
        isAdmin: profile?.role === 'admin' && profile?.email_verified === true,
        refreshProfile,
        signOut,
      }}
    >
      {children}
    </AppContext.Provider>
  );
}

export function useApp() {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error('useApp must be used within AppProvider');
  return ctx;
}
