import React, { createContext, useContext, useEffect, useState, useCallback, useMemo } from 'react';
import { useAuth } from './AuthContext';
import { apiClient } from '../api/client';

export type Theme = 'light' | 'dark';

interface ThemeContextType {
  theme: Theme;
  isDark: boolean;
  setTheme: (theme: Theme) => Promise<void>;
  toggleTheme: () => Promise<void>;
  isLoadingTheme: boolean;
}

const ThemeContext = createContext<ThemeContextType | undefined>(undefined);

const THEME_STORAGE_KEY = 'tracex_pref_theme';
const DARK_MODE_STORAGE_KEY = 'tracex_pref_dark_mode';

/**
 * Read the immediately available local theme to prevent white flash during initial rendering.
 */
function getInitialTheme(): Theme {
  if (typeof window === 'undefined') return 'light';

  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'dark' || saved === 'light') {
      return saved;
    }
    const oldFlag = localStorage.getItem(DARK_MODE_STORAGE_KEY);
    if (oldFlag === 'true') {
      return 'dark';
    }
    if (document.documentElement.classList.contains('dark')) {
      return 'dark';
    }
  } catch (err) {
    console.warn('[TRACE-X Theme] Error reading initial localStorage theme:', err);
  }
  return 'light';
}

/**
 * Apply theme to documentElement classList synchronously.
 */
function applyThemeToDOM(theme: Theme) {
  if (typeof document === 'undefined') return;
  const isDark = theme === 'dark';
  if (isDark) {
    document.documentElement.classList.add('dark');
  } else {
    document.documentElement.classList.remove('dark');
  }
}

export const ThemeProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user } = useAuth();
  const [theme, setThemeState] = useState<Theme>(getInitialTheme);
  const [isLoadingTheme, setIsLoadingTheme] = useState<boolean>(true);

  // Synchronously ensure DOM matches initial state on component load
  useEffect(() => {
    applyThemeToDOM(theme);
  }, []);

  // Compute per-user storage key when logged in
  const userStorageKey = useMemo(() => {
    return user?.id ? `${THEME_STORAGE_KEY}_${user.id}` : THEME_STORAGE_KEY;
  }, [user?.id]);

  // Hydrate theme from user-specific local storage or backend settings on login
  useEffect(() => {
    let active = true;

    const hydrateUserTheme = async () => {
      // 1. Check user-specific local preference
      try {
        const userSaved = user?.id ? localStorage.getItem(userStorageKey) : null;
        if (userSaved === 'dark' || userSaved === 'light') {
          if (active) {
            setThemeState(userSaved as Theme);
            applyThemeToDOM(userSaved as Theme);
          }
        }
      } catch (err) {
        console.warn('[TRACE-X Theme] Error reading user storage key:', err);
      }

      // 2. Fetch authenticated user settings from backend
      try {
        const res = await apiClient.getSettings();
        if (!active || !res || !res.settings) return;

        const backendTheme = res.settings.theme;
        if (backendTheme === 'dark' || backendTheme === 'light') {
          // Precedence rule:
          // If the user already has an active explicit preference locally, keep it and sync backend!
          // Only adopt backend if local was untouched or user explicitly switched accounts.
          const currentLocal = localStorage.getItem(userStorageKey) || localStorage.getItem(THEME_STORAGE_KEY);
          if (!currentLocal) {
            setThemeState(backendTheme);
            applyThemeToDOM(backendTheme);
            localStorage.setItem(THEME_STORAGE_KEY, backendTheme);
            localStorage.setItem(DARK_MODE_STORAGE_KEY, String(backendTheme === 'dark'));
            if (user?.id) {
              localStorage.setItem(userStorageKey, backendTheme);
            }
          } else if (currentLocal !== backendTheme) {
            // Local preference exists and differs from backend default: sync local preference up to backend
            apiClient.updateSettings({ theme: currentLocal as Theme }).catch((e) => {
              console.warn('[TRACE-X Theme] Background sync to backend failed:', e);
            });
          }
        }
      } catch (err) {
        console.warn('[TRACE-X Theme] Non-fatal error hydrating settings:', err);
      } finally {
        if (active) {
          setIsLoadingTheme(false);
        }
      }
    };

    hydrateUserTheme();

    return () => {
      active = false;
    };
  }, [user?.id, userStorageKey]);

  /**
   * Authoritative theme setter.
   * Updates state, updates DOM root, updates localStorage, and synchronizes with backend.
   */
  const setTheme = useCallback(
    async (newTheme: Theme) => {
      setThemeState(newTheme);
      applyThemeToDOM(newTheme);

      try {
        localStorage.setItem(THEME_STORAGE_KEY, newTheme);
        localStorage.setItem(DARK_MODE_STORAGE_KEY, String(newTheme === 'dark'));
        if (user?.id) {
          localStorage.setItem(userStorageKey, newTheme);
        }
      } catch (err) {
        console.warn('[TRACE-X Theme] Error saving theme to localStorage:', err);
      }

      // Synchronize with backend API in non-blocking fashion
      try {
        await apiClient.updateSettings({ theme: newTheme });
      } catch (err) {
        console.warn('[TRACE-X Theme] Non-blocking backend theme update error:', err);
      }
    },
    [user?.id, userStorageKey]
  );

  /**
   * Toggle between 'light' and 'dark'
   */
  const toggleTheme = useCallback(async () => {
    const nextTheme: Theme = theme === 'dark' ? 'light' : 'dark';
    await setTheme(nextTheme);
  }, [theme, setTheme]);

  const value = useMemo(
    () => ({
      theme,
      isDark: theme === 'dark',
      setTheme,
      toggleTheme,
      isLoadingTheme
    }),
    [theme, setTheme, toggleTheme, isLoadingTheme]
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
};

export const useTheme = (): ThemeContextType => {
  const context = useContext(ThemeContext);
  if (!context) {
    throw new Error('useTheme must be used within a ThemeProvider');
  }
  return context;
};
