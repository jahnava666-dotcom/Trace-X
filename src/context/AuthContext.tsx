import React, { createContext, useContext, useEffect, useState, useMemo, useCallback } from 'react';
import { apiClient, AuthUserPayload, ForgotPasswordResponse } from '../api/client';

export interface AuthUser {
  id: string;
  email: string;
  user_metadata?: {
    full_name?: string;
  };
}

export interface UserProfile {
  id: string;
  full_name: string | null;
  role: string;
  created_at?: string;
}

interface AuthContextType {
  user: AuthUser | null;
  session: { access_token: string } | null;
  profile: UserProfile | null;
  isLoading: boolean;
  isConfigured: boolean;
  signIn: (email: string, password: string) => Promise<{ error: Error | null }>;
  signUp: (email: string, password: string, fullName: string) => Promise<{ error: Error | null; user?: AuthUser | null }>;
  signOut: () => Promise<void>;
  resetPassword: (email: string) => Promise<{
    error: Error | null;
    status?: ForgotPasswordResponse['status'];
    message?: string;
    missingEnvVars?: string[];
  }>;
  updateProfileName: (fullName: string) => Promise<{ error: Error | null }>;
  refreshSession: () => Promise<void>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

function mapPayloadToAuthState(payload: AuthUserPayload) {
  const authUser: AuthUser = {
    id: payload.id,
    email: payload.email,
    user_metadata: {
      full_name: payload.fullName
    }
  };
  const userProfile: UserProfile = {
    id: payload.id,
    full_name: payload.fullName,
    role: payload.role || 'SOC Analyst Tier 2'
  };
  return { authUser, userProfile };
}

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [session, setSession] = useState<{ access_token: string } | null>(null);
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);

  const isConfigured = true;

  const refreshSession = useCallback(async () => {
    try {
      const token = typeof window !== 'undefined' ? sessionStorage.getItem('tracex_auth_token') : null;
      const res = await apiClient.getCurrentUser();
      if (res.authenticated && res.user) {
        const { authUser, userProfile } = mapPayloadToAuthState(res.user);
        setUser(authUser);
        setProfile(userProfile);
        setSession(token ? { access_token: token } : { access_token: 'httponly-cookie' });
      } else {
        if (typeof window !== 'undefined') {
          sessionStorage.removeItem('tracex_auth_token');
        }
        setUser(null);
        setProfile(null);
        setSession(null);
      }
    } catch {
      setUser(null);
      setProfile(null);
      setSession(null);
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshSession();
  }, [refreshSession]);

  const signIn = async (email: string, password: string) => {
    try {
      const res = await apiClient.login(email.trim(), password);
      if (!res.success || !res.user || !res.accessToken) {
        return { error: new Error(res.message || 'Invalid email or password.') };
      }

      sessionStorage.setItem('tracex_auth_token', res.accessToken);
      const { authUser, userProfile } = mapPayloadToAuthState(res.user);
      setUser(authUser);
      setProfile(userProfile);
      setSession({ access_token: res.accessToken });
      return { error: null };
    } catch (err: unknown) {
      return { error: err instanceof Error ? err : new Error(String(err)) };
    }
  };

  const signUp = async (email: string, password: string, fullName: string) => {
    try {
      const res = await apiClient.register(email.trim(), password, fullName.trim());
      if (!res.success || !res.user || !res.accessToken) {
        return { error: new Error(res.message || 'Account registration failed.'), user: null };
      }

      sessionStorage.setItem('tracex_auth_token', res.accessToken);
      const { authUser, userProfile } = mapPayloadToAuthState(res.user);
      setUser(authUser);
      setProfile(userProfile);
      setSession({ access_token: res.accessToken });
      return { error: null, user: authUser };
    } catch (err: unknown) {
      return { error: err instanceof Error ? err : new Error(String(err)), user: null };
    }
  };

  const signOut = async () => {
    await apiClient.logout();
    if (typeof window !== 'undefined') {
      sessionStorage.removeItem('tracex_auth_token');
    }
    setUser(null);
    setSession(null);
    setProfile(null);
  };

  const resetPassword = async (email: string) => {
    try {
      const res = await apiClient.forgotPassword(email.trim());
      if (res.status !== 'SUCCESS') {
        return {
          error: new Error(res.message),
          status: res.status,
          message: res.message,
          missingEnvVars: res.missingEnvVars
        };
      }
      return {
        error: null,
        status: res.status,
        message: res.message
      };
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        error: new Error(msg),
        status: 'ERROR' as const,
        message: msg
      };
    }
  };

  const updateProfileName = async (fullName: string) => {
    if (!user) return { error: new Error('User not authenticated') };

    try {
      const res = await apiClient.updateSettings({ fullName: fullName.trim() });
      if (!res.success) {
        return { error: new Error(res.message || 'Failed to update profile name.') };
      }
      setProfile((prev) => (prev ? { ...prev, full_name: fullName.trim() } : null));
      setUser((prev) =>
        prev
          ? {
              ...prev,
              user_metadata: { ...(prev.user_metadata || {}), full_name: fullName.trim() }
            }
          : null
      );
      return { error: null };
    } catch (err: unknown) {
      return { error: err instanceof Error ? err : new Error(String(err)) };
    }
  };

  const value = useMemo(
    () => ({
      user,
      session,
      profile,
      isLoading,
      isConfigured,
      signIn,
      signUp,
      signOut,
      resetPassword,
      updateProfileName,
      refreshSession
    }),
    [user, session, profile, isLoading, isConfigured, refreshSession]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

export const useAuth = (): AuthContextType => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
