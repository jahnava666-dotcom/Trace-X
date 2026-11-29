import React, { useState, useEffect } from 'react';
import {
  User,
  Bell,
  Palette,
  Sliders,
  Check,
  KeyRound,
  Loader2,
  AlertTriangle,
  ShieldCheck,
  Send,
  Info,
  Lock,
  Eye,
  EyeOff,
  X
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { useTheme } from '../../context/ThemeContext';
import { apiClient, SettingsProviders, DeliveryStatus } from '../../api/client';

export const SettingsView: React.FC = () => {
  const { user, profile, updateProfileName } = useAuth();
  const { theme, isDark, setTheme } = useTheme();
  const [name, setName] = useState(() => {
    return localStorage.getItem('tracex_analyst_name') || profile?.full_name || 'SOC Lead Analyst';
  });
  const [email, setEmail] = useState(user?.email || 'analyst@tracex-soc.internal');
  const [role, setRole] = useState(profile?.role || 'SOC Analyst Tier 2');

  const [emailAlerts, setEmailAlerts] = useState(() => {
    return localStorage.getItem('tracex_pref_email_alerts') !== 'false';
  });
  const [criticalAlerts, setCriticalAlerts] = useState(() => {
    return localStorage.getItem('tracex_pref_critical_alerts') !== 'false';
  });
  const [autoArchiveEvidence, setAutoArchiveEvidence] = useState(() => {
    return localStorage.getItem('tracex_pref_auto_archive') !== 'false';
  });

  const [providers, setProviders] = useState<SettingsProviders>({
    emailAlerts: 'NOT_CONFIGURED',
    criticalAlerts: 'NOT_CONFIGURED',
    passwordReset: 'NOT_CONFIGURED'
  });

  const [deliveryStatus, setDeliveryStatus] = useState<DeliveryStatus | null>(null);
  const [sendingTest, setSendingTest] = useState(false);
  const [testResult, setTestResult] = useState<{
    status: 'idle' | 'SUCCESS' | 'NOT_CONFIGURED' | 'DELIVERY_ERROR';
    message: string;
    recipient?: string;
  }>({ status: 'idle', message: '' });

  const [saved, setSaved] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  // In-App Password Change state
  const [showChangePassword, setShowChangePassword] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showCurrentPw, setShowCurrentPw] = useState(false);
  const [showNewPw, setShowNewPw] = useState(false);
  const [changingPw, setChangingPw] = useState(false);
  const [changePwState, setChangePwState] = useState<{
    status: 'idle' | 'success' | 'error';
    message: string;
  }>({ status: 'idle', message: '' });

  // Token-based password reset state (e.g. from email link ?resetToken=...)
  const [resetToken, setResetToken] = useState<string | null>(null);
  const [tokenNewPassword, setTokenNewPassword] = useState('');
  const [tokenConfirmPassword, setTokenConfirmPassword] = useState('');
  const [confirmingReset, setConfirmingReset] = useState(false);
  const [tokenResetState, setTokenResetState] = useState<{
    status: 'idle' | 'success' | 'error';
    message: string;
  }>({ status: 'idle', message: '' });

  // Password reset request state
  const [resettingPw, setResettingPw] = useState(false);
  const [pwResetState, setPwResetState] = useState<{
    status: 'idle' | 'success' | 'unconfigured' | 'error';
    message: string;
  }>({ status: 'idle', message: '' });

  // Check URL query parameters for resetToken
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const tok = params.get('resetToken');
    if (tok) {
      setResetToken(tok);
    }
  }, []);

  // 1. Fetch authenticated settings from backend
  useEffect(() => {
    let active = true;
    apiClient.getSettings().then((res) => {
      if (!active || !res) return;
      const s = res.settings;
      if (s.fullName) setName(s.fullName);
      if (s.email) setEmail(s.email);
      if (s.role) setRole(s.role);
      setEmailAlerts(s.emailAlerts);
      setCriticalAlerts(s.criticalAlerts);
      setAutoArchiveEvidence(s.autoArchiveEvidence);

      if (res.providers) {
        setProviders(res.providers);
      }
      if (res.deliveryStatus) {
        setDeliveryStatus(res.deliveryStatus);
      }
    });

    return () => {
      active = false;
    };
  }, []);

  // Update theme when darkMode toggle changes
  const handleToggleTheme = async (enableDark: boolean) => {
    await setTheme(enableDark ? 'dark' : 'light');
  };

  const passwordChecks = {
    length: newPassword.length >= 8,
    uppercase: /[A-Z]/.test(newPassword),
    lowercase: /[a-z]/.test(newPassword),
    number: /[0-9]/.test(newPassword),
    special: /[!@#$%^&*(),.?":{}|<>\-_=+[\]\\/`~]/.test(newPassword)
  };
  const isPasswordStrong = Object.values(passwordChecks).every(Boolean);

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!currentPassword) {
      setChangePwState({ status: 'error', message: 'Current password is required.' });
      return;
    }
    if (newPassword !== confirmPassword) {
      setChangePwState({ status: 'error', message: 'New password and confirmation do not match.' });
      return;
    }
    if (!isPasswordStrong) {
      setChangePwState({ status: 'error', message: 'New password does not meet enterprise security requirements.' });
      return;
    }
    if (newPassword === currentPassword) {
      setChangePwState({ status: 'error', message: 'New password cannot be identical to current password.' });
      return;
    }

    setChangingPw(true);
    setChangePwState({ status: 'idle', message: '' });

    try {
      const res = await apiClient.changePassword({
        currentPassword,
        newPassword,
        confirmPassword
      });
      if (res.success) {
        setChangePwState({ status: 'success', message: res.message || 'Password changed successfully.' });
        setCurrentPassword('');
        setNewPassword('');
        setConfirmPassword('');
        setTimeout(() => setShowChangePassword(false), 3000);
      } else {
        setChangePwState({ status: 'error', message: res.message || 'Failed to change password.' });
      }
    } catch (err) {
      setChangePwState({ status: 'error', message: err instanceof Error ? err.message : 'Error changing password.' });
    } finally {
      setChangingPw(false);
    }
  };

  const handleConfirmTokenReset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!resetToken) return;
    if (tokenNewPassword !== tokenConfirmPassword) {
      setTokenResetState({ status: 'error', message: 'Passwords do not match.' });
      return;
    }
    if (tokenNewPassword.length < 8) {
      setTokenResetState({ status: 'error', message: 'Password must be at least 8 characters long.' });
      return;
    }

    setConfirmingReset(true);
    setTokenResetState({ status: 'idle', message: '' });

    try {
      const res = await apiClient.confirmPasswordReset({
        token: resetToken,
        newPassword: tokenNewPassword,
        confirmPassword: tokenConfirmPassword
      });
      if (res.success) {
        setTokenResetState({ status: 'success', message: res.message || 'Password reset successfully!' });
        setTokenNewPassword('');
        setTokenConfirmPassword('');
        setTimeout(() => {
          setResetToken(null);
          const url = new URL(window.location.href);
          url.searchParams.delete('resetToken');
          window.history.replaceState({}, '', url.toString());
        }, 3000);
      } else {
        setTokenResetState({ status: 'error', message: res.message || 'Reset verification failed.' });
      }
    } catch (err) {
      setTokenResetState({ status: 'error', message: err instanceof Error ? err.message : 'Error completing password reset.' });
    } finally {
      setConfirmingReset(false);
    }
  };

  const handleSave = async () => {
    setSaving(true);
    setSaveError(null);

    const trimmedName = name.trim();
    if (trimmedName.length < 2 || trimmedName.length > 100) {
      setSaveError('Analyst full name must be between 2 and 100 characters.');
      setSaving(false);
      return;
    }
    if (/[<>]/.test(trimmedName)) {
      setSaveError('Analyst full name cannot contain HTML or script characters.');
      setSaving(false);
      return;
    }

    try {
      const res = await apiClient.updateSettings({
        fullName: trimmedName,
        emailAlerts,
        criticalAlerts,
        theme,
        autoArchiveEvidence
      });

      if (!res.success) {
        setSaveError(res.message || 'Failed to save settings.');
        setSaving(false);
        return;
      }

      if (user && profile && trimmedName !== profile.full_name) {
        try {
          await updateProfileName(trimmedName);
        } catch {
          // Non-blocking if Supabase auth is disconnected
        }
      }

      localStorage.setItem('tracex_analyst_name', trimmedName);
      localStorage.setItem('tracex_pref_email_alerts', String(emailAlerts));
      localStorage.setItem('tracex_pref_critical_alerts', String(criticalAlerts));
      localStorage.setItem('tracex_pref_theme', theme);
      localStorage.setItem('tracex_pref_dark_mode', String(isDark));
      localStorage.setItem('tracex_pref_auto_archive', String(autoArchiveEvidence));

      if (res.providers) {
        setProviders(res.providers);
      }
      if (res.deliveryStatus) {
        setDeliveryStatus(res.deliveryStatus);
      }

      setSaved(true);
      setTimeout(() => setSaved(false), 2500);
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : 'Network error saving preferences.');
    } finally {
      setSaving(false);
    }
  };

  const handleTriggerPasswordReset = async () => {
    if (!email) return;
    setResettingPw(true);
    setPwResetState({ status: 'idle', message: '' });

    try {
      const res = await apiClient.requestPasswordReset(email);
      if (res.status === 'SUCCESS') {
        setPwResetState({
          status: 'success',
          message: res.message || `Password reset instructions dispatched to ${res.email}.`
        });
      } else {
        setPwResetState({
          status: 'unconfigured',
          message: res.message || 'Password reset service is unconfigured in this environment. Contact your security administrator.'
        });
      }
    } catch (err) {
      setPwResetState({
        status: 'error',
        message: err instanceof Error ? err.message : 'Error requesting password reset.'
      });
    } finally {
      setResettingPw(false);
    }
  };

  const handleSendTestNotification = async () => {
    setSendingTest(true);
    setTestResult({ status: 'idle', message: '' });

    try {
      const res = await apiClient.sendTestNotification(email);
      setTestResult({
        status: res.status,
        message: res.message,
        recipient: res.recipient
      });

      // Refresh settings & delivery statuses from backend
      const latest = await apiClient.getSettings();
      if (latest) {
        if (latest.providers) setProviders(latest.providers);
        if (latest.deliveryStatus) setDeliveryStatus(latest.deliveryStatus);
      }
    } catch (err) {
      setTestResult({
        status: 'DELIVERY_ERROR',
        message: err instanceof Error ? err.message : 'Failed to dispatch test notification'
      });
    } finally {
      setSendingTest(false);
    }
  };

  const getNotificationBadge = (
    providerStatus: 'CONFIGURED' | 'NOT_CONFIGURED',
    enabled: boolean,
    delStatus?: string
  ) => {
    if (providerStatus === 'NOT_CONFIGURED') {
      return {
        label: 'NOT CONFIGURED',
        badgeClass: 'bg-amber-100 text-amber-800 border-amber-200 dark:bg-amber-950/40 dark:text-amber-300 dark:border-amber-800'
      };
    }
    if (delStatus === 'DELIVERY ERROR') {
      return {
        label: 'DELIVERY ERROR',
        badgeClass: 'bg-rose-100 text-rose-800 border-rose-200 dark:bg-rose-950/40 dark:text-rose-300 dark:border-rose-800'
      };
    }
    if (enabled) {
      return {
        label: 'ENABLED',
        badgeClass: 'bg-emerald-100 text-emerald-800 border-emerald-200 dark:bg-emerald-950/40 dark:text-emerald-300 dark:border-emerald-800'
      };
    }
    return {
      label: 'DISABLED',
      badgeClass: 'bg-slate-100 text-slate-600 border-slate-200 dark:bg-slate-800 dark:text-slate-400 dark:border-slate-700'
    };
  };

  return (
    <div className="max-w-3xl space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-extrabold text-slate-900 tracking-tight">Settings & Infrastructure</h1>
          <p className="text-xs sm:text-sm text-slate-500 mt-1">
            Configure analyst credentials, notification preferences, and forensic engine parameters.
          </p>
        </div>

        <button
          onClick={handleSave}
          disabled={saving}
          className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-blue-600 text-white text-xs font-semibold hover:bg-blue-700 shadow-sm transition-all cursor-pointer disabled:opacity-60 shrink-0"
        >
          {saving ? (
            <Loader2 className="w-3.5 h-3.5 animate-spin" />
          ) : saved ? (
            <Check className="w-3.5 h-3.5" />
          ) : null}
          <span>{saving ? 'Saving...' : saved ? 'Preferences Saved!' : 'Save Changes'}</span>
        </button>
      </div>

      {saveError && (
        <div className="rounded-xl border border-red-200 bg-red-50 p-3 text-xs text-red-700 animate-in fade-in flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0 text-red-600" />
          <span>Save Failed: {saveError}</span>
        </div>
      )}

      {/* Account Section */}
      <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm space-y-4">
        <div className="flex items-center justify-between border-b border-slate-100 pb-3">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <User className="w-4 h-4 text-blue-600" />
            <span>Analyst Profile</span>
          </div>

          <span className="text-[10px] font-mono bg-slate-100 text-slate-700 px-2 py-0.5 rounded uppercase font-semibold">
            Role: {role}
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
          <div>
            <label className="block text-slate-600 font-semibold mb-1">Analyst Full Name</label>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Jahnava Lead SOC Analyst"
              maxLength={100}
              className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-slate-900 focus:bg-white focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-100 transition-colors"
            />
          </div>
          <div>
            <label className="block text-slate-600 font-semibold mb-1">Corporate Email Address</label>
            <input
              type="email"
              disabled
              value={email}
              className="w-full rounded-xl border border-slate-200 bg-slate-100 px-3 py-2 text-slate-600 cursor-not-allowed font-mono text-[11px]"
            />
          </div>
        </div>

        {/* Token-Based Password Reset Modal/Banner (if resetToken in URL) */}
        {resetToken && (
          <div className="p-4 rounded-xl border border-blue-200 bg-blue-50/80 dark:bg-blue-950/30 dark:border-blue-800 space-y-3 animate-in fade-in">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                <span className="font-bold text-xs text-blue-900 dark:text-blue-200">
                  Password Reset Token Active
                </span>
              </div>
              <button
                type="button"
                onClick={() => setResetToken(null)}
                className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-300"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-[11px] text-blue-800 dark:text-blue-300">
              You accessed TRACE-X using a single-use password reset token. Set your new account password below:
            </p>
            <form onSubmit={handleConfirmTokenReset} className="space-y-2.5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
                <div>
                  <label className="block text-[11px] font-semibold text-slate-700 dark:text-slate-300 mb-1">
                    New Password
                  </label>
                  <input
                    type="password"
                    value={tokenNewPassword}
                    onChange={(e) => setTokenNewPassword(e.target.value)}
                    required
                    placeholder="Min 8 chars"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 dark:bg-slate-900 dark:border-slate-700 dark:text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-semibold text-slate-700 dark:text-slate-300 mb-1">
                    Confirm New Password
                  </label>
                  <input
                    type="password"
                    value={tokenConfirmPassword}
                    onChange={(e) => setTokenConfirmPassword(e.target.value)}
                    required
                    placeholder="Confirm password"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 dark:bg-slate-900 dark:border-slate-700 dark:text-white"
                  />
                </div>
              </div>

              {tokenResetState.status !== 'idle' && (
                <div
                  className={`p-2.5 rounded-lg text-xs flex items-center gap-2 ${
                    tokenResetState.status === 'success'
                      ? 'bg-emerald-100 text-emerald-800 border border-emerald-200'
                      : 'bg-rose-100 text-rose-800 border border-rose-200'
                  }`}
                >
                  {tokenResetState.status === 'success' ? (
                    <ShieldCheck className="w-4 h-4 shrink-0 text-emerald-600" />
                  ) : (
                    <AlertTriangle className="w-4 h-4 shrink-0 text-rose-600" />
                  )}
                  <span>{tokenResetState.message}</span>
                </div>
              )}

              <button
                type="submit"
                disabled={confirmingReset}
                className="px-3 py-1.5 rounded-lg bg-blue-600 text-white text-xs font-semibold hover:bg-blue-700 disabled:opacity-60 flex items-center gap-1.5 cursor-pointer"
              >
                {confirmingReset ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Check className="w-3.5 h-3.5" />}
                <span>{confirmingReset ? 'Updating Password...' : 'Save New Password'}</span>
              </button>
            </form>
          </div>
        )}

        <div className="pt-2 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 border-t border-slate-100 dark:border-slate-800">
          <div>
            <div className="font-semibold text-slate-800 dark:text-slate-200 text-xs">Security Credentials</div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400">Need to update your account password?</div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setShowChangePassword(!showChangePassword)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 bg-white text-xs font-semibold text-slate-700 hover:bg-slate-50 shadow-xs transition-all cursor-pointer dark:bg-slate-800 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-700"
            >
              <Lock className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
              <span>{showChangePassword ? 'Cancel' : 'Change Password'}</span>
            </button>

            <button
              type="button"
              onClick={handleTriggerPasswordReset}
              disabled={resettingPw}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 bg-white text-xs font-semibold text-slate-700 hover:bg-slate-50 shadow-xs transition-all cursor-pointer disabled:opacity-60 dark:bg-slate-800 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-700"
            >
              {resettingPw ? (
                <Loader2 className="w-3.5 h-3.5 text-blue-600 animate-spin" />
              ) : (
                <KeyRound className="w-3.5 h-3.5 text-slate-500 dark:text-slate-400" />
              )}
              <span>{resettingPw ? 'Requesting...' : 'Request Password Reset'}</span>
            </button>
          </div>
        </div>

        {/* In-App Change Password Form */}
        {showChangePassword && (
          <form
            onSubmit={handleChangePassword}
            className="p-4 rounded-xl border border-slate-200 bg-slate-50/70 dark:bg-slate-800/40 dark:border-slate-700 space-y-3 animate-in fade-in"
          >
            <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-700 pb-2">
              <span className="font-bold text-xs text-slate-800 dark:text-slate-200">Change Account Password</span>
              <button
                type="button"
                onClick={() => setShowChangePassword(false)}
                className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-300"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
              <div>
                <label className="block text-[11px] font-semibold text-slate-700 dark:text-slate-300 mb-1">
                  Current Password
                </label>
                <div className="relative">
                  <input
                    type={showCurrentPw ? 'text' : 'password'}
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                    required
                    placeholder="Enter current password"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 pr-8 text-xs text-slate-900 dark:bg-slate-900 dark:border-slate-700 dark:text-white"
                  />
                  <button
                    type="button"
                    onClick={() => setShowCurrentPw(!showCurrentPw)}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                  >
                    {showCurrentPw ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  </button>
                </div>
              </div>

              <div>
                <label className="block text-[11px] font-semibold text-slate-700 dark:text-slate-300 mb-1">
                  New Password
                </label>
                <div className="relative">
                  <input
                    type={showNewPw ? 'text' : 'password'}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    required
                    placeholder="Min 8 chars"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 pr-8 text-xs text-slate-900 dark:bg-slate-900 dark:border-slate-700 dark:text-white"
                  />
                  <button
                    type="button"
                    onClick={() => setShowNewPw(!showNewPw)}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                  >
                    {showNewPw ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  </button>
                </div>
              </div>

              <div>
                <label className="block text-[11px] font-semibold text-slate-700 dark:text-slate-300 mb-1">
                  Confirm New Password
                </label>
                <input
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  required
                  placeholder="Re-enter new password"
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 dark:bg-slate-900 dark:border-slate-700 dark:text-white"
                />
              </div>
            </div>

            {/* Password Policy Indicators */}
            {newPassword && (
              <div className="p-2.5 rounded-lg bg-white dark:bg-slate-900/60 border border-slate-200 dark:border-slate-700 grid grid-cols-2 sm:grid-cols-4 gap-2 text-[10px]">
                <div className={`flex items-center gap-1 ${passwordChecks.length ? 'text-emerald-600 font-semibold' : 'text-slate-400'}`}>
                  <Check className="w-3 h-3" /> 8+ Characters
                </div>
                <div className={`flex items-center gap-1 ${passwordChecks.uppercase && passwordChecks.lowercase ? 'text-emerald-600 font-semibold' : 'text-slate-400'}`}>
                  <Check className="w-3 h-3" /> Upper & Lowercase
                </div>
                <div className={`flex items-center gap-1 ${passwordChecks.number ? 'text-emerald-600 font-semibold' : 'text-slate-400'}`}>
                  <Check className="w-3 h-3" /> Number (0-9)
                </div>
                <div className={`flex items-center gap-1 ${passwordChecks.special ? 'text-emerald-600 font-semibold' : 'text-slate-400'}`}>
                  <Check className="w-3 h-3" /> Symbol (!@#$)
                </div>
              </div>
            )}

            {changePwState.status !== 'idle' && (
              <div
                className={`p-2.5 rounded-lg text-xs flex items-center gap-2 ${
                  changePwState.status === 'success'
                    ? 'bg-emerald-100 text-emerald-800 border border-emerald-200 dark:bg-emerald-950/40 dark:border-emerald-800 dark:text-emerald-300'
                    : 'bg-rose-100 text-rose-800 border border-rose-200 dark:bg-rose-950/40 dark:border-rose-800 dark:text-rose-300'
                }`}
              >
                {changePwState.status === 'success' ? (
                  <ShieldCheck className="w-4 h-4 shrink-0 text-emerald-600" />
                ) : (
                  <AlertTriangle className="w-4 h-4 shrink-0 text-rose-600" />
                )}
                <span>{changePwState.message}</span>
              </div>
            )}

            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setShowChangePassword(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-200 text-xs text-slate-600 hover:bg-slate-100 cursor-pointer dark:border-slate-700 dark:text-slate-300"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={changingPw || !isPasswordStrong}
                className="px-4 py-1.5 rounded-lg bg-blue-600 text-white text-xs font-semibold hover:bg-blue-700 disabled:opacity-50 cursor-pointer flex items-center gap-1.5"
              >
                {changingPw ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Lock className="w-3.5 h-3.5" />}
                <span>{changingPw ? 'Updating Password...' : 'Save New Password'}</span>
              </button>
            </div>
          </form>
        )}

        {pwResetState.status !== 'idle' && (
          <div
            className={`p-3 rounded-xl border text-xs flex items-start gap-2 animate-in fade-in ${
              pwResetState.status === 'success'
                ? 'bg-emerald-50 border-emerald-200 text-emerald-800 dark:bg-emerald-950/40 dark:border-emerald-800 dark:text-emerald-300'
                : pwResetState.status === 'unconfigured'
                ? 'bg-amber-50 border-amber-200 text-amber-800 dark:bg-amber-950/40 dark:border-amber-800 dark:text-amber-300'
                : 'bg-red-50 border-red-200 text-red-800 dark:bg-red-950/40 dark:border-red-800 dark:text-red-300'
            }`}
          >
            {pwResetState.status === 'success' ? (
              <ShieldCheck className="w-4 h-4 shrink-0 text-emerald-600 mt-0.5" />
            ) : (
              <AlertTriangle className="w-4 h-4 shrink-0 text-amber-600 mt-0.5" />
            )}
            <div>
              <div className="font-semibold">
                {pwResetState.status === 'success'
                  ? 'Password Reset Request Sent'
                  : pwResetState.status === 'unconfigured'
                  ? 'Notice: Delivery Provider Unconfigured'
                  : 'Password Reset Request Failed'}
              </div>
              <div className="text-[11px] mt-0.5">{pwResetState.message}</div>
            </div>
          </div>
        )}
      </div>

      {/* Notifications Section */}
      <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm space-y-4 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 pb-3 dark:border-slate-800">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
            <Bell className="w-4 h-4 text-amber-500" />
            <span>Notification Alerts</span>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleSendTestNotification}
              disabled={sendingTest}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg bg-blue-50 text-blue-700 border border-blue-200 hover:bg-blue-100 transition-colors cursor-pointer disabled:opacity-60 dark:bg-blue-950/40 dark:text-blue-300 dark:border-blue-800"
            >
              {sendingTest ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Send className="w-3.5 h-3.5" />
              )}
              <span>{sendingTest ? 'Dispatching...' : 'Send Test Notification'}</span>
            </button>

            {providers.emailAlerts === 'NOT_CONFIGURED' ? (
              <span className="text-[10px] font-mono font-bold bg-amber-100 text-amber-800 px-2 py-0.5 rounded border border-amber-200 dark:bg-amber-950/40 dark:text-amber-300 dark:border-amber-800">
                PROVIDER UNCONFIGURED
              </span>
            ) : (
              <span className="text-[10px] font-mono font-bold bg-emerald-100 text-emerald-800 px-2 py-0.5 rounded border border-emerald-200 dark:bg-emerald-950/40 dark:text-emerald-300 dark:border-emerald-800">
                SMTP CONFIGURED
              </span>
            )}
          </div>
        </div>

        {/* Provider Configuration Guidance Banner */}
        {providers.emailAlerts === 'NOT_CONFIGURED' ? (
          <div className="p-3.5 rounded-xl border border-amber-200 bg-amber-50/70 text-amber-900 text-xs dark:bg-amber-950/20 dark:border-amber-800/60 dark:text-amber-200 space-y-1.5">
            <div className="flex items-start gap-2">
              <Info className="w-4 h-4 text-amber-600 dark:text-amber-400 mt-0.5 shrink-0" />
              <div className="space-y-1">
                <div className="font-bold">Real Email Alerts Require SMTP Configuration</div>
                <div className="text-[11px] leading-relaxed">
                  Notification preferences are actively tracked, but physical email delivery requires SMTP server credentials.
                  Configure the following variables in <code className="font-mono bg-amber-100 px-1 py-0.5 rounded text-[10px] dark:bg-amber-900/40">backend/.env</code>:
                </div>
                <div className="font-mono text-[10px] text-amber-800 dark:text-amber-300 grid grid-cols-2 sm:grid-cols-3 gap-1 pt-1">
                  <span>• SMTP_HOST</span>
                  <span>• SMTP_PORT (587/465)</span>
                  <span>• SMTP_USERNAME</span>
                  <span>• SMTP_PASSWORD</span>
                  <span>• SMTP_FROM_EMAIL</span>
                  <span>• SMTP_USE_TLS (true)</span>
                </div>
                <div className="text-[10px] text-amber-700 dark:text-amber-400/80 pt-1">
                  * Credentials remain protected on the server and are never transmitted to the browser or logged.
                </div>
              </div>
            </div>
          </div>
        ) : (
          <div className="p-3 rounded-xl border border-emerald-200 bg-emerald-50/70 text-emerald-900 text-xs dark:bg-emerald-950/20 dark:border-emerald-800/60 dark:text-emerald-200 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
              <span className="font-semibold">SMTP Provider Connected & Ready</span>
              {providers.smtpHost && (
                <span className="font-mono text-[10px] bg-emerald-100 dark:bg-emerald-900/50 px-1.5 py-0.5 rounded text-emerald-800 dark:text-emerald-300">
                  {providers.smtpHost}:{providers.smtpPort} {providers.useTls ? '(TLS)' : ''}
                </span>
              )}
            </div>
          </div>
        )}

        {/* Test Notification Feedback Banner */}
        {testResult.status !== 'idle' && (
          <div
            className={`p-3 rounded-xl border text-xs flex items-start gap-2.5 animate-in fade-in ${
              testResult.status === 'SUCCESS'
                ? 'bg-emerald-50 border-emerald-200 text-emerald-900 dark:bg-emerald-950/30 dark:border-emerald-800 dark:text-emerald-300'
                : testResult.status === 'NOT_CONFIGURED'
                ? 'bg-amber-50 border-amber-200 text-amber-900 dark:bg-amber-950/30 dark:border-amber-800 dark:text-amber-300'
                : 'bg-rose-50 border-rose-200 text-rose-900 dark:bg-rose-950/30 dark:border-rose-800 dark:text-rose-300'
            }`}
          >
            {testResult.status === 'SUCCESS' ? (
              <ShieldCheck className="w-4 h-4 text-emerald-600 mt-0.5 shrink-0" />
            ) : testResult.status === 'NOT_CONFIGURED' ? (
              <Info className="w-4 h-4 text-amber-600 mt-0.5 shrink-0" />
            ) : (
              <AlertTriangle className="w-4 h-4 text-rose-600 mt-0.5 shrink-0" />
            )}
            <div className="space-y-0.5">
              <div className="font-bold">
                {testResult.status === 'SUCCESS'
                  ? 'SMTP Delivery Accepted'
                  : testResult.status === 'NOT_CONFIGURED'
                  ? 'Delivery Provider Unconfigured'
                  : 'SMTP Delivery Failure'}
              </div>
              <div className="text-[11px] leading-relaxed">{testResult.message}</div>
              {testResult.recipient && (
                <div className="text-[10px] font-mono text-slate-500 mt-1">Recipient: {testResult.recipient}</div>
              )}
            </div>
          </div>
        )}

        <div className="space-y-3 text-xs">
          {/* Email Alerts Item */}
          {(() => {
            const badge = getNotificationBadge(providers.emailAlerts, emailAlerts, deliveryStatus?.emailAlerts);
            return (
              <div className="flex items-center justify-between p-3.5 rounded-xl bg-slate-50 border border-slate-100 dark:bg-slate-800/50 dark:border-slate-800">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-slate-800 dark:text-slate-200">Email Alerts</span>
                    <span className={`text-[9px] font-mono font-bold px-2 py-0.5 rounded border ${badge.badgeClass}`}>
                      {badge.label}
                    </span>
                  </div>
                  <div className="text-slate-500 dark:text-slate-400 text-[11px]">
                    Receive digest notifications when new email files are triaged.
                  </div>
                  {deliveryStatus?.emailAlerts === 'DELIVERY ERROR' && deliveryStatus?.digestLastError && (
                    <div className="text-[10px] text-rose-600 font-mono mt-0.5">
                      Last error: {deliveryStatus.digestLastError}
                    </div>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => setEmailAlerts(!emailAlerts)}
                  className={`w-11 h-6 flex items-center rounded-full p-1 transition-colors cursor-pointer shrink-0 ${
                    emailAlerts ? 'bg-blue-600' : 'bg-slate-300 dark:bg-slate-700'
                  }`}
                >
                  <div
                    className={`bg-white w-4 h-4 rounded-full shadow-md transform transition-transform ${
                      emailAlerts ? 'translate-x-5' : 'translate-x-0'
                    }`}
                  />
                </button>
              </div>
            );
          })()}

          {/* Critical Threat Alerts Item */}
          {(() => {
            const badge = getNotificationBadge(providers.criticalAlerts, criticalAlerts, deliveryStatus?.criticalAlerts);
            return (
              <div className="flex items-center justify-between p-3.5 rounded-xl bg-slate-50 border border-slate-100 dark:bg-slate-800/50 dark:border-slate-800">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-slate-800 dark:text-slate-200">Critical Threat Alerts</span>
                    <span className={`text-[9px] font-mono font-bold px-2 py-0.5 rounded border ${badge.badgeClass}`}>
                      {badge.label}
                    </span>
                  </div>
                  <div className="text-slate-500 dark:text-slate-400 text-[11px]">
                    Immediately page on-duty SOC analyst when risk score exceeds 80/100.
                  </div>
                  {deliveryStatus?.criticalAlerts === 'DELIVERY ERROR' && deliveryStatus?.criticalLastError && (
                    <div className="text-[10px] text-rose-600 font-mono mt-0.5">
                      Last error: {deliveryStatus.criticalLastError}
                    </div>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => setCriticalAlerts(!criticalAlerts)}
                  className={`w-11 h-6 flex items-center rounded-full p-1 transition-colors cursor-pointer shrink-0 ${
                    criticalAlerts ? 'bg-blue-600' : 'bg-slate-300 dark:bg-slate-700'
                  }`}
                >
                  <div
                    className={`bg-white w-4 h-4 rounded-full shadow-md transform transition-transform ${
                      criticalAlerts ? 'translate-x-5' : 'translate-x-0'
                    }`}
                  />
                </button>
              </div>
            );
          })()}
        </div>
      </div>

      {/* Appearance Section */}
      <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm space-y-4 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center gap-2 text-sm font-bold text-slate-900 border-b border-slate-100 pb-3 dark:border-slate-800 dark:text-white">
          <Palette className="w-4 h-4 text-indigo-500" />
          <span>Appearance</span>
        </div>

        <div className="flex items-center justify-between p-3 rounded-xl bg-slate-50 border border-slate-100 text-xs dark:bg-slate-800/50 dark:border-slate-800">
          <div>
            <div className="font-semibold text-slate-800 dark:text-slate-200">Interface Theme</div>
            <div className="text-slate-500 dark:text-slate-400 text-[11px]">
              {isDark
                ? 'High-Contrast SOC Dark theme (Optimized for low-light forensics operations).'
                : 'High-Contrast SOC Light theme (Optimized for forensic triage clarity).'}
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className={`text-xs font-medium ${!isDark ? 'text-blue-600 font-bold' : 'text-slate-500'}`}>Light</span>
            <button
              type="button"
              onClick={() => handleToggleTheme(!isDark)}
              className={`w-11 h-6 flex items-center rounded-full p-1 transition-colors cursor-pointer ${
                isDark ? 'bg-indigo-600' : 'bg-slate-300 dark:bg-slate-700'
              }`}
            >
              <div
                className={`bg-white w-4 h-4 rounded-full shadow-md transform transition-transform ${
                  isDark ? 'translate-x-5' : 'translate-x-0'
                }`}
              />
            </button>
            <span className={`text-xs font-medium ${isDark ? 'text-indigo-400 font-bold' : 'text-slate-500'}`}>Dark</span>
          </div>
        </div>
      </div>

      {/* Forensic Engine Parameters */}
      <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm space-y-4 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center justify-between border-b border-slate-100 pb-3 dark:border-slate-800">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
            <Sliders className="w-4 h-4 text-emerald-500" />
            <span>Forensic Engine Parameters</span>
          </div>

          <span
            className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
              autoArchiveEvidence
                ? 'text-emerald-700 bg-emerald-50 border-emerald-200 font-semibold dark:bg-emerald-950/40 dark:text-emerald-300 dark:border-emerald-800'
                : 'text-slate-500 bg-slate-100 border-slate-200 dark:bg-slate-800 dark:text-slate-400 dark:border-slate-700'
            }`}
          >
            {autoArchiveEvidence ? 'Active (Private Evidence Vault)' : 'Disabled (Manual Ingestion Only)'}
          </span>
        </div>

        <div className="flex items-center justify-between p-3 rounded-xl bg-slate-50 border border-slate-100 text-xs dark:bg-slate-800/50 dark:border-slate-800">
          <div>
            <div className="font-semibold text-slate-800 dark:text-slate-200">Automatic Evidence & Hash Archiving</div>
            <div className="text-slate-500 dark:text-slate-400 text-[11px]">
              Automatically calculate SHA-256 and archive eligible evidence in the TRACE-X Evidence Vault.
            </div>
          </div>
          <button
            onClick={() => setAutoArchiveEvidence(!autoArchiveEvidence)}
            className={`w-11 h-6 flex items-center rounded-full p-1 transition-colors cursor-pointer ${
              autoArchiveEvidence ? 'bg-blue-600' : 'bg-slate-300 dark:bg-slate-700'
            }`}
          >
            <div
              className={`bg-white w-4 h-4 rounded-full shadow-md transform transition-transform ${
                autoArchiveEvidence ? 'translate-x-5' : 'translate-x-0'
              }`}
            />
          </button>
        </div>
      </div>
    </div>
  );
};
