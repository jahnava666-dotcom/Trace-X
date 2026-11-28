import React, { useState, useEffect } from 'react';
import { User, Bell, Palette, Sliders, Check, KeyRound, Loader2, AlertTriangle, ShieldCheck, Send, Info } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { apiClient, SettingsProviders, DeliveryStatus } from '../../api/client';

export const SettingsView: React.FC = () => {
  const { user, profile, updateProfileName } = useAuth();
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
  const [darkMode, setDarkMode] = useState(() => {
    const saved = localStorage.getItem('tracex_pref_theme');
    if (saved) return saved === 'dark';
    return document.documentElement.classList.contains('dark');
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

  // Password reset state
  const [resettingPw, setResettingPw] = useState(false);
  const [pwResetState, setPwResetState] = useState<{
    status: 'idle' | 'success' | 'unconfigured' | 'error';
    message: string;
  }>({ status: 'idle', message: '' });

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

      const isDark = s.theme === 'dark';
      setDarkMode(isDark);
      document.documentElement.classList.toggle('dark', isDark);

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
  const handleToggleTheme = (enableDark: boolean) => {
    setDarkMode(enableDark);
    document.documentElement.classList.toggle('dark', enableDark);
    localStorage.setItem('tracex_pref_theme', enableDark ? 'dark' : 'light');
    localStorage.setItem('tracex_pref_dark_mode', String(enableDark));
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
      const themeVal = darkMode ? 'dark' : 'light';
      const res = await apiClient.updateSettings({
        fullName: trimmedName,
        emailAlerts,
        criticalAlerts,
        theme: themeVal,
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
      localStorage.setItem('tracex_pref_theme', themeVal);
      localStorage.setItem('tracex_pref_dark_mode', String(darkMode));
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

        <div className="pt-2 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 border-t border-slate-100">
          <div>
            <div className="font-semibold text-slate-800 text-xs">Security Credentials</div>
            <div className="text-[11px] text-slate-500">Need to update your account password?</div>
          </div>

          <button
            type="button"
            onClick={handleTriggerPasswordReset}
            disabled={resettingPw}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 bg-white text-xs font-semibold text-slate-700 hover:bg-slate-50 shadow-xs transition-all cursor-pointer disabled:opacity-60"
          >
            {resettingPw ? (
              <Loader2 className="w-3.5 h-3.5 text-blue-600 animate-spin" />
            ) : (
              <KeyRound className="w-3.5 h-3.5 text-slate-500" />
            )}
            <span>{resettingPw ? 'Requesting...' : 'Request Password Reset'}</span>
          </button>
        </div>

        {pwResetState.status !== 'idle' && (
          <div
            className={`p-3 rounded-xl border text-xs flex items-start gap-2 animate-in fade-in ${
              pwResetState.status === 'success'
                ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                : pwResetState.status === 'unconfigured'
                ? 'bg-amber-50 border-amber-200 text-amber-800'
                : 'bg-red-50 border-red-200 text-red-800'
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

            {providers.emailAlerts === 'NOT_CONFIGURED' && (
              <span className="text-[10px] font-mono font-bold bg-amber-100 text-amber-800 px-2 py-0.5 rounded border border-amber-200 dark:bg-amber-950/40 dark:text-amber-300 dark:border-amber-800">
                PROVIDER UNCONFIGURED
              </span>
            )}
          </div>
        </div>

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
      <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm space-y-4">
        <div className="flex items-center gap-2 text-sm font-bold text-slate-900 border-b border-slate-100 pb-3">
          <Palette className="w-4 h-4 text-indigo-500" />
          <span>Appearance</span>
        </div>

        <div className="flex items-center justify-between p-3 rounded-xl bg-slate-50 border border-slate-100 text-xs">
          <div>
            <div className="font-semibold text-slate-800">Interface Theme</div>
            <div className="text-slate-500 text-[11px]">
              {darkMode
                ? 'High-Contrast SOC Dark theme (Optimized for low-light forensics operations).'
                : 'High-Contrast SOC Light theme (Optimized for forensic triage clarity).'}
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className={`text-xs font-medium ${!darkMode ? 'text-blue-600 font-bold' : 'text-slate-500'}`}>Light</span>
            <button
              onClick={() => handleToggleTheme(!darkMode)}
              className={`w-11 h-6 flex items-center rounded-full p-1 transition-colors cursor-pointer ${
                darkMode ? 'bg-indigo-600' : 'bg-slate-300'
              }`}
            >
              <div
                className={`bg-white w-4 h-4 rounded-full shadow-md transform transition-transform ${
                  darkMode ? 'translate-x-5' : 'translate-x-0'
                }`}
              />
            </button>
            <span className={`text-xs font-medium ${darkMode ? 'text-indigo-400 font-bold' : 'text-slate-500'}`}>Dark</span>
          </div>
        </div>
      </div>

      {/* Forensic Engine Parameters */}
      <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm space-y-4">
        <div className="flex items-center justify-between border-b border-slate-100 pb-3">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <Sliders className="w-4 h-4 text-emerald-500" />
            <span>Forensic Engine Parameters</span>
          </div>

          <span
            className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
              autoArchiveEvidence
                ? 'text-emerald-700 bg-emerald-50 border-emerald-200 font-semibold'
                : 'text-slate-500 bg-slate-100 border-slate-200'
            }`}
          >
            {autoArchiveEvidence ? 'Active (Private Evidence Vault)' : 'Disabled (Manual Ingestion Only)'}
          </span>
        </div>

        <div className="flex items-center justify-between p-3 rounded-xl bg-slate-50 border border-slate-100 text-xs">
          <div>
            <div className="font-semibold text-slate-800">Automatic Evidence & Hash Archiving</div>
            <div className="text-slate-500 text-[11px]">
              Automatically calculate SHA-256 and archive eligible evidence in the TRACE-X Evidence Vault.
            </div>
          </div>
          <button
            onClick={() => setAutoArchiveEvidence(!autoArchiveEvidence)}
            className={`w-11 h-6 flex items-center rounded-full p-1 transition-colors cursor-pointer ${
              autoArchiveEvidence ? 'bg-blue-600' : 'bg-slate-300'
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
