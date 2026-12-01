import React, { useEffect, useState } from 'react';
import {
  Shield,
  Lock,
  Eye,
  EyeOff,
  Check,
  CheckCircle2,
  AlertCircle,
  Loader2,
  ArrowLeft,
  KeyRound
} from 'lucide-react';
import { apiClient } from '../../api/client';

interface ResetPasswordViewProps {
  token: string;
  onNavigateToLogin: (bannerMessage?: string) => void;
  onRequestNewLink: () => void;
}

export const ResetPasswordView: React.FC<ResetPasswordViewProps> = ({
  token,
  onNavigateToLogin,
  onRequestNewLink
}) => {
  const [verifying, setVerifying] = useState(true);
  const [tokenValid, setTokenValid] = useState(false);
  const [tokenError, setTokenError] = useState<string | null>(null);

  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [resetSuccess, setResetSuccess] = useState(false);

  useEffect(() => {
    let active = true;

    async function verify() {
      if (!token || !token.trim()) {
        if (active) {
          setTokenValid(false);
          setTokenError('Password reset token is missing from the link.');
          setVerifying(false);
        }
        return;
      }

      setVerifying(true);
      const res = await apiClient.verifyResetToken(token.trim());
      if (!active) return;

      if (res.valid) {
        setTokenValid(true);
        setTokenError(null);
      } else {
        setTokenValid(false);
        setTokenError(res.message || 'This password reset link is invalid or has expired.');
      }
      setVerifying(false);
    }

    verify();
    return () => {
      active = false;
    };
  }, [token]);

  const passwordChecks = {
    length: newPassword.length >= 8,
    uppercase: /[A-Z]/.test(newPassword),
    lowercase: /[a-z]/.test(newPassword),
    number: /[0-9]/.test(newPassword),
    special: /[!@#$%^&*(),.?":{}|<>\-_=+[\]\\/`~]/.test(newPassword)
  };
  const strengthScore = Object.values(passwordChecks).filter(Boolean).length;
  const isPasswordStrong = strengthScore === 5;
  const passwordsMatch = newPassword.length > 0 && newPassword === confirmPassword;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitError(null);

    if (!isPasswordStrong) {
      setSubmitError(
        'Password must be at least 8 characters long and include uppercase, lowercase, a number, and a special character.'
      );
      return;
    }

    if (newPassword !== confirmPassword) {
      setSubmitError('New password and confirmation do not match.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await apiClient.confirmPublicPasswordReset({
        token: token.trim(),
        newPassword,
        confirmPassword
      });

      if (res.success) {
        setResetSuccess(true);
        setNewPassword('');
        setConfirmPassword('');
        sessionStorage.removeItem('tracex_auth_token');
        setTimeout(() => {
          onNavigateToLogin(
            res.message || 'Your password has been updated. Please login with your new password.'
          );
        }, 1800);
      } else {
        setSubmitError(res.message || 'Failed to reset password.');
      }
    } catch (err: unknown) {
      setSubmitError(err instanceof Error ? err.message : 'Unable to complete password reset.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col justify-center items-center p-4 sm:p-6">
      <div className="w-full max-w-md rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 sm:p-8 shadow-xl shadow-slate-900/10">
        {/* Header */}
        <div className="text-center mb-6">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-blue-600 text-white shadow-md shadow-blue-500/25 mb-3">
            <Shield className="h-6 w-6" />
          </div>
          <div className="inline-flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-wider text-blue-600 dark:text-blue-400 bg-blue-50 dark:bg-blue-950/40 px-2 py-0.5 rounded border border-blue-200 dark:border-blue-800 mb-2">
            TRACE-X Analyst Recovery
          </div>
          <h1 className="text-xl font-extrabold text-slate-900 dark:text-white tracking-tight">
            Reset Account Password
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Set a strong, unique password for your TRACE-X workspace account
          </p>
        </div>

        {/* Loading Verification */}
        {verifying && (
          <div className="py-10 text-center space-y-3">
            <Loader2 className="w-7 h-7 animate-spin text-blue-600 mx-auto" />
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Verifying single-use recovery token...
            </p>
          </div>
        )}

        {/* Expired or Invalid Token */}
        {!verifying && !tokenValid && !resetSuccess && (
          <div className="space-y-4 text-xs">
            <div className="rounded-xl border border-red-200 dark:border-red-900/70 bg-red-50/90 dark:bg-red-950/40 p-4 text-red-800 dark:text-red-300 space-y-2">
              <div className="flex items-center gap-2 font-bold text-sm">
                <AlertCircle className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0" />
                <span>Recovery Link Unavailable</span>
              </div>
              <p className="leading-relaxed">{tokenError}</p>
            </div>

            <div className="flex flex-col sm:flex-row gap-2">
              <button
                type="button"
                onClick={onRequestNewLink}
                className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-xl bg-blue-600 py-2.5 px-3 font-bold text-white hover:bg-blue-700 transition-colors cursor-pointer"
              >
                <KeyRound className="w-3.5 h-3.5" />
                <span>Request New Link</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigateToLogin()}
                className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-xl border border-slate-200 dark:border-slate-700 py-2.5 px-3 font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Back to Login</span>
              </button>
            </div>
          </div>
        )}

        {/* Reset Success State */}
        {!verifying && resetSuccess && (
          <div className="space-y-4 text-xs">
            <div className="rounded-xl border border-emerald-200 dark:border-emerald-900/70 bg-emerald-50/90 dark:bg-emerald-950/40 p-4 text-emerald-900 dark:text-emerald-200 space-y-2">
              <div className="flex items-center gap-2 font-bold text-sm">
                <CheckCircle2 className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                <span>Password Updated Successfully</span>
              </div>
              <p className="leading-relaxed">
                Your account password has been updated and previous sessions were invalidated. Redirecting you to Login...
              </p>
            </div>

            <button
              type="button"
              onClick={() =>
                onNavigateToLogin(
                  'Your password has been updated. Please login with your new password.'
                )
              }
              className="w-full rounded-xl bg-blue-600 py-3 font-bold text-white hover:bg-blue-700 transition-colors cursor-pointer"
            >
              Proceed to Login
            </button>
          </div>
        )}

        {/* Valid Token Reset Form */}
        {!verifying && tokenValid && !resetSuccess && (
          <form onSubmit={handleSubmit} className="space-y-4 text-xs" noValidate>
            {submitError && (
              <div className="flex items-start gap-2.5 rounded-xl border border-red-200 dark:border-red-900/70 bg-red-50/90 dark:bg-red-950/40 p-3 text-red-700 dark:text-red-300">
                <AlertCircle className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0 mt-0.5" />
                <div>{submitError}</div>
              </div>
            )}

            <div>
              <label className="block font-semibold text-slate-700 dark:text-slate-300 mb-1">
                New Password
              </label>
              <div className="relative">
                <Lock className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400" />
                <input
                  type={showNewPassword ? 'text' : 'password'}
                  required
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="Enter new password"
                  className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 py-2.5 pl-9 pr-9 text-slate-900 dark:text-white placeholder-slate-400 focus:bg-white dark:focus:bg-slate-900 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-100"
                />
                <button
                  type="button"
                  onClick={() => setShowNewPassword(!showNewPassword)}
                  aria-label={showNewPassword ? 'Hide new password' : 'Show new password'}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                >
                  {showNewPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <div>
              <label className="block font-semibold text-slate-700 dark:text-slate-300 mb-1">
                Confirm New Password
              </label>
              <div className="relative">
                <Lock className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400" />
                <input
                  type={showConfirmPassword ? 'text' : 'password'}
                  required
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter new password"
                  className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 py-2.5 pl-9 pr-9 text-slate-900 dark:text-white placeholder-slate-400 focus:bg-white dark:focus:bg-slate-900 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-100"
                />
                <button
                  type="button"
                  onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                  aria-label={showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                >
                  {showConfirmPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              {confirmPassword.length > 0 && (
                <div
                  className={`mt-1 text-[11px] font-medium ${
                    passwordsMatch ? 'text-emerald-600 dark:text-emerald-400' : 'text-rose-600 dark:text-rose-400'
                  }`}
                >
                  {passwordsMatch ? 'Passwords match' : 'Passwords do not match'}
                </div>
              )}
            </div>

            {/* Password Strength Meter & Checklist */}
            <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700 space-y-2">
              <div className="flex items-center justify-between text-[11px]">
                <span className="font-semibold text-slate-600 dark:text-slate-300">Password Strength</span>
                <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400">
                  {strengthScore <= 2 ? 'Weak' : strengthScore <= 4 ? 'Moderate' : 'Strong'}
                </span>
              </div>
              <div className="h-1.5 w-full rounded-full bg-slate-200 dark:bg-slate-700 overflow-hidden">
                <div
                  className={`h-full transition-all duration-200 ${
                    strengthScore <= 2
                      ? 'bg-rose-500'
                      : strengthScore <= 4
                      ? 'bg-amber-500'
                      : 'bg-emerald-500'
                  }`}
                  style={{ width: `${(strengthScore / 5) * 100}%` }}
                />
              </div>
              <div className="grid grid-cols-2 gap-1.5 text-[10px] pt-1">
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
            </div>

            <button
              type="submit"
              disabled={submitting || !isPasswordStrong || !passwordsMatch}
              className="w-full inline-flex items-center justify-center gap-2 rounded-xl bg-blue-600 py-3 text-xs font-bold text-white shadow-md shadow-blue-600/25 hover:bg-blue-700 disabled:opacity-50 transition-all cursor-pointer"
            >
              {submitting ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Updating Password...</span>
                </>
              ) : (
                <span>Update Password</span>
              )}
            </button>

            <div className="text-center pt-1">
              <button
                type="button"
                onClick={() => onNavigateToLogin()}
                className="text-xs font-semibold text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white cursor-pointer"
              >
                ← Back to Login
              </button>
            </div>
          </form>
        )}

        <div className="mt-6 pt-4 border-t border-slate-100 dark:border-slate-800 text-center">
          <span className="text-[10px] text-slate-400 font-mono">
            Protected by PBKDF2-SHA256 • Signed Session Controls
          </span>
        </div>
      </div>
    </div>
  );
};
