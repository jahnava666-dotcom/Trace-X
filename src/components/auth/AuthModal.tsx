import React, { useState, useEffect } from 'react';
import { useAuth } from '../../context/AuthContext';
import {
  Shield,
  Lock,
  Mail,
  User,
  X,
  AlertCircle,
  CheckCircle2,
  Loader2,
  ArrowRight,
  Eye,
  EyeOff,
  Check,
  AlertTriangle
} from 'lucide-react';

type AuthModalMode = 'login' | 'register' | 'forgot';

interface AuthModalProps {
  isOpen: boolean;
  onClose: () => void;
  initialMode?: AuthModalMode | 'signin' | 'signup' | 'reset';
  bannerMessage?: string | null;
  onSuccess?: () => void;
}

function normalizeMode(mode?: string): AuthModalMode {
  if (mode === 'register' || mode === 'signup') return 'register';
  if (mode === 'forgot' || mode === 'reset') return 'forgot';
  return 'login';
}

const EMAIL_PATTERN = /^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$/;

export const AuthModal: React.FC<AuthModalProps> = ({
  isOpen,
  onClose,
  initialMode = 'login',
  bannerMessage = null,
  onSuccess
}) => {
  const { signIn, signUp, resetPassword } = useAuth();
  const [mode, setMode] = useState<AuthModalMode>(() => normalizeMode(initialMode));
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(bannerMessage);
  const [recoverySent, setRecoverySent] = useState(false);
  const [missingSmtpVars, setMissingSmtpVars] = useState<string[] | null>(null);

  useEffect(() => {
    if (isOpen) {
      setMode(normalizeMode(initialMode));
      setErrorMsg(null);
      setSuccessMsg(bannerMessage || null);
      setRecoverySent(false);
      setMissingSmtpVars(null);
      setShowPassword(false);
    }
  }, [isOpen, initialMode, bannerMessage]);

  if (!isOpen) return null;

  const passwordChecks = {
    length: password.length >= 8,
    uppercase: /[A-Z]/.test(password),
    lowercase: /[a-z]/.test(password),
    number: /[0-9]/.test(password),
    special: /[!@#$%^&*(),.?":{}|<>\-_=+[\]\\/`~]/.test(password)
  };
  const isPasswordStrong = Object.values(passwordChecks).every(Boolean);

  const switchMode = (nextMode: AuthModalMode) => {
    setMode(nextMode);
    setErrorMsg(null);
    setSuccessMsg(null);
    setRecoverySent(false);
    setMissingSmtpVars(null);
    setShowPassword(false);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);
    setMissingSmtpVars(null);

    const trimmedEmail = email.trim();
    if (!EMAIL_PATTERN.test(trimmedEmail)) {
      setErrorMsg('Please enter a valid corporate email address.');
      return;
    }

    setLoading(true);
    try {
      if (mode === 'login') {
        if (!password) {
          setErrorMsg('Please enter both your email address and password.');
          setLoading(false);
          return;
        }

        const { error } = await signIn(trimmedEmail, password);
        if (error) {
          setErrorMsg(error.message);
        } else {
          setSuccessMsg('Login successful! Welcome to TRACE-X SOC.');
          setTimeout(() => {
            onClose();
            if (onSuccess) onSuccess();
          }, 500);
        }
      } else if (mode === 'register') {
        const trimmedName = fullName.trim();
        if (trimmedName.length < 2) {
          setErrorMsg('Analyst full name must be at least 2 characters.');
          setLoading(false);
          return;
        }
        if (!isPasswordStrong) {
          setErrorMsg(
            'Password must be at least 8 characters and include uppercase, lowercase, a number, and a special character.'
          );
          setLoading(false);
          return;
        }

        const { error } = await signUp(trimmedEmail, password, trimmedName);
        if (error) {
          setErrorMsg(error.message);
        } else {
          setSuccessMsg('Analyst account registered successfully! Welcome to TRACE-X SOC.');
          setTimeout(() => {
            onClose();
            if (onSuccess) onSuccess();
          }, 800);
        }
      } else if (mode === 'forgot') {
        const res = await resetPassword(trimmedEmail);
        if (res.error) {
          setErrorMsg(res.message || res.error.message);
          if (res.status === 'NOT_CONFIGURED') {
            setMissingSmtpVars(
              res.missingEnvVars && res.missingEnvVars.length > 0
                ? res.missingEnvVars
                : ['SMTP_HOST', 'SMTP_PORT', 'SMTP_USERNAME', 'SMTP_PASSWORD', 'SMTP_FROM_EMAIL']
            );
          }
        } else {
          setRecoverySent(true);
          setSuccessMsg(
            res.message ||
              'If an account with that email address exists, password recovery instructions have been sent.'
          );
        }
      }
    } catch (err: unknown) {
      setErrorMsg(err instanceof Error ? err.message : 'An unexpected authentication error occurred.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/60 backdrop-blur-sm animate-in fade-in duration-200"
      role="dialog"
      aria-modal="true"
      aria-labelledby="tracex-auth-modal-title"
    >
      <div className="relative w-full max-w-md rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 sm:p-8 shadow-2xl shadow-slate-900/20 max-h-[92vh] overflow-y-auto">
        {/* Close Button */}
        <button
          type="button"
          onClick={onClose}
          className="absolute right-4 top-4 rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200 transition-colors cursor-pointer"
          aria-label="Close authentication modal"
        >
          <X className="w-5 h-5" />
        </button>

        {/* Modal Header */}
        <div className="text-center mb-6">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-blue-600 text-white shadow-md shadow-blue-500/25 mb-3">
            <Shield className="h-6 w-6" />
          </div>
          <h2
            id="tracex-auth-modal-title"
            className="text-xl font-extrabold text-slate-900 dark:text-white tracking-tight"
          >
            {mode === 'login' && 'Analyst Access Portal'}
            {mode === 'register' && 'Register SOC Investigator'}
            {mode === 'forgot' && 'Forgot Password'}
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            {mode === 'login' && 'Login to access encrypted forensic cases and threat telemetry'}
            {mode === 'register' && 'Create your verified analyst account to manage email threat dossiers'}
            {mode === 'forgot' && 'Enter your registered email address to receive a single-use recovery link'}
          </p>
        </div>

        {/* Feedback Alerts */}
        {errorMsg && (
          <div className="mb-4 rounded-xl border border-red-200 dark:border-red-900/70 bg-red-50/90 dark:bg-red-950/40 p-3 text-xs text-red-700 dark:text-red-300 space-y-2">
            <div className="flex items-start gap-2.5">
              {missingSmtpVars ? (
                <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 flex-shrink-0 mt-0.5" />
              ) : (
                <AlertCircle className="w-4 h-4 text-red-600 dark:text-red-400 flex-shrink-0 mt-0.5" />
              )}
              <div>{errorMsg}</div>
            </div>
            {missingSmtpVars && (
              <div className="pl-6 text-[11px] text-amber-800 dark:text-amber-300">
                Required server configuration in <code className="font-mono">backend/.env</code>:{' '}
                <span className="font-mono">{missingSmtpVars.join(', ')}</span>
              </div>
            )}
          </div>
        )}

        {successMsg && !recoverySent && (
          <div className="mb-4 flex items-start gap-2.5 rounded-xl border border-emerald-200 dark:border-emerald-900/70 bg-emerald-50/90 dark:bg-emerald-950/40 p-3 text-xs text-emerald-800 dark:text-emerald-300">
            <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 flex-shrink-0 mt-0.5" />
            <div>{successMsg}</div>
          </div>
        )}

        {/* Mode Selector Tabs */}
        {mode !== 'forgot' && (
          <div className="grid grid-cols-2 gap-1 rounded-xl bg-slate-100 dark:bg-slate-800 p-1 mb-5 text-xs font-semibold">
            <button
              type="button"
              onClick={() => switchMode('login')}
              className={`rounded-lg py-2 transition-all cursor-pointer ${
                mode === 'login'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              Login
            </button>
            <button
              type="button"
              onClick={() => switchMode('register')}
              className={`rounded-lg py-2 transition-all cursor-pointer ${
                mode === 'register'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              Register
            </button>
          </div>
        )}

        {/* Forgot Password Confirmation State */}
        {mode === 'forgot' && recoverySent ? (
          <div className="space-y-4 text-xs">
            <div className="rounded-xl border border-emerald-200 dark:border-emerald-900/70 bg-emerald-50/80 dark:bg-emerald-950/30 p-4 text-emerald-900 dark:text-emerald-200 space-y-2">
              <div className="flex items-center gap-2 font-bold text-sm">
                <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                <span>Recovery Email Dispatched</span>
              </div>
              <p className="leading-relaxed text-emerald-800 dark:text-emerald-300">
                {successMsg}
              </p>
              <p className="text-[11px] text-emerald-700 dark:text-emerald-400 font-mono">
                Target: {email.trim().toLowerCase()} • Expires in 30 minutes (single-use)
              </p>
            </div>

            <div className="flex flex-col sm:flex-row gap-2">
              <button
                type="button"
                onClick={() => {
                  setRecoverySent(false);
                  setSuccessMsg(null);
                  setErrorMsg(null);
                }}
                className="flex-1 rounded-xl border border-slate-200 dark:border-slate-700 py-2.5 px-3 font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer"
              >
                Use Another Email
              </button>
              <button
                type="button"
                onClick={() => switchMode('login')}
                className="flex-1 rounded-xl bg-blue-600 py-2.5 px-3 font-bold text-white hover:bg-blue-700 transition-colors cursor-pointer"
              >
                Back to Login
              </button>
            </div>
          </div>
        ) : (
          /* Auth Form */
          <form onSubmit={handleSubmit} className="space-y-4 text-xs" noValidate>
            {mode === 'register' && (
              <div>
                <label className="block font-semibold text-slate-700 dark:text-slate-300 mb-1">
                  Analyst Full Name
                </label>
                <div className="relative">
                  <User className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400" />
                  <input
                    type="text"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="e.g. Alex Carter"
                    className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 py-2.5 pl-9 pr-3 text-slate-900 dark:text-white placeholder-slate-400 focus:bg-white dark:focus:bg-slate-900 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-100"
                  />
                </div>
              </div>
            )}

            <div>
              <label className="block font-semibold text-slate-700 dark:text-slate-300 mb-1">
                {mode === 'forgot' ? 'Registered Email Address' : 'Corporate Email Address'}
              </label>
              <div className="relative">
                <Mail className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400" />
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@soc-defense.com"
                  className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 py-2.5 pl-9 pr-3 text-slate-900 dark:text-white placeholder-slate-400 focus:bg-white dark:focus:bg-slate-900 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-100"
                />
              </div>
            </div>

            {mode !== 'forgot' && (
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="block font-semibold text-slate-700 dark:text-slate-300">
                    Password
                  </label>
                  {mode === 'login' && (
                    <button
                      type="button"
                      onClick={() => switchMode('forgot')}
                      className="text-[11px] text-blue-600 dark:text-blue-400 hover:text-blue-700 font-semibold cursor-pointer"
                    >
                      Forgot password?
                    </button>
                  )}
                </div>
                <div className="relative">
                  <Lock className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400" />
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 py-2.5 pl-9 pr-9 text-slate-900 dark:text-white placeholder-slate-400 focus:bg-white dark:focus:bg-slate-900 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-100"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>

                {mode === 'register' && password.length > 0 && (
                  <div className="mt-2 p-2.5 rounded-xl bg-slate-50 dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700 grid grid-cols-2 gap-1.5 text-[10px]">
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
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full mt-2 inline-flex items-center justify-center gap-2 rounded-xl bg-blue-600 py-3 text-xs font-bold text-white shadow-md shadow-blue-600/25 hover:bg-blue-700 disabled:opacity-60 transition-all cursor-pointer"
            >
              {loading ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <>
                  <span>
                    {mode === 'login' && 'Login to Workspace'}
                    {mode === 'register' && 'Register Account'}
                    {mode === 'forgot' && 'Send Recovery Email'}
                  </span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </>
              )}
            </button>
          </form>
        )}

        {mode === 'forgot' && !recoverySent && (
          <div className="mt-4 text-center">
            <button
              type="button"
              onClick={() => switchMode('login')}
              className="text-xs font-semibold text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white cursor-pointer"
            >
              ← Back to Login
            </button>
          </div>
        )}

        {/* Security watermark */}
        <div className="mt-6 pt-4 border-t border-slate-100 dark:border-slate-800 text-center">
          <span className="text-[10px] text-slate-400 font-mono">
            Protected by PBKDF2-SHA256 • Signed Session Controls
          </span>
        </div>
      </div>
    </div>
  );
};
