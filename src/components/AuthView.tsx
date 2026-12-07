import { useEffect, useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  Eye,
  EyeOff,
  Info,
  Lock,
  Mail,
  Shield,
  ShieldCheck,
  User,
} from 'lucide-react';
import { ApiError, api } from '../lib/api.ts';
import type { AuthUser } from '../security/types.ts';

export type AuthMode = 'login' | 'signup' | 'forgot-password';

interface AuthViewProps {
  mode: AuthMode;
  onSwitchMode: (mode: AuthMode) => void;
  onAuthenticated: (user: AuthUser) => void;
}

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export function AuthView({ mode, onSwitchMode, onAuthenticated }: AuthViewProps) {
  // Login state
  const [loginEmail, setLoginEmail] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(false);
  const [showLoginPassword, setShowLoginPassword] = useState(false);

  // Sign up state
  const [fullName, setFullName] = useState('');
  const [signupEmail, setSignupEmail] = useState('');
  const [signupPassword, setSignupPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showSignupPassword, setShowSignupPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);

  // Forgot password state
  const [forgotEmail, setForgotEmail] = useState('');
  const [forgotNotice, setForgotNotice] = useState<string | null>(null);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setError(null);
    setForgotNotice(null);
  }, [mode]);

  async function handleLoginSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    const email = loginEmail.trim().toLowerCase();
    if (!email) {
      setError('Please enter your email address.');
      return;
    }
    if (!EMAIL_PATTERN.test(email)) {
      setError('Please enter a valid email address.');
      return;
    }
    if (!loginPassword) {
      setError('Please enter your password.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.authLogin({
        email,
        password: loginPassword,
        rememberMe,
      });
      setLoginPassword('');
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to sign in. Please try again.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleSignupSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    const trimmedName = fullName.trim();
    const email = signupEmail.trim().toLowerCase();

    if (!trimmedName) {
      setError('Please enter your full name.');
      return;
    }
    if (trimmedName.length < 2 || trimmedName.length > 80) {
      setError('Full name must be between 2 and 80 characters.');
      return;
    }
    if (!email) {
      setError('Please enter your email address.');
      return;
    }
    if (!EMAIL_PATTERN.test(email)) {
      setError('Please enter a valid email address.');
      return;
    }
    if (signupPassword.length < 8) {
      setError('Password must be at least 8 characters long.');
      return;
    }
    if (signupPassword.length > 128) {
      setError('Password must be 128 characters or fewer.');
      return;
    }
    if (!/[A-Za-z]/.test(signupPassword) || !/\d/.test(signupPassword)) {
      setError('Password must include at least one letter and one number.');
      return;
    }
    if (signupPassword !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.authSignup({
        fullName: trimmedName,
        email,
        password: signupPassword,
        confirmPassword,
      });
      setSignupPassword('');
      setConfirmPassword('');
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create account. Please try again.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleForgotSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setForgotNotice(null);

    const email = forgotEmail.trim().toLowerCase();
    if (!email) {
      setError('Please enter your email address.');
      return;
    }
    if (!EMAIL_PATTERN.test(email)) {
      setError('Please enter a valid email address.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.authForgotPassword(email);
      setForgotNotice(
        res.message ??
          'Password recovery email delivery is not configured on this server. No email was sent.'
      );
    } catch (err) {
      if (err instanceof ApiError && err.status === 501) {
        setForgotNotice(err.message);
      } else {
        setError(err instanceof Error ? err.message : 'Unable to process recovery request.');
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#101827] text-slate-100 flex flex-col">
      {/* Top Unauthenticated Navigation Bar */}
      <header className="h-16 px-4 sm:px-6 lg:px-8 bg-[#131C2E]/90 backdrop-blur-md hairline-b flex items-center justify-between gap-4">
        <button
          type="button"
          onClick={() => onSwitchMode('login')}
          className="flex items-center gap-2.5 text-left"
        >
          <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-cyan-400 to-violet-600 flex items-center justify-center shrink-0">
            <Shield className="w-4 h-4 text-white" />
          </div>
          <span className="font-display font-bold text-base tracking-tight text-slate-50 whitespace-nowrap">
            PromptShield X
          </span>
        </button>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => onSwitchMode('login')}
            className={`px-3.5 py-2 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap ${
              mode === 'login'
                ? 'bg-[#1B2640] text-cyan-300 border border-cyan-400/30'
                : 'text-slate-300 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent'
            }`}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => onSwitchMode('signup')}
            className={`px-3.5 py-2 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap ${
              mode === 'signup'
                ? 'bg-gradient-to-r from-cyan-500 to-violet-600 text-white'
                : 'bg-violet-600 hover:bg-violet-500 text-white'
            }`}
          >
            Create Account
          </button>
        </div>
      </header>

      {/* Main Auth Container */}
      <main className="flex-1 flex items-center justify-center px-4 py-10 sm:px-6 lg:px-8">
        <div className="w-full max-w-4xl grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
          {/* Left Branding Panel */}
          <div className="lg:col-span-5 space-y-5 text-center lg:text-left">
            <div className="inline-flex items-center gap-2.5">
              <div className="w-11 h-11 rounded-xl bg-gradient-to-br from-cyan-400 to-violet-600 flex items-center justify-center shadow-lg shadow-violet-950/50">
                <Shield className="w-6 h-6 text-white" />
              </div>
              <div className="text-left">
                <p className="font-display font-bold text-xl tracking-tight text-slate-50 leading-none">
                  PromptShield X
                </p>
                <p className="text-xs text-cyan-400 mt-1 font-medium">AI Security Firewall</p>
              </div>
            </div>

            <div className="space-y-2.5">
              <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-slate-50 leading-tight">
                Intelligent. Explainable. Privacy-First AI Security.
              </h1>
              <p className="text-sm text-slate-400 leading-relaxed">
                Sign in to access your private security workspace with isolated scan history,
                custom privacy rules, Red Team benchmarks, and protected LLM gateway controls.
              </p>
            </div>

            <div className="hidden lg:block space-y-3 pt-2 border-t border-slate-800/80 text-xs text-slate-400">
              <div className="flex items-start gap-2.5">
                <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                <span>Passwords are securely hashed with salted encryption and never stored in plain text.</span>
              </div>
              <div className="flex items-start gap-2.5">
                <Lock className="w-4 h-4 text-violet-400 shrink-0 mt-0.5" />
                <span>Every account receives its own isolated logs, reports, and firewall policy.</span>
              </div>
            </div>
          </div>

          {/* Right Form Card */}
          <div className="lg:col-span-7">
            <div className="surface-panel rounded-2xl p-6 sm:p-8 shadow-2xl shadow-black/30">
              {mode === 'login' && (
                <>
                  <div className="mb-6">
                    <h2 className="font-display text-xl font-bold text-slate-50">
                      Sign in to your account
                    </h2>
                    <p className="text-sm text-slate-400 mt-1">
                      Enter your credentials to open the PromptShield X dashboard.
                    </p>
                  </div>

                  {error && (
                    <div
                      role="alert"
                      className="mb-5 p-3.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs sm:text-sm flex items-start gap-2.5"
                    >
                      <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
                      <span>{error}</span>
                    </div>
                  )}

                  <form onSubmit={handleLoginSubmit} noValidate className="space-y-4">
                    <div>
                      <label
                        htmlFor="login-email"
                        className="block text-xs font-medium text-slate-300 mb-1.5"
                      >
                        Email address
                      </label>
                      <div className="relative">
                        <Mail className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                        <input
                          id="login-email"
                          name="email"
                          type="email"
                          autoComplete="email"
                          required
                          value={loginEmail}
                          onChange={(e) => setLoginEmail(e.target.value)}
                          placeholder="you@organization.com"
                          className="w-full pl-10 pr-3.5 py-2.5 rounded-lg bg-[#0B1220] border border-slate-700/80 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400/70 focus:ring-1 focus:ring-cyan-400/40 transition-colors"
                        />
                      </div>
                    </div>

                    <div>
                      <div className="flex items-center justify-between mb-1.5">
                        <label
                          htmlFor="login-password"
                          className="block text-xs font-medium text-slate-300"
                        >
                          Password
                        </label>
                        <button
                          type="button"
                          onClick={() => onSwitchMode('forgot-password')}
                          className="text-xs font-medium text-cyan-400 hover:text-cyan-300 transition-colors"
                        >
                          Forgot password?
                        </button>
                      </div>
                      <div className="relative">
                        <Lock className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                        <input
                          id="login-password"
                          name="password"
                          type={showLoginPassword ? 'text' : 'password'}
                          autoComplete="current-password"
                          required
                          value={loginPassword}
                          onChange={(e) => setLoginPassword(e.target.value)}
                          placeholder="Enter your password"
                          className="w-full pl-10 pr-10 py-2.5 rounded-lg bg-[#0B1220] border border-slate-700/80 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400/70 focus:ring-1 focus:ring-cyan-400/40 transition-colors"
                        />
                        <button
                          type="button"
                          onClick={() => setShowLoginPassword((prev) => !prev)}
                          aria-label={showLoginPassword ? 'Hide password' : 'Show password'}
                          className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-200 rounded"
                        >
                          {showLoginPassword ? (
                            <EyeOff className="w-4 h-4" />
                          ) : (
                            <Eye className="w-4 h-4" />
                          )}
                        </button>
                      </div>
                    </div>

                    <div className="flex items-center justify-between pt-0.5">
                      <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer select-none">
                        <input
                          type="checkbox"
                          checked={rememberMe}
                          onChange={(e) => setRememberMe(e.target.checked)}
                          className="w-4 h-4 rounded border-slate-600 bg-[#0B1220] text-cyan-500 focus:ring-cyan-400/40"
                        />
                        <span>Remember me for 30 days</span>
                      </label>
                    </div>

                    <button
                      type="submit"
                      disabled={submitting}
                      className="w-full py-2.5 px-4 rounded-lg text-sm font-semibold text-white bg-gradient-to-r from-cyan-500 to-violet-600 hover:from-cyan-400 hover:to-violet-500 disabled:opacity-60 disabled:cursor-not-allowed transition-all mt-2"
                    >
                      {submitting ? 'Signing in…' : 'Sign In'}
                    </button>
                  </form>

                  <p className="mt-6 text-center text-xs sm:text-sm text-slate-400">
                    Don&apos;t have an account?{' '}
                    <button
                      type="button"
                      onClick={() => onSwitchMode('signup')}
                      className="font-semibold text-cyan-400 hover:text-cyan-300 transition-colors"
                    >
                      Create Account
                    </button>
                  </p>
                </>
              )}

              {mode === 'signup' && (
                <>
                  <div className="mb-6">
                    <h2 className="font-display text-xl font-bold text-slate-50">
                      Create your account
                    </h2>
                    <p className="text-sm text-slate-400 mt-1">
                      Start with a dedicated, private AI firewall workspace.
                    </p>
                  </div>

                  {error && (
                    <div
                      role="alert"
                      className="mb-5 p-3.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs sm:text-sm flex items-start gap-2.5"
                    >
                      <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
                      <span>{error}</span>
                    </div>
                  )}

                  <form onSubmit={handleSignupSubmit} noValidate className="space-y-4">
                    <div>
                      <label
                        htmlFor="signup-name"
                        className="block text-xs font-medium text-slate-300 mb-1.5"
                      >
                        Full name
                      </label>
                      <div className="relative">
                        <User className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                        <input
                          id="signup-name"
                          name="fullName"
                          type="text"
                          autoComplete="name"
                          required
                          value={fullName}
                          onChange={(e) => setFullName(e.target.value)}
                          placeholder="Alex Morgan"
                          className="w-full pl-10 pr-3.5 py-2.5 rounded-lg bg-[#0B1220] border border-slate-700/80 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400/70 focus:ring-1 focus:ring-cyan-400/40 transition-colors"
                        />
                      </div>
                    </div>

                    <div>
                      <label
                        htmlFor="signup-email"
                        className="block text-xs font-medium text-slate-300 mb-1.5"
                      >
                        Email address
                      </label>
                      <div className="relative">
                        <Mail className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                        <input
                          id="signup-email"
                          name="email"
                          type="email"
                          autoComplete="email"
                          required
                          value={signupEmail}
                          onChange={(e) => setSignupEmail(e.target.value)}
                          placeholder="you@organization.com"
                          className="w-full pl-10 pr-3.5 py-2.5 rounded-lg bg-[#0B1220] border border-slate-700/80 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400/70 focus:ring-1 focus:ring-cyan-400/40 transition-colors"
                        />
                      </div>
                    </div>

                    <div>
                      <label
                        htmlFor="signup-password"
                        className="block text-xs font-medium text-slate-300 mb-1.5"
                      >
                        Password
                      </label>
                      <div className="relative">
                        <Lock className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                        <input
                          id="signup-password"
                          name="password"
                          type={showSignupPassword ? 'text' : 'password'}
                          autoComplete="new-password"
                          required
                          value={signupPassword}
                          onChange={(e) => setSignupPassword(e.target.value)}
                          placeholder="Create a strong password"
                          className="w-full pl-10 pr-10 py-2.5 rounded-lg bg-[#0B1220] border border-slate-700/80 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400/70 focus:ring-1 focus:ring-cyan-400/40 transition-colors"
                        />
                        <button
                          type="button"
                          onClick={() => setShowSignupPassword((prev) => !prev)}
                          aria-label={showSignupPassword ? 'Hide password' : 'Show password'}
                          className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-200 rounded"
                        >
                          {showSignupPassword ? (
                            <EyeOff className="w-4 h-4" />
                          ) : (
                            <Eye className="w-4 h-4" />
                          )}
                        </button>
                      </div>
                      <p className="text-[11px] text-slate-500 mt-1.5">
                        Use at least 8 characters with at least one letter and one number.
                      </p>
                    </div>

                    <div>
                      <label
                        htmlFor="signup-confirm-password"
                        className="block text-xs font-medium text-slate-300 mb-1.5"
                      >
                        Confirm password
                      </label>
                      <div className="relative">
                        <Lock className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                        <input
                          id="signup-confirm-password"
                          name="confirmPassword"
                          type={showConfirmPassword ? 'text' : 'password'}
                          autoComplete="new-password"
                          required
                          value={confirmPassword}
                          onChange={(e) => setConfirmPassword(e.target.value)}
                          placeholder="Re-enter your password"
                          className="w-full pl-10 pr-10 py-2.5 rounded-lg bg-[#0B1220] border border-slate-700/80 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400/70 focus:ring-1 focus:ring-cyan-400/40 transition-colors"
                        />
                        <button
                          type="button"
                          onClick={() => setShowConfirmPassword((prev) => !prev)}
                          aria-label={
                            showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'
                          }
                          className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-200 rounded"
                        >
                          {showConfirmPassword ? (
                            <EyeOff className="w-4 h-4" />
                          ) : (
                            <Eye className="w-4 h-4" />
                          )}
                        </button>
                      </div>
                    </div>

                    <button
                      type="submit"
                      disabled={submitting}
                      className="w-full py-2.5 px-4 rounded-lg text-sm font-semibold text-white bg-gradient-to-r from-cyan-500 to-violet-600 hover:from-cyan-400 hover:to-violet-500 disabled:opacity-60 disabled:cursor-not-allowed transition-all mt-2"
                    >
                      {submitting ? 'Creating account…' : 'Create Account'}
                    </button>
                  </form>

                  <p className="mt-6 text-center text-xs sm:text-sm text-slate-400">
                    Already have an account?{' '}
                    <button
                      type="button"
                      onClick={() => onSwitchMode('login')}
                      className="font-semibold text-cyan-400 hover:text-cyan-300 transition-colors"
                    >
                      Sign In
                    </button>
                  </p>
                </>
              )}

              {mode === 'forgot-password' && (
                <>
                  <button
                    type="button"
                    onClick={() => onSwitchMode('login')}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-slate-200 mb-5 transition-colors"
                  >
                    <ArrowLeft className="w-3.5 h-3.5" />
                    <span>Back to Sign In</span>
                  </button>

                  <div className="mb-6">
                    <h2 className="font-display text-xl font-bold text-slate-50">
                      Reset your password
                    </h2>
                    <p className="text-sm text-slate-400 mt-1">
                      Enter your account email to check password recovery availability.
                    </p>
                  </div>

                  {error && (
                    <div
                      role="alert"
                      className="mb-5 p-3.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs sm:text-sm flex items-start gap-2.5"
                    >
                      <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
                      <span>{error}</span>
                    </div>
                  )}

                  {forgotNotice && (
                    <div
                      role="status"
                      className="mb-5 p-3.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-200 text-xs sm:text-sm flex items-start gap-2.5"
                    >
                      <Info className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
                      <span>{forgotNotice}</span>
                    </div>
                  )}

                  <form onSubmit={handleForgotSubmit} noValidate className="space-y-4">
                    <div>
                      <label
                        htmlFor="forgot-email"
                        className="block text-xs font-medium text-slate-300 mb-1.5"
                      >
                        Email address
                      </label>
                      <div className="relative">
                        <Mail className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                        <input
                          id="forgot-email"
                          name="email"
                          type="email"
                          autoComplete="email"
                          required
                          value={forgotEmail}
                          onChange={(e) => setForgotEmail(e.target.value)}
                          placeholder="you@organization.com"
                          className="w-full pl-10 pr-3.5 py-2.5 rounded-lg bg-[#0B1220] border border-slate-700/80 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400/70 focus:ring-1 focus:ring-cyan-400/40 transition-colors"
                        />
                      </div>
                    </div>

                    <button
                      type="submit"
                      disabled={submitting}
                      className="w-full py-2.5 px-4 rounded-lg text-sm font-semibold text-white bg-gradient-to-r from-cyan-500 to-violet-600 hover:from-cyan-400 hover:to-violet-500 disabled:opacity-60 disabled:cursor-not-allowed transition-all"
                    >
                      {submitting ? 'Checking recovery service…' : 'Request Password Reset'}
                    </button>
                  </form>

                  <p className="mt-5 text-[11px] text-slate-500 leading-relaxed">
                    Note: This self-contained deployment does not send automated emails unless an
                    email delivery service is configured on the server.
                  </p>
                </>
              )}
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}
