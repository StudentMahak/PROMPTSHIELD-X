import { useCallback, useEffect, useRef, useState } from 'react';
import {
  BookOpen,
  Cpu,
  FileBarChart2,
  FlaskConical,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  ScanSearch,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  User as UserIcon,
  X,
} from 'lucide-react';
import { AboutView } from './components/AboutView.tsx';
import { AuthView, type AuthMode } from './components/AuthView.tsx';
import { DashboardView, type NavPage } from './components/DashboardView.tsx';
import { EventDrawer } from './components/EventDrawer.tsx';
import { LlmGatewayView } from './components/LlmGatewayView.tsx';
import { OutputScannerView } from './components/OutputScannerView.tsx';
import { PolicyHealthView } from './components/PolicyHealthView.tsx';
import { PrivacyShieldView } from './components/PrivacyShieldView.tsx';
import { PromptScannerView } from './components/PromptScannerView.tsx';
import { RedTeamLabView } from './components/RedTeamLabView.tsx';
import { ReportsView } from './components/ReportsView.tsx';
import { api, setUnauthorizedHandler } from './lib/api.ts';
import type { AuthUser, DashboardStats, SecurityEventRecord } from './security/types.ts';

interface NavItem {
  id: NavPage;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'llm-gateway', label: 'LLM Gateway', icon: Cpu },
  { id: 'prompt-scanner', label: 'Prompt Scanner', icon: ScanSearch },
  { id: 'privacy-shield', label: 'Privacy Shield', icon: Lock },
  { id: 'output-scanner', label: 'Output Scanner', icon: ShieldCheck },
  { id: 'red-team', label: 'Red Team Lab', icon: FlaskConical },
  { id: 'reports', label: 'Reports & Logs', icon: FileBarChart2 },
  { id: 'policy-health', label: 'Policy & Health', icon: SlidersHorizontal },
  { id: 'about', label: 'How It Works', icon: BookOpen },
];

const VALID_PAGES = new Set<NavPage>(NAV_ITEMS.map((item) => item.id));
const VALID_AUTH_MODES = new Set<AuthMode>(['login', 'signup', 'forgot-password']);

function getAuthModeFromPath(pathname: string): AuthMode | null {
  const slug = pathname.replace(/^\/+|\/+$/g, '').toLowerCase() as AuthMode;
  return VALID_AUTH_MODES.has(slug) ? slug : null;
}

function getPageFromPath(pathname: string): NavPage {
  const slug = pathname.replace(/^\/+|\/+$/g, '').toLowerCase() as NavPage;
  return VALID_PAGES.has(slug) ? slug : 'dashboard';
}

function getPathForPage(target: NavPage): string {
  return target === 'dashboard' ? '/' : `/${target}`;
}

export default function App() {
  const initialAuthMode = getAuthModeFromPath(window.location.pathname);
  const initialProtectedPage = getPageFromPath(window.location.pathname);

  const [authChecked, setAuthChecked] = useState(false);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [authMode, setAuthMode] = useState<AuthMode>(initialAuthMode ?? 'login');
  const [loggingOut, setLoggingOut] = useState(false);
  const intendedPageRef = useRef<NavPage>(initialAuthMode ? 'dashboard' : initialProtectedPage);

  const [page, setPage] = useState<NavPage>(initialProtectedPage);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [events, setEvents] = useState<SecurityEventRecord[]>([]);
  const [loadingTelemetry, setLoadingTelemetry] = useState(false);
  const [telemetryError, setTelemetryError] = useState<string | null>(null);
  const [benchmarkRunning, setBenchmarkRunning] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEventRecord | null>(null);

  const clearSessionState = useCallback((redirectPath = '/login') => {
    setUser(null);
    setStats(null);
    setEvents([]);
    setSelectedEvent(null);
    setTelemetryError(null);
    setMobileMenuOpen(false);
    setAuthMode('login');
    if (window.location.pathname !== redirectPath) {
      window.history.replaceState(null, '', redirectPath);
    }
  }, []);

  // Register global 401 handler so expired sessions redirect cleanly to /login
  useEffect(() => {
    setUnauthorizedHandler(() => {
      clearSessionState('/login');
    });
    return () => setUnauthorizedHandler(null);
  }, [clearSessionState]);

  // Verify existing HTTP-only session cookie on initial load
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await api.authMe();
        if (cancelled) return;
        setUser(res.user);
        const currentAuth = getAuthModeFromPath(window.location.pathname);
        if (currentAuth) {
          const target = intendedPageRef.current || 'dashboard';
          setPage(target);
          window.history.replaceState(null, '', getPathForPage(target));
        }
      } catch {
        if (cancelled) return;
        setUser(null);
        const currentAuth = getAuthModeFromPath(window.location.pathname);
        if (currentAuth) {
          setAuthMode(currentAuth);
        } else {
          intendedPageRef.current = getPageFromPath(window.location.pathname);
          setAuthMode('login');
          if (window.location.pathname !== '/login') {
            window.history.replaceState(null, '', '/login');
          }
        }
      } finally {
        if (!cancelled) setAuthChecked(true);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  // Sync browser back/forward navigation with auth route guards
  useEffect(() => {
    const onPopState = () => {
      setMobileMenuOpen(false);
      const nextAuthMode = getAuthModeFromPath(window.location.pathname);
      if (!user) {
        if (nextAuthMode) {
          setAuthMode(nextAuthMode);
        } else {
          intendedPageRef.current = getPageFromPath(window.location.pathname);
          setAuthMode('login');
          window.history.replaceState(null, '', '/login');
        }
        return;
      }

      if (nextAuthMode) {
        setPage('dashboard');
        window.history.replaceState(null, '', '/');
      } else {
        setPage(getPageFromPath(window.location.pathname));
      }
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, [user]);

  useEffect(() => {
    if (!mobileMenuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMobileMenuOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileMenuOpen]);

  const refreshTelemetry = useCallback(async () => {
    if (!user) return;
    setLoadingTelemetry(true);
    setTelemetryError(null);
    try {
      const [statsRes, eventsRes] = await Promise.all([
        api.getStats(),
        api.getEvents({ limit: 25 }),
      ]);
      setStats(statsRes);
      setEvents(eventsRes.events);
    } catch (err) {
      setTelemetryError(
        err instanceof Error ? err.message : 'Unable to refresh live telemetry from backend.'
      );
    } finally {
      setLoadingTelemetry(false);
    }
  }, [user]);

  useEffect(() => {
    if (user) {
      refreshTelemetry();
    }
  }, [user, refreshTelemetry]);

  async function handleQuickRunBenchmark() {
    setBenchmarkRunning(true);
    setTelemetryError(null);
    try {
      await api.runBenchmark();
      await refreshTelemetry();
    } catch (err) {
      setTelemetryError(
        err instanceof Error ? err.message : 'Unable to run Red Team benchmark.'
      );
    } finally {
      setBenchmarkRunning(false);
    }
  }

  function handleNavigate(target: NavPage) {
    setPage(target);
    setMobileMenuOpen(false);
    const nextPath = getPathForPage(target);
    if (window.location.pathname !== nextPath) {
      window.history.pushState(null, '', nextPath);
    }
    window.scrollTo({ top: 0, behavior: 'auto' });
  }

  function handleSwitchAuthMode(nextMode: AuthMode) {
    setAuthMode(nextMode);
    const nextPath = `/${nextMode}`;
    if (window.location.pathname !== nextPath) {
      window.history.pushState(null, '', nextPath);
    }
    window.scrollTo({ top: 0, behavior: 'auto' });
  }

  function handleAuthenticated(authenticatedUser: AuthUser) {
    setUser(authenticatedUser);
    const target = intendedPageRef.current || 'dashboard';
    intendedPageRef.current = 'dashboard';
    setPage(target);
    const nextPath = getPathForPage(target);
    if (window.location.pathname !== nextPath) {
      window.history.replaceState(null, '', nextPath);
    }
    window.scrollTo({ top: 0, behavior: 'auto' });
  }

  async function handleLogout() {
    if (loggingOut) return;
    setLoggingOut(true);
    try {
      await api.authLogout();
    } catch {
      // Even if request fails, clear local session UI state and navigate to login
    } finally {
      intendedPageRef.current = 'dashboard';
      clearSessionState('/login');
      setLoggingOut(false);
    }
  }

  if (!authChecked) {
    return (
      <div className="min-h-screen bg-[#101827] text-slate-100 flex flex-col items-center justify-center gap-3 px-4">
        <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-400 to-violet-600 flex items-center justify-center animate-pulse">
          <Shield className="w-5 h-5 text-white" />
        </div>
        <p className="text-xs font-medium text-slate-400">Verifying session…</p>
      </div>
    );
  }

  if (!user) {
    return (
      <AuthView
        mode={authMode}
        onSwitchMode={handleSwitchAuthMode}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  const activeNav = NAV_ITEMS.find((n) => n.id === page) ?? NAV_ITEMS[0];

  return (
    <div className="min-h-screen bg-[#101827] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:fixed lg:inset-y-0 bg-[#131C2E] hairline-r z-30">
        <div className="h-16 px-5 flex items-center gap-2.5 hairline-b">
          <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-cyan-400 to-violet-600 flex items-center justify-center shrink-0">
            <Shield className="w-4 h-4 text-white" />
          </div>
          <span className="font-display font-bold text-base tracking-tight text-slate-50 whitespace-nowrap">
            PromptShield X
          </span>
        </div>

        <nav className="flex-1 px-3 py-5 space-y-1 overflow-y-auto" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = page === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleNavigate(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-[#141D35] text-slate-50 border border-blue-500/30'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-[#10172A] border border-transparent'
                }`}
                aria-current={active ? 'page' : undefined}
              >
                <Icon
                  className={`w-4 h-4 shrink-0 ${active ? 'text-blue-400' : 'text-slate-500'}`}
                />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-3.5 hairline-t space-y-3">
          <div className="flex items-center gap-2.5 min-w-0 px-1">
            <div className="w-8 h-8 rounded-full bg-gradient-to-br from-cyan-500/20 to-violet-600/30 border border-cyan-400/30 flex items-center justify-center shrink-0">
              <UserIcon className="w-4 h-4 text-cyan-300" />
            </div>
            <div className="min-w-0 flex-1">
              <p className="text-xs font-semibold text-slate-100 truncate">{user.fullName}</p>
              <p className="text-[11px] text-slate-400 truncate">{user.email}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={handleLogout}
            disabled={loggingOut}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg text-xs font-medium text-slate-300 hover:text-rose-300 bg-[#0E1627] hover:bg-rose-500/10 border border-slate-700/70 hover:border-rose-500/30 disabled:opacity-60 transition-colors"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>{loggingOut ? 'Signing out…' : 'Logout'}</span>
          </button>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-50 lg:hidden flex bg-black/60 backdrop-blur-[2px]"
          onClick={() => setMobileMenuOpen(false)}
        >
          <aside
            className="w-64 h-full bg-[#0A0F1D] hairline-r flex flex-col"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="h-14 px-4 flex items-center justify-between hairline-b">
              <div className="flex items-center gap-2">
                <div className="w-7 h-7 rounded-md bg-gradient-to-br from-cyan-400 to-violet-600 flex items-center justify-center">
                  <Shield className="w-3.5 h-3.5 text-white" />
                </div>
                <span className="font-display font-bold text-sm text-slate-50">
                  PromptShield X
                </span>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="p-1.5 rounded-md text-slate-400 hover:text-slate-100"
                aria-label="Close navigation menu"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <nav
              className="flex-1 px-3 py-4 space-y-1 overflow-y-auto"
              aria-label="Mobile navigation"
            >
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = page === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleNavigate(item.id)}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap ${
                      active
                        ? 'bg-[#141D35] text-slate-50 border border-blue-500/30'
                        : 'text-slate-400 hover:text-slate-100 hover:bg-[#10172A] border border-transparent'
                    }`}
                  >
                    <Icon
                      className={`w-4 h-4 shrink-0 ${active ? 'text-blue-400' : 'text-slate-500'}`}
                    />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>

            <div className="p-3.5 hairline-t space-y-3">
              <div className="flex items-center gap-2.5 min-w-0 px-1">
                <div className="w-8 h-8 rounded-full bg-gradient-to-br from-cyan-500/20 to-violet-600/30 border border-cyan-400/30 flex items-center justify-center shrink-0">
                  <UserIcon className="w-4 h-4 text-cyan-300" />
                </div>
                <div className="min-w-0 flex-1">
                  <p className="text-xs font-semibold text-slate-100 truncate">{user.fullName}</p>
                  <p className="text-[11px] text-slate-400 truncate">{user.email}</p>
                </div>
              </div>
              <button
                type="button"
                onClick={handleLogout}
                disabled={loggingOut}
                className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg text-xs font-medium text-slate-300 hover:text-rose-300 bg-[#101827] hover:bg-rose-500/10 border border-slate-700/70 hover:border-rose-500/30 disabled:opacity-60 transition-colors"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>{loggingOut ? 'Signing out…' : 'Logout'}</span>
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 lg:pl-64 flex flex-col min-w-0">
        {/* Clean single-row Top Bar */}
        <header className="sticky top-0 z-20 h-14 lg:h-16 px-4 sm:px-6 lg:px-8 bg-[#101827]/90 backdrop-blur-md hairline-b flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 -ml-2 rounded-md text-slate-300 hover:text-slate-100 hover:bg-slate-800/70"
              aria-label="Open navigation menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 hidden sm:inline whitespace-nowrap">
                PromptShield X
              </span>
              <span className="text-slate-600 hidden sm:inline" aria-hidden="true">
                /
              </span>
              <span className="font-medium text-slate-100 truncate">{activeNav.label}</span>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <div className="hidden md:flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-[#131C2E] border border-slate-800 text-xs text-slate-300 max-w-[180px]">
              <UserIcon className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span className="truncate font-medium">{user.fullName}</span>
            </div>

            <button
              type="button"
              onClick={() =>
                handleNavigate(page === 'prompt-scanner' ? 'red-team' : 'prompt-scanner')
              }
              className="px-3.5 py-2 rounded-lg text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 transition-colors whitespace-nowrap shrink-0"
            >
              {page === 'prompt-scanner' ? 'Open Red Team Lab' : 'Scan Prompt'}
            </button>

            <button
              type="button"
              onClick={handleLogout}
              disabled={loggingOut}
              title="Logout"
              aria-label="Logout"
              className="p-2 rounded-lg text-slate-400 hover:text-rose-300 hover:bg-rose-500/10 border border-slate-800 hover:border-rose-500/30 disabled:opacity-60 transition-colors shrink-0"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </header>

        {/* Active Page Viewport */}
        <main className="flex-1 w-full max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6 lg:py-8">
          {page === 'dashboard' && (
            <DashboardView
              stats={stats}
              events={events}
              loading={loadingTelemetry}
              error={telemetryError}
              onRefresh={refreshTelemetry}
              onNavigate={handleNavigate}
              onSelectEvent={setSelectedEvent}
              onQuickRunBenchmark={handleQuickRunBenchmark}
              benchmarkRunning={benchmarkRunning}
            />
          )}
          {page === 'llm-gateway' && (
            <LlmGatewayView onActivityComplete={refreshTelemetry} />
          )}
          {page === 'prompt-scanner' && (
            <PromptScannerView onScanComplete={refreshTelemetry} />
          )}
          {page === 'privacy-shield' && <PrivacyShieldView />}
          {page === 'output-scanner' && (
            <OutputScannerView onScanComplete={refreshTelemetry} />
          )}
          {page === 'red-team' && (
            <RedTeamLabView onBenchmarkComplete={refreshTelemetry} />
          )}
          {page === 'reports' && (
            <ReportsView
              onSelectEvent={setSelectedEvent}
              onHistoryCleared={refreshTelemetry}
            />
          )}
          {page === 'policy-health' && (
            <PolicyHealthView onPolicyUpdated={refreshTelemetry} />
          )}
          {page === 'about' && <AboutView />}
        </main>
      </div>

      {/* Explainable Security Decision Slide-Over */}
      <EventDrawer event={selectedEvent} onClose={() => setSelectedEvent(null)} />
    </div>
  );
}
