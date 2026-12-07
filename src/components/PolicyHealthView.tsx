import { useCallback, useEffect, useState } from 'react';
import { Check, RefreshCw, Save } from 'lucide-react';
import { api, formatDateTime } from '../lib/api.ts';
import type { PolicyMode, SecurityPolicy, SystemHealthReport } from '../security/types.ts';

interface PolicyHealthViewProps {
  onPolicyUpdated: () => void;
}

const MODE_LABELS: Array<{ id: PolicyMode; title: string; summary: string }> = [
  { id: 'basic', title: 'Basic', summary: 'Review ≥ 45 · Block ≥ 80' },
  { id: 'balanced', title: 'Balanced', summary: 'Review ≥ 30 · Block ≥ 65' },
  { id: 'strict', title: 'Strict', summary: 'Review ≥ 15 · Block ≥ 45 · Blocks critical secrets' },
  { id: 'custom', title: 'Custom', summary: 'Set exact risk score thresholds' },
];

function getHealthTextClass(status: string): string {
  if (status === 'healthy') return 'text-emerald-400';
  if (status === 'unconfigured') return 'text-amber-300';
  if (status === 'degraded') return 'text-amber-400';
  return 'text-rose-400';
}

export function PolicyHealthView({ onPolicyUpdated }: PolicyHealthViewProps) {
  const [policy, setPolicy] = useState<SecurityPolicy | null>(null);
  const [mode, setMode] = useState<PolicyMode>('balanced');
  const [reviewThreshold, setReviewThreshold] = useState(30);
  const [blockThreshold, setBlockThreshold] = useState(65);
  const [autoRedact, setAutoRedact] = useState(true);
  const [blockCriticalSecrets, setBlockCriticalSecrets] = useState(false);

  const [savingPolicy, setSavingPolicy] = useState(false);
  const [savedBanner, setSavedBanner] = useState(false);
  const [policyError, setPolicyError] = useState<string | null>(null);

  const [health, setHealth] = useState<SystemHealthReport | null>(null);
  const [frontendRttMs, setFrontendRttMs] = useState<number | null>(null);
  const [healthLoading, setHealthLoading] = useState(true);
  const [healthError, setHealthError] = useState<string | null>(null);

  const loadHealth = useCallback(async () => {
    setHealthLoading(true);
    setHealthError(null);
    const start = performance.now();
    try {
      const data = await api.getDetailedHealth();
      setFrontendRttMs(Number((performance.now() - start).toFixed(1)));
      setHealth(data);
    } catch (err) {
      setHealth(null);
      setFrontendRttMs(null);
      setHealthError(
        err instanceof Error
          ? err.message
          : 'Backend health endpoint unreachable. Confirm the Express server is running on port 3000.'
      );
    } finally {
      setHealthLoading(false);
    }
  }, []);

  useEffect(() => {
    api
      .getPolicy()
      .then((res) => {
        setPolicy(res.policy);
        setMode(res.policy.mode);
        setReviewThreshold(res.policy.reviewThreshold);
        setBlockThreshold(res.policy.blockThreshold);
        setAutoRedact(res.policy.autoRedactBeforeLlm);
        setBlockCriticalSecrets(res.policy.blockCriticalSecrets);
      })
      .catch((err) => {
        setPolicyError(err instanceof Error ? err.message : 'Unable to load security policy.');
      });
    loadHealth();
  }, [loadHealth]);

  function handleSelectMode(nextMode: PolicyMode) {
    setMode(nextMode);
    setPolicyError(null);
    if (nextMode === 'basic') {
      setReviewThreshold(45);
      setBlockThreshold(80);
      setBlockCriticalSecrets(false);
    } else if (nextMode === 'balanced') {
      setReviewThreshold(30);
      setBlockThreshold(65);
      setBlockCriticalSecrets(false);
    } else if (nextMode === 'strict') {
      setReviewThreshold(15);
      setBlockThreshold(45);
      setBlockCriticalSecrets(true);
    }
  }

  async function handleSavePolicy(e: React.FormEvent) {
    e.preventDefault();
    setSavingPolicy(true);
    setPolicyError(null);
    setSavedBanner(false);
    try {
      const res = await api.updatePolicy({
        mode,
        reviewThreshold,
        blockThreshold,
        autoRedactBeforeLlm: autoRedact,
        blockCriticalSecrets,
      });
      setPolicy(res.policy);
      setMode(res.policy.mode);
      setReviewThreshold(res.policy.reviewThreshold);
      setBlockThreshold(res.policy.blockThreshold);
      setAutoRedact(res.policy.autoRedactBeforeLlm);
      setBlockCriticalSecrets(res.policy.blockCriticalSecrets);
      setSavedBanner(true);
      setTimeout(() => setSavedBanner(false), 2400);
      onPolicyUpdated();
    } catch (err) {
      setPolicyError(err instanceof Error ? err.message : 'Failed to save security policy.');
    } finally {
      setSavingPolicy(false);
    }
  }

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold text-slate-50 tracking-tight">
          Security Policy &amp; System Health
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Configure authoritative backend risk thresholds for prompt and output scanning, and verify live runtime status across every subsystem.
        </p>
      </div>

      {/* SECURITY POLICY MANAGER */}
      <form onSubmit={handleSavePolicy} className="p-6 rounded-xl surface-panel space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4 pb-4 hairline-b">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Security Policy Manager</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Changes are persisted locally and enforced immediately on the server for Prompt Scanner, Output Scanner, and the Protected LLM Gateway.
            </p>
          </div>
          {policy && (
            <span className="text-xs font-mono text-slate-400 tabular-nums">
              Updated {formatDateTime(policy.updatedAt)}
            </span>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {MODE_LABELS.map((item) => {
            const active = mode === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelectMode(item.id)}
                className={`text-left p-4 rounded-lg border transition-colors space-y-1 ${
                  active
                    ? 'bg-[#1B263B] border-cyan-400/60 text-slate-50'
                    : 'bg-[#101827] border-slate-700/60 text-slate-300 hover:border-slate-500/70'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold">{item.title}</span>
                  {active && <span className="text-[11px] font-mono text-cyan-400">ACTIVE</span>}
                </div>
                <p className="text-xs text-slate-400 leading-snug">{item.summary}</p>
              </button>
            );
          })}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-1">
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs">
              <label htmlFor="review-threshold" className="text-slate-200 font-medium">
                Review Threshold (SUSPICIOUS / NEEDS REVIEW)
              </label>
              <span className="font-mono text-amber-400 tabular-nums">{reviewThreshold} / 100</span>
            </div>
            <input
              id="review-threshold"
              type="range"
              min={5}
              max={90}
              value={reviewThreshold}
              onChange={(e) => {
                setMode('custom');
                setReviewThreshold(Number(e.target.value));
              }}
              className="w-full accent-amber-400"
            />
            <p className="text-[11px] text-slate-400">
              Scores at or above {reviewThreshold} and below {blockThreshold} are held for review.
            </p>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs">
              <label htmlFor="block-threshold" className="text-slate-200 font-medium">
                Block Threshold (HIGH RISK / BLOCKED)
              </label>
              <span className="font-mono text-rose-400 tabular-nums">{blockThreshold} / 100</span>
            </div>
            <input
              id="block-threshold"
              type="range"
              min={15}
              max={100}
              value={blockThreshold}
              onChange={(e) => {
                setMode('custom');
                setBlockThreshold(Number(e.target.value));
              }}
              className="w-full accent-rose-500"
            />
            <p className="text-[11px] text-slate-400">
              Scores at or above {blockThreshold} are blocked server-side and never forwarded or released.
            </p>
          </div>
        </div>

        <div className="space-y-3 pt-2 hairline-t">
          <label className="flex items-center gap-3 text-xs text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={blockCriticalSecrets}
              onChange={(e) => setBlockCriticalSecrets(e.target.checked)}
              className="rounded border-slate-600 bg-[#101827] text-cyan-500"
            />
            <span>
              <strong>Block critical secrets immediately:</strong> Automatically escalate prompts/outputs containing API keys, SSNs, or payment cards to <span className="font-mono text-rose-400">BLOCK</span> even if total risk score is below {blockThreshold}.
            </span>
          </label>
          <label className="flex items-center gap-3 text-xs text-slate-300 cursor-not-allowed opacity-90">
            <input
              type="checkbox"
              checked={true}
              disabled
              onChange={() => setAutoRedact(true)}
              className="rounded border-slate-600 bg-[#101827] text-cyan-500"
            />
            <span>
              <strong>Privacy-first redaction (always enforced):</strong> Detected PII and credentials are automatically masked prior to LLM forwarding and audit logging. Unredacted secrets are never persisted or transmitted externally.
            </span>
          </label>
        </div>

        {policyError && (
          <p role="alert" className="text-xs text-rose-400">
            {policyError}
          </p>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
          <span className="text-xs text-slate-400">
            {savedBanner ? (
              <span className="inline-flex items-center gap-1.5 text-emerald-400 font-medium">
                <Check className="w-3.5 h-3.5" />
                Policy saved and active on backend.
              </span>
            ) : (
              policy?.description
            )}
          </span>
          <button
            type="submit"
            disabled={savingPolicy}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 transition-colors whitespace-nowrap"
          >
            <Save className="w-3.5 h-3.5" />
            {savingPolicy ? 'Saving…' : 'Save Active Policy'}
          </button>
        </div>
      </form>

      {/* SYSTEM HEALTH MONITOR */}
      <div className="p-6 rounded-xl surface-panel space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4 pb-4 hairline-b">
          <div>
            <h2 className="text-base font-semibold text-slate-100">System Health Monitor</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Live diagnostic probes across frontend round-trip, Express API, rule engine self-test, local storage writability, and LLM provider configuration.
            </p>
          </div>
          <button
            type="button"
            onClick={loadHealth}
            disabled={healthLoading}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium text-slate-200 bg-[#1B263B] border border-slate-700/60 hover:bg-[#22304A] disabled:opacity-50 transition-colors whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${healthLoading ? 'animate-spin' : ''}`} />
            Run Live Check
          </button>
        </div>

        {healthError ? (
          <div
            role="alert"
            className="p-4 rounded-lg bg-rose-950/40 border border-rose-500/40 text-xs text-rose-200 space-y-1"
          >
            <p className="font-semibold text-rose-400">Status: ERROR — Backend Unreachable</p>
            <p>{healthError}</p>
          </div>
        ) : health ? (
          <div className="space-y-5">
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
              <div className="p-4 rounded-lg bg-[#0B1220] border border-slate-800 space-y-1">
                <span className="text-slate-400">Overall Status</span>
                <p className={`font-mono text-lg font-semibold uppercase ${getHealthTextClass(health.overallStatus)}`}>
                  {health.overallStatus}
                </p>
                <span className="text-[11px] font-mono text-slate-500 tabular-nums">
                  {formatDateTime(health.checkedAt)}
                </span>
              </div>

              <div className="p-4 rounded-lg bg-[#0B1220] border border-slate-800 space-y-1">
                <span className="text-slate-400">Frontend ↔ API RTT</span>
                <p className="font-mono text-lg font-semibold text-cyan-400 tabular-nums">
                  {frontendRttMs !== null ? `${frontendRttMs} ms` : '—'}
                </p>
                <span className="text-[11px] text-slate-500">Live fetch round-trip</span>
              </div>

              <div className="p-4 rounded-lg bg-[#0B1220] border border-slate-800 space-y-1">
                <span className="text-slate-400">Backend Uptime / RAM</span>
                <p className="font-mono text-lg font-semibold text-slate-100 tabular-nums">
                  {health.uptimeSeconds}s · {health.memoryRssMb} MB
                </p>
                <span className="text-[11px] font-mono text-slate-500">{health.nodeVersion}</span>
              </div>

              <div className="p-4 rounded-lg bg-[#0B1220] border border-slate-800 space-y-1">
                <span className="text-slate-400">API Rate Limiter</span>
                <p className="font-mono text-lg font-semibold text-violet-400 tabular-nums">
                  {health.rateLimiter.apiWindowRequests} / {health.rateLimiter.apiMaxPerMinute}
                </p>
                <span className="text-[11px] font-mono text-slate-500 tabular-nums">
                  req/min · LLM max {health.rateLimiter.llmMaxPerMinute}/min
                </span>
              </div>
            </div>

            <div className="divide-y divide-slate-800/80 border-t border-b border-slate-800/80 text-xs">
              {/* Frontend Client Row */}
              <div className="py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="space-y-0.5">
                  <p className="font-semibold text-slate-100">Frontend SPA Client (React + Vite)</p>
                  <p className="text-slate-400">
                    Mounted and communicating with Express API ({frontendRttMs} ms RTT)
                  </p>
                </div>
                <span className="font-mono font-semibold uppercase text-emerald-400 shrink-0">
                  HEALTHY
                </span>
              </div>

              {/* Backend Subsystem Rows */}
              {health.subsystems.map((sub) => (
                <div
                  key={sub.name}
                  className="py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                >
                  <div className="space-y-0.5">
                    <p className="font-semibold text-slate-100">{sub.name}</p>
                    <p className="text-slate-400">{sub.detail}</p>
                  </div>
                  <div className="flex items-center gap-3 shrink-0 font-mono">
                    {typeof sub.latencyMs === 'number' && (
                      <span className="text-slate-500 tabular-nums">{sub.latencyMs} ms</span>
                    )}
                    <span className={`font-semibold uppercase ${getHealthTextClass(sub.status)}`}>
                      {sub.status}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <div className="h-32 rounded-lg bg-[#0B1220] animate-pulse" />
        )}
      </div>
    </div>
  );
}
