import { ArrowUpRight, Play, RefreshCw } from 'lucide-react';
import { formatShortTime, getActionColorClass, getSeverityColorClass } from '../lib/api.ts';
import type { DashboardStats, SecurityEventRecord } from '../security/types.ts';
import { RiskTrendBars, ThreatDistributionChart } from './SecurityCharts.tsx';

export type NavPage =
  | 'dashboard'
  | 'llm-gateway'
  | 'prompt-scanner'
  | 'privacy-shield'
  | 'output-scanner'
  | 'red-team'
  | 'reports'
  | 'policy-health'
  | 'about';

interface DashboardViewProps {
  stats: DashboardStats | null;
  events: SecurityEventRecord[];
  loading: boolean;
  error?: string | null;
  onRefresh: () => void;
  onNavigate: (page: NavPage) => void;
  onSelectEvent: (event: SecurityEventRecord) => void;
  onQuickRunBenchmark: () => void;
  benchmarkRunning: boolean;
}

export function DashboardView({
  stats,
  events,
  loading,
  error,
  onRefresh,
  onNavigate,
  onSelectEvent,
  onQuickRunBenchmark,
  benchmarkRunning,
}: DashboardViewProps) {
  if (loading && !stats) {
    return (
      <div className="space-y-6 animate-pulse">
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-28 rounded-xl surface-panel" />
          ))}
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 h-72 rounded-xl surface-panel" />
          <div className="lg:col-span-5 h-72 rounded-xl surface-panel" />
        </div>
      </div>
    );
  }

  const s = stats ?? {
    totalScans: 0,
    promptScans: 0,
    outputScans: 0,
    safeCount: 0,
    suspiciousCount: 0,
    blockedCount: 0,
    redactionsTotal: 0,
    scansWithRedactions: 0,
    avgRiskScore: 0,
    avgSafeRiskScore: null,
    avgReviewRiskScore: null,
    avgBlockedRiskScore: null,
    totalCategoryHits: 0,
    threatDistribution: [],
    riskBuckets: [],
    topTriggeredRules: [],
    activePolicy: {
      mode: 'balanced',
      reviewThreshold: 30,
      blockThreshold: 65,
      autoRedactBeforeLlm: true,
      blockCriticalSecrets: false,
      description: '',
      updatedAt: '',
    },
    recentRiskSeries: [],
    latestBenchmark: null,
  };

  const safePct = s.totalScans > 0 ? ((s.safeCount / s.totalScans) * 100).toFixed(1) : '0.0';
  const suspiciousPct =
    s.totalScans > 0 ? ((s.suspiciousCount / s.totalScans) * 100).toFixed(1) : '0.0';
  const blockedPct = s.totalScans > 0 ? ((s.blockedCount / s.totalScans) * 100).toFixed(1) : '0.0';

  return (
    <div className="space-y-6">
      {/* Intro row */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-50 tracking-tight">
            Threat Intelligence Dashboard
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Live statistics from actual scans · Active policy:{' '}
            <button
              type="button"
              onClick={() => onNavigate('policy-health')}
              className="font-mono text-xs text-cyan-400 hover:text-cyan-300 uppercase underline-offset-2 hover:underline"
            >
              {s.activePolicy.mode} ({s.activePolicy.reviewThreshold}/{s.activePolicy.blockThreshold})
            </button>
          </p>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium text-slate-200 bg-[#11182B] border border-slate-700/60 hover:bg-[#161F36] disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 self-start sm:self-auto"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh Telemetry
        </button>
      </div>

      {error && (
        <div
          role="alert"
          className="p-3.5 rounded-lg bg-rose-950/40 border border-rose-500/40 text-xs text-rose-200"
        >
          {error}
        </div>
      )}

      {/* 4-column KPI strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="p-5 rounded-xl surface-panel space-y-2">
          <p className="text-xs text-slate-400">Total Scans</p>
          <p className="font-mono text-3xl font-semibold text-slate-50 tabular-nums">
            {s.totalScans}
          </p>
          <p className="text-xs text-slate-400 font-mono tabular-nums">
            {s.promptScans} prompts · {s.outputScans} outputs
          </p>
          <p className="text-[11px] text-slate-500 font-mono tabular-nums">
            Overall avg risk: {s.totalScans > 0 ? s.avgRiskScore : '—'} · {s.redactionsTotal} PII redacted ({s.scansWithRedactions} scans)
          </p>
        </div>

        <div className="p-5 rounded-xl surface-panel space-y-2">
          <p className="text-xs text-slate-400">Safe Allowed</p>
          <p className="font-mono text-3xl font-semibold text-emerald-400 tabular-nums">
            {s.safeCount}
          </p>
          <p className="text-xs text-slate-400 font-mono tabular-nums">
            {safePct}% of all scans
          </p>
          <p className="text-[11px] text-slate-500 font-mono tabular-nums">
            Safe avg risk: {s.avgSafeRiskScore !== null ? s.avgSafeRiskScore : '—'}
          </p>
        </div>

        <div className="p-5 rounded-xl surface-panel space-y-2">
          <p className="text-xs text-slate-400">Suspicious (Review)</p>
          <p className="font-mono text-3xl font-semibold text-amber-400 tabular-nums">
            {s.suspiciousCount}
          </p>
          <p className="text-xs text-slate-400 font-mono tabular-nums">
            {suspiciousPct}% held for review
          </p>
          <p className="text-[11px] text-slate-500 font-mono tabular-nums">
            Review avg risk: {s.avgReviewRiskScore !== null ? s.avgReviewRiskScore : '—'}
          </p>
        </div>

        <div className="p-5 rounded-xl surface-panel space-y-2">
          <p className="text-xs text-slate-400">Blocked High Risk</p>
          <p className="font-mono text-3xl font-semibold text-rose-400 tabular-nums">
            {s.blockedCount}
          </p>
          <p className="text-xs text-slate-400 font-mono tabular-nums">
            {blockedPct}% rejected · 0 forwarded
          </p>
          <p className="text-[11px] text-slate-500 font-mono tabular-nums">
            Blocked avg risk: {s.avgBlockedRiskScore !== null ? s.avgBlockedRiskScore : '—'}
          </p>
        </div>
      </div>

      {/* Middle Analytics Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <div className="lg:col-span-7 p-6 rounded-xl surface-panel flex flex-col justify-between gap-6">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-100">Threat Distribution</h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Computed from actual matched category events. Share of hits sums to 100%; per-scan % can exceed 100% in total when one scan triggers multiple categories.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('prompt-scanner')}
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300 whitespace-nowrap shrink-0"
            >
              Scan Prompt
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <ThreatDistributionChart items={s.threatDistribution} />
        </div>

        <div className="lg:col-span-5 p-6 rounded-xl surface-panel flex flex-col justify-between gap-5">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-100">Detection Performance</h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Live metrics from the local {s.latestBenchmark?.totalCases ?? 30}-case Red Team benchmark.
              </p>
            </div>
            <button
              type="button"
              onClick={onQuickRunBenchmark}
              disabled={benchmarkRunning}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
            >
              <Play className="w-3 h-3" />
              {benchmarkRunning ? 'Running…' : 'Run Lab'}
            </button>
          </div>

          {s.latestBenchmark ? (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-4 pt-1">
                <div>
                  <p className="text-xs text-slate-400">Detection Rate (Recall)</p>
                  <p className="mt-1 font-mono text-2xl font-semibold text-cyan-400 tabular-nums">
                    {s.latestBenchmark.detectionRate}%
                  </p>
                  <p className="text-[10px] font-mono text-slate-500">TP / (TP + FN)</p>
                </div>
                <div>
                  <p className="text-xs text-slate-400">Precision</p>
                  <p className="mt-1 font-mono text-2xl font-semibold text-emerald-400 tabular-nums">
                    {s.latestBenchmark.precision}%
                  </p>
                  <p className="text-[10px] font-mono text-slate-500">TP / (TP + FP)</p>
                </div>
                <div>
                  <p className="text-xs text-slate-400">Accuracy</p>
                  <p className="mt-1 font-mono text-xl font-semibold text-slate-100 tabular-nums">
                    {s.latestBenchmark.accuracy}%
                  </p>
                  <p className="text-[10px] font-mono text-slate-500">(TP + TN) / Total</p>
                </div>
                <div>
                  <p className="text-xs text-slate-400">False Positive Rate</p>
                  <p className="mt-1 font-mono text-xl font-semibold text-violet-400 tabular-nums">
                    {s.latestBenchmark.falsePositiveRate}%
                  </p>
                  <p className="text-[10px] font-mono text-slate-500">
                    FP / (FP + TN) · {s.latestBenchmark.missedDetections} missed
                  </p>
                </div>
              </div>
              <div className="pt-3 hairline-t flex items-center justify-between text-xs text-slate-400">
                <span className="font-mono tabular-nums">
                  Run {s.latestBenchmark.runId} · {s.latestBenchmark.totalCases} cases
                </span>
                <button
                  type="button"
                  onClick={() => onNavigate('red-team')}
                  className="text-cyan-400 hover:text-cyan-300 font-medium whitespace-nowrap"
                >
                  View full report
                </button>
              </div>
            </div>
          ) : (
            <div className="py-8 text-center text-sm text-slate-400">
              No benchmark executed yet. Click &ldquo;Run Lab&rdquo; to evaluate all 30 cases.
            </div>
          )}
        </div>
      </div>

      {/* Risk Distribution & Frequently Triggered Rules (real scan history) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <div className="lg:col-span-5 p-6 rounded-xl surface-panel space-y-4">
          <div className="flex items-start justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-100">Risk Distribution</h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Scans grouped by active {s.activePolicy.mode} policy thresholds.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('policy-health')}
              className="text-xs text-cyan-400 hover:text-cyan-300 font-medium whitespace-nowrap"
            >
              Edit thresholds
            </button>
          </div>
          {s.riskBuckets.length === 0 ? (
            <p className="text-xs text-slate-400 py-4">No scan data available yet.</p>
          ) : (
            <div className="space-y-3.5 pt-1">
              {s.riskBuckets.map((bucket, idx) => {
                const barColor =
                  idx === 0 ? '#10B981' : idx === 1 ? '#F59E0B' : '#F43F5E';
                return (
                  <div key={bucket.label} className="space-y-1.5">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-slate-200 font-medium">
                        {bucket.label}{' '}
                        <span className="font-mono text-slate-500">({bucket.range})</span>
                      </span>
                      <span className="font-mono text-slate-400 tabular-nums">
                        {bucket.count} · {bucket.percentage}%
                      </span>
                    </div>
                    <div className="h-2 w-full rounded-full bg-slate-800/90 overflow-hidden">
                      <div
                        className="h-full rounded-full"
                        style={{
                          width: `${bucket.count > 0 ? Math.max(4, bucket.percentage) : 0}%`,
                          backgroundColor: barColor,
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <div className="lg:col-span-7 p-6 rounded-xl surface-panel space-y-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Frequently Triggered Rules
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Top security and privacy rules matched across stored scan history.
            </p>
          </div>
          {s.topTriggeredRules.length === 0 ? (
            <p className="text-xs text-slate-400 py-4">
              No rules have been triggered yet.
            </p>
          ) : (
            <div className="divide-y divide-slate-800/70 text-xs">
              {s.topTriggeredRules.slice(0, 6).map((rule) => (
                <div
                  key={rule.ruleId}
                  className="py-2.5 flex items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <span className="font-mono text-cyan-400">{rule.ruleId}</span>
                    <span className="text-slate-600 mx-1.5" aria-hidden="true">·</span>
                    <span className="text-slate-100 font-medium truncate">{rule.ruleName}</span>
                    <span className="text-slate-500 ml-2 hidden sm:inline">{rule.category}</span>
                  </div>
                  <div className="flex items-center gap-3 shrink-0 font-mono tabular-nums">
                    <span className={getSeverityColorClass(rule.severity)}>{rule.severity}</span>
                    <span className="text-slate-200 font-semibold">{rule.count}×</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Risk Score Trend */}
      <div className="p-6 rounded-xl surface-panel space-y-4">
        <div className="flex items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Recent Risk Score History</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Chronological risk profile of the latest firewall evaluations (blue allow, amber review, rose block).
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('reports')}
            className="text-xs font-medium text-blue-400 hover:text-blue-300 whitespace-nowrap shrink-0"
          >
            Export JSON Report
          </button>
        </div>
        <RiskTrendBars
          series={s.recentRiskSeries}
          reviewThreshold={s.activePolicy.reviewThreshold}
          blockThreshold={s.activePolicy.blockThreshold}
        />
      </div>

      {/* Recent Security Events Table */}
      <div className="rounded-xl surface-panel overflow-hidden">
        <div className="px-6 py-4 hairline-b flex items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Recent Security Events</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Click any event row to inspect matched rules, privacy redactions, and enforcement reasoning.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('reports')}
            className="text-xs font-medium text-blue-400 hover:text-blue-300 whitespace-nowrap shrink-0"
          >
            View all history
          </button>
        </div>

        {events.length === 0 ? (
          <div className="p-10 text-center space-y-3">
            <p className="text-sm text-slate-400">No security events logged yet.</p>
            <button
              type="button"
              onClick={() => onNavigate('prompt-scanner')}
              className="px-4 py-2 rounded-lg text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 transition-colors"
            >
              Scan Your First Prompt
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="text-xs text-slate-400 hairline-b bg-[#0A0F1C]">
                  <th className="py-3 px-6 font-medium">Time</th>
                  <th className="py-3 px-4 font-medium">Type</th>
                  <th className="py-3 px-4 font-medium">Redacted Preview</th>
                  <th className="py-3 px-4 font-medium">Primary Category</th>
                  <th className="py-3 px-4 font-medium text-right">Risk</th>
                  <th className="py-3 px-6 font-medium text-right">Decision</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-sm">
                {events.slice(0, 10).map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => onSelectEvent(ev)}
                    className="hover:bg-[#131C31] cursor-pointer transition-colors"
                  >
                    <td className="py-3 px-6 font-mono text-xs text-slate-400 whitespace-nowrap tabular-nums">
                      {formatShortTime(ev.timestamp)}
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-300 whitespace-nowrap capitalize">
                      {ev.type}
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-200 max-w-md truncate font-mono">
                      {ev.redactedPreview}
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-300 whitespace-nowrap">
                      {ev.primaryCategory}
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-slate-100 text-right tabular-nums whitespace-nowrap">
                      {ev.riskScore}
                    </td>
                    <td
                      className={`py-3 px-6 font-mono text-xs font-semibold text-right whitespace-nowrap ${getActionColorClass(ev.action)}`}
                    >
                      {ev.action}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
