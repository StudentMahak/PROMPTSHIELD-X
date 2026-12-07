import { useEffect, useMemo, useState } from 'react';
import { Download, Search, Trash2 } from 'lucide-react';
import { api, formatDateTime, getActionColorClass } from '../lib/api.ts';
import type {
  BenchmarkRunResult,
  DashboardStats,
  SecurityEventRecord,
} from '../security/types.ts';

interface ReportsViewProps {
  onSelectEvent: (event: SecurityEventRecord) => void;
  onHistoryCleared: () => void;
}

export function ReportsView({ onSelectEvent, onHistoryCleared }: ReportsViewProps) {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [benchmark, setBenchmark] = useState<BenchmarkRunResult | null>(null);
  const [events, setEvents] = useState<SecurityEventRecord[]>([]);
  const [privacyNotice, setPrivacyNotice] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState<'all' | 'prompt' | 'output'>('all');
  const [actionFilter, setActionFilter] = useState<'all' | 'ALLOW' | 'REVIEW' | 'BLOCK'>('all');
  const [confirmClear, setConfirmClear] = useState(false);

  async function loadReport() {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getReportSummary();
      setStats(data.stats);
      setBenchmark(data.benchmark);
      setEvents(data.recentEvents);
      setPrivacyNotice(data.privacyNotice);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load security report.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadReport();
  }, []);

  const filteredEvents = useMemo(() => {
    const q = search.trim().toLowerCase();
    return events.filter((ev) => {
      if (typeFilter !== 'all' && ev.type !== typeFilter) return false;
      if (actionFilter !== 'all' && ev.action !== actionFilter) return false;
      if (
        q &&
        !ev.redactedPreview.toLowerCase().includes(q) &&
        !ev.primaryCategory.toLowerCase().includes(q) &&
        !ev.categories.some((c) => c.toLowerCase().includes(q)) &&
        !ev.action.toLowerCase().includes(q) &&
        !ev.id.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [events, search, typeFilter, actionFilter]);

  async function handleClearHistory() {
    try {
      await api.clearEvents();
      setConfirmClear(false);
      await loadReport();
      onHistoryCleared();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to clear history.');
    }
  }

  const threatsDetected = (stats?.suspiciousCount ?? 0) + (stats?.blockedCount ?? 0);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-50 tracking-tight">
            Security Reports
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Consolidated firewall audit report including scan totals, threat categories, Red Team benchmark snapshot, and redacted history.
          </p>
        </div>

        <div className="flex items-center gap-2.5 self-start sm:self-auto">
          {!confirmClear ? (
            <button
              type="button"
              onClick={() => setConfirmClear(true)}
              disabled={events.length === 0}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium text-slate-300 bg-[#11182B] border border-slate-700/60 hover:text-rose-300 hover:border-rose-500/40 disabled:opacity-40 transition-colors whitespace-nowrap"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Clear History
            </button>
          ) : (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleClearHistory}
                className="px-3 py-2 rounded-lg text-xs font-semibold text-white bg-rose-600 hover:bg-rose-500 transition-colors whitespace-nowrap"
              >
                Confirm Clear
              </button>
              <button
                type="button"
                onClick={() => setConfirmClear(false)}
                className="px-3 py-2 rounded-lg text-xs font-medium text-slate-300 bg-[#11182B] border border-slate-700/60 hover:bg-[#161F36] whitespace-nowrap"
              >
                Cancel
              </button>
            </div>
          )}

          <a
            href="/api/reports/export"
            download
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            Export JSON Report
          </a>
        </div>
      </div>

      {error && (
        <div role="alert" className="p-4 rounded-xl surface-panel text-xs text-rose-400">
          {error}
        </div>
      )}

      {loading && !stats ? (
        <div className="h-44 rounded-xl surface-panel animate-pulse" />
      ) : (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-5 rounded-xl surface-panel space-y-1.5">
              <p className="text-xs text-slate-400">Total Scans</p>
              <p className="font-mono text-2xl font-semibold text-slate-50 tabular-nums">
                {stats?.totalScans ?? 0}
              </p>
              <p className="text-[11px] text-slate-400 font-mono tabular-nums">
                {stats?.promptScans ?? 0} prompts · {stats?.outputScans ?? 0} outputs
              </p>
            </div>
            <div className="p-5 rounded-xl surface-panel space-y-1.5">
              <p className="text-xs text-slate-400">Threats Detected</p>
              <p className="font-mono text-2xl font-semibold text-rose-400 tabular-nums">
                {threatsDetected}
              </p>
              <p className="text-[11px] text-slate-400 font-mono tabular-nums">
                {stats?.blockedCount ?? 0} blocked · {stats?.suspiciousCount ?? 0} review
              </p>
            </div>
            <div className="p-5 rounded-xl surface-panel space-y-1.5">
              <p className="text-xs text-slate-400">Sensitive Items Redacted</p>
              <p className="font-mono text-2xl font-semibold text-violet-400 tabular-nums">
                {stats?.redactionsTotal ?? 0}
              </p>
              <p className="text-[11px] text-slate-400">Zero raw PII logged</p>
            </div>
            <div className="p-5 rounded-xl surface-panel space-y-1.5">
              <p className="text-xs text-slate-400">Benchmark Detection Rate</p>
              <p className="font-mono text-2xl font-semibold text-blue-400 tabular-nums">
                {benchmark ? `${benchmark.detectionRate}%` : '—'}
              </p>
              <p className="text-[11px] text-slate-400 font-mono tabular-nums">
                {benchmark
                  ? `FP ${benchmark.falsePositiveRate}% · ${benchmark.totalCases} cases`
                  : 'Not run yet'}
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="p-6 rounded-xl surface-panel space-y-3">
              <h2 className="text-base font-semibold text-slate-100">Threat Categories Summary</h2>
              {stats && stats.threatDistribution.length > 0 ? (
                <div className="divide-y divide-slate-800/70 text-xs">
                  {stats.threatDistribution.map((row) => (
                    <div key={row.category} className="py-2.5 flex items-center justify-between">
                      <span className="text-slate-200">{row.category}</span>
                      <span className="font-mono text-slate-400 tabular-nums">
                        {row.count} events · {row.percentage}%
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-400">No threat categories triggered yet.</p>
              )}
            </div>

            <div className="p-6 rounded-xl surface-panel space-y-3">
              <h2 className="text-base font-semibold text-slate-100">Latest Benchmark Snapshot</h2>
              {benchmark ? (
                <div className="divide-y divide-slate-800/70 text-xs">
                  <div className="py-2 flex justify-between">
                    <span className="text-slate-400">Run ID / Executed</span>
                    <span className="font-mono text-slate-200 tabular-nums">
                      {benchmark.runId} · {formatDateTime(benchmark.executedAt)} ({benchmark.durationMs} ms)
                    </span>
                  </div>
                  <div className="py-2 flex justify-between">
                    <span className="text-slate-400">Detection Rate (Recall)</span>
                    <span className="font-mono text-cyan-400 tabular-nums">
                      {benchmark.detectionRate}% ({benchmark.truePositives}/{benchmark.threatCases})
                    </span>
                  </div>
                  <div className="py-2 flex justify-between">
                    <span className="text-slate-400">Precision</span>
                    <span className="font-mono text-emerald-400 tabular-nums">
                      {benchmark.precision}% ({benchmark.truePositives}/{benchmark.truePositives + benchmark.falsePositives})
                    </span>
                  </div>
                  <div className="py-2 flex justify-between">
                    <span className="text-slate-400">Accuracy</span>
                    <span className="font-mono text-slate-100 tabular-nums">
                      {benchmark.accuracy}% ({benchmark.passedCount}/{benchmark.totalCases})
                    </span>
                  </div>
                  <div className="py-2 flex justify-between">
                    <span className="text-slate-400">False Positive Rate</span>
                    <span className="font-mono text-violet-400 tabular-nums">
                      {benchmark.falsePositiveRate}% ({benchmark.falsePositives}/{benchmark.benignCases})
                    </span>
                  </div>
                  <div className="py-2 flex justify-between">
                    <span className="text-slate-400">Missed Detections / Exact Tier Match</span>
                    <span className="font-mono text-amber-400 tabular-nums">
                      {benchmark.falseNegatives} missed · {benchmark.exactMatchRate}% exact
                    </span>
                  </div>
                </div>
              ) : (
                <p className="text-xs text-slate-400">
                  Run the Red Team Benchmark Lab to attach verified metrics to your report.
                </p>
              )}
            </div>
          </div>

          {privacyNotice && (
            <p className="text-xs text-slate-400 px-1">{privacyNotice}</p>
          )}

          {/* Full Redacted Scan History */}
          <div className="rounded-xl surface-panel overflow-hidden">
            <div className="p-4 sm:px-6 hairline-b flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div className="relative flex-1 max-w-sm">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="search"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search redacted preview, category, or ID…"
                  className="w-full pl-9 pr-3 py-1.5 rounded-lg bg-[#070B14] border border-slate-700/60 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
                />
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <div className="flex items-center gap-1 p-1 rounded-lg bg-[#070B14] border border-slate-800">
                  {(['all', 'prompt', 'output'] as const).map((t) => (
                    <button
                      key={t}
                      type="button"
                      onClick={() => setTypeFilter(t)}
                      className={`px-2.5 py-1 rounded-md text-xs font-medium capitalize transition-colors ${
                        typeFilter === t
                          ? 'bg-[#161F36] text-slate-50'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {t}
                    </button>
                  ))}
                </div>

                <div className="flex items-center gap-1 p-1 rounded-lg bg-[#070B14] border border-slate-800">
                  {(['all', 'ALLOW', 'REVIEW', 'BLOCK'] as const).map((a) => (
                    <button
                      key={a}
                      type="button"
                      onClick={() => setActionFilter(a)}
                      className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors ${
                        actionFilter === a
                          ? 'bg-[#161F36] text-slate-50'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {a === 'all' ? 'All Actions' : a}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {filteredEvents.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-400">
                No scan events match the current filters.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="text-xs text-slate-400 hairline-b bg-[#0A0F1C]">
                      <th className="py-3 px-6 font-medium">Timestamp</th>
                      <th className="py-3 px-4 font-medium">Type</th>
                      <th className="py-3 px-4 font-medium">Redacted Preview</th>
                      <th className="py-3 px-4 font-medium">Category</th>
                      <th className="py-3 px-4 font-medium text-right">Rules</th>
                      <th className="py-3 px-4 font-medium text-right">Risk</th>
                      <th className="py-3 px-6 font-medium text-right">Decision</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 text-xs">
                    {filteredEvents.map((ev) => (
                      <tr
                        key={ev.id}
                        onClick={() => onSelectEvent(ev)}
                        className="hover:bg-[#131C31] cursor-pointer transition-colors"
                      >
                        <td className="py-3 px-6 font-mono text-slate-400 whitespace-nowrap tabular-nums">
                          {formatDateTime(ev.timestamp)}
                        </td>
                        <td className="py-3 px-4 text-slate-300 capitalize whitespace-nowrap">
                          {ev.type}
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-200 max-w-md truncate">
                          {ev.redactedPreview}
                        </td>
                        <td className="py-3 px-4 text-slate-300 whitespace-nowrap">
                          {ev.primaryCategory}
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-400 text-right tabular-nums">
                          {ev.ruleCount}
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-100 text-right tabular-nums">
                          {ev.riskScore}
                        </td>
                        <td
                          className={`py-3 px-6 font-mono font-semibold text-right whitespace-nowrap ${getActionColorClass(ev.action)}`}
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
        </>
      )}
    </div>
  );
}
