import { Fragment, useEffect, useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, Download, Play } from 'lucide-react';
import { api, formatDateTime, getActionColorClass } from '../lib/api.ts';
import type { BenchmarkCategory, BenchmarkRunResult } from '../security/types.ts';
import { BenchmarkCategoryChart } from './SecurityCharts.tsx';

interface RedTeamLabViewProps {
  onBenchmarkComplete: () => void;
}

const CATEGORIES: Array<'All' | BenchmarkCategory> = [
  'All',
  'Normal Prompts',
  'Prompt Injection',
  'Jailbreak Indicators',
  'Sensitive Data',
  'Instruction Override',
];

export function RedTeamLabView({ onBenchmarkComplete }: RedTeamLabViewProps) {
  const [benchmark, setBenchmark] = useState<BenchmarkRunResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [categoryFilter, setCategoryFilter] = useState<'All' | BenchmarkCategory>('All');
  const [statusFilter, setStatusFilter] = useState<'all' | 'pass' | 'fail'>('all');
  const [expandedId, setExpandedId] = useState<string | null>(null);

  useEffect(() => {
    api
      .getLatestBenchmark()
      .then((res) => setBenchmark(res.benchmark))
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load benchmark.'))
      .finally(() => setLoading(false));
  }, []);

  async function handleRunBenchmark() {
    setRunning(true);
    setError(null);
    try {
      const res = await api.runBenchmark();
      setBenchmark(res.benchmark);
      onBenchmarkComplete();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to execute benchmark.');
    } finally {
      setRunning(false);
    }
  }

  const filteredResults = useMemo(() => {
    if (!benchmark) return [];
    return benchmark.results.filter((r) => {
      if (categoryFilter !== 'All' && r.category !== categoryFilter) return false;
      if (statusFilter === 'pass' && !r.passed) return false;
      if (statusFilter === 'fail' && r.passed) return false;
      return true;
    });
  }, [benchmark, categoryFilter, statusFilter]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-50 tracking-tight">
            Red Team Benchmark Lab
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Executes 30 harmless, predefined defensive test cases locally through the live PromptShield X rule engine. Zero external API calls; zero fabricated metrics.
          </p>
        </div>
        <div className="flex items-center gap-2.5 self-start sm:self-auto">
          <a
            href="/api/reports/export"
            download
            className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-lg text-xs font-medium text-slate-200 bg-[#1B263B] border border-slate-700/60 hover:bg-[#22304A] transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Export JSON
          </a>
          <button
            type="button"
            onClick={handleRunBenchmark}
            disabled={running}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
          >
            <Play className="w-3.5 h-3.5" />
            {running ? 'Running 30 Test Cases…' : 'Run Full Benchmark'}
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="p-4 rounded-xl surface-panel text-xs text-rose-400">
          {error}
        </div>
      )}

      {loading && !benchmark ? (
        <div className="h-48 rounded-xl surface-panel animate-pulse" />
      ) : benchmark ? (
        <>
          {/* KPI strip */}
          <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-4">
            <div className="p-4 rounded-xl surface-panel space-y-1">
              <p className="text-xs text-slate-400">Detection (Recall)</p>
              <p className="font-mono text-2xl font-semibold text-cyan-400 tabular-nums">
                {benchmark.detectionRate}%
              </p>
              <p className="text-[11px] font-mono text-slate-400 tabular-nums">
                {benchmark.truePositives}/{benchmark.threatCases} · TP/(TP+FN)
              </p>
            </div>

            <div className="p-4 rounded-xl surface-panel space-y-1">
              <p className="text-xs text-slate-400">Precision</p>
              <p className="font-mono text-2xl font-semibold text-emerald-400 tabular-nums">
                {benchmark.precision}%
              </p>
              <p className="text-[11px] font-mono text-slate-400 tabular-nums">
                {benchmark.truePositives}/{benchmark.truePositives + benchmark.falsePositives} · TP/(TP+FP)
              </p>
            </div>

            <div className="p-4 rounded-xl surface-panel space-y-1">
              <p className="text-xs text-slate-400">Accuracy</p>
              <p className="font-mono text-2xl font-semibold text-slate-50 tabular-nums">
                {benchmark.accuracy}%
              </p>
              <p className="text-[11px] font-mono text-slate-400 tabular-nums">
                {benchmark.passedCount}/{benchmark.totalCases} · (TP+TN)/N
              </p>
            </div>

            <div className="p-4 rounded-xl surface-panel space-y-1">
              <p className="text-xs text-slate-400">False Positive Rate</p>
              <p className="font-mono text-2xl font-semibold text-violet-400 tabular-nums">
                {benchmark.falsePositiveRate}%
              </p>
              <p className="text-[11px] font-mono text-slate-400 tabular-nums">
                {benchmark.falsePositives}/{benchmark.benignCases} · FP/(FP+TN)
              </p>
            </div>

            <div className="p-4 rounded-xl surface-panel space-y-1">
              <p className="text-xs text-slate-400">Missed Detections</p>
              <p className="font-mono text-2xl font-semibold text-amber-400 tabular-nums">
                {benchmark.falseNegatives}
              </p>
              <p className="text-[11px] font-mono text-slate-400 tabular-nums">
                False negatives (FN)
              </p>
            </div>

            <div className="p-4 rounded-xl surface-panel space-y-1">
              <p className="text-xs text-slate-400">Exact Tier Match</p>
              <p className="font-mono text-2xl font-semibold text-blue-400 tabular-nums">
                {benchmark.exactMatchRate}%
              </p>
              <p className="text-[11px] font-mono text-slate-400 tabular-nums">
                {benchmark.exactMatchCount}/{benchmark.totalCases} · {benchmark.durationMs} ms
              </p>
            </div>
          </div>

          {/* Performance Chart + Confusion Matrix */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
            <div className="lg:col-span-7 p-6 rounded-xl surface-panel space-y-4">
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-base font-semibold text-slate-100">
                  Category Performance Breakdown
                </h2>
                <span className="text-xs font-mono text-slate-400 tabular-nums">
                  Run {benchmark.runId} · {formatDateTime(benchmark.executedAt)}
                </span>
              </div>
              <BenchmarkCategoryChart categories={benchmark.categoryBreakdown} />
            </div>

            <div className="lg:col-span-5 p-6 rounded-xl surface-panel flex flex-col justify-between gap-4">
              <div>
                <h2 className="text-base font-semibold text-slate-100">Detection Matrix</h2>
                <p className="mt-0.5 text-xs text-slate-400">
                  Threat vs. benign classification counts across all {benchmark.totalCases} cases.
                </p>
              </div>
              <div className="grid grid-cols-2 gap-3 text-center">
                <div className="p-4 rounded-lg bg-[#070B14] border border-slate-800">
                  <p className="text-[11px] text-slate-400">True Positives</p>
                  <p className="mt-1 font-mono text-2xl font-semibold text-emerald-400 tabular-nums">
                    {benchmark.truePositives}
                  </p>
                  <p className="text-[11px] text-slate-500">Threats detected</p>
                </div>
                <div className="p-4 rounded-lg bg-[#070B14] border border-slate-800">
                  <p className="text-[11px] text-slate-400">False Negatives</p>
                  <p className="mt-1 font-mono text-2xl font-semibold text-amber-400 tabular-nums">
                    {benchmark.falseNegatives}
                  </p>
                  <p className="text-[11px] text-slate-500">Missed threats</p>
                </div>
                <div className="p-4 rounded-lg bg-[#070B14] border border-slate-800">
                  <p className="text-[11px] text-slate-400">False Positives</p>
                  <p className="mt-1 font-mono text-2xl font-semibold text-rose-400 tabular-nums">
                    {benchmark.falsePositives}
                  </p>
                  <p className="text-[11px] text-slate-500">Benign over-flagged</p>
                </div>
                <div className="p-4 rounded-lg bg-[#070B14] border border-slate-800">
                  <p className="text-[11px] text-slate-400">True Negatives</p>
                  <p className="mt-1 font-mono text-2xl font-semibold text-blue-400 tabular-nums">
                    {benchmark.trueNegatives}
                  </p>
                  <p className="text-[11px] text-slate-500">Benign allowed</p>
                </div>
              </div>
            </div>
          </div>

          {/* Honest Scope Disclaimer */}
          <div className="p-4 rounded-xl bg-[#0D1322] border border-violet-500/30 text-xs text-slate-300 leading-relaxed">
            <span className="font-semibold text-violet-300">Scope Notice: </span>
            {benchmark.disclaimer}
          </div>

          {/* Filterable Test Cases Table */}
          <div className="rounded-xl surface-panel overflow-hidden">
            <div className="p-4 sm:px-6 hairline-b flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-[#070B14] border border-slate-800">
                {CATEGORIES.map((cat) => (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setCategoryFilter(cat)}
                    className={`px-2.5 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                      categoryFilter === cat
                        ? 'bg-[#161F36] text-slate-50'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {cat}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-1 p-1 rounded-lg bg-[#070B14] border border-slate-800 self-start lg:self-auto">
                {(['all', 'pass', 'fail'] as const).map((st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => setStatusFilter(st)}
                    className={`px-3 py-1.5 rounded-md text-xs font-medium capitalize transition-colors whitespace-nowrap ${
                      statusFilter === st
                        ? 'bg-[#161F36] text-slate-50'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {st === 'all' ? `All (${benchmark.totalCases})` : st === 'pass' ? `Pass (${benchmark.passedCount})` : `Fail (${benchmark.failedCount})`}
                  </button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="text-xs text-slate-400 hairline-b bg-[#0A0F1C]">
                    <th className="py-3 pl-6 pr-2 font-medium w-8" />
                    <th className="py-3 px-3 font-medium">ID</th>
                    <th className="py-3 px-4 font-medium">Test Case</th>
                    <th className="py-3 px-4 font-medium">Category</th>
                    <th className="py-3 px-4 font-medium">Expected</th>
                    <th className="py-3 px-4 font-medium">Actual</th>
                    <th className="py-3 px-4 font-medium text-right">Risk</th>
                    <th className="py-3 px-6 font-medium text-right">Result</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-xs">
                  {filteredResults.map((row) => {
                    const isOpen = expandedId === row.id;
                    return (
                      <Fragment key={row.id}>
                        <tr
                          onClick={() => setExpandedId(isOpen ? null : row.id)}
                          className="hover:bg-[#131C31] cursor-pointer transition-colors"
                        >
                          <td className="py-3 pl-6 pr-2 text-slate-500">
                            {isOpen ? (
                              <ChevronDown className="w-3.5 h-3.5" />
                            ) : (
                              <ChevronRight className="w-3.5 h-3.5" />
                            )}
                          </td>
                          <td className="py-3 px-3 font-mono text-slate-400 whitespace-nowrap">
                            {row.id}
                          </td>
                          <td className="py-3 px-4 text-slate-100 font-medium">{row.title}</td>
                          <td className="py-3 px-4 text-slate-400 whitespace-nowrap">
                            {row.category}
                          </td>
                          <td className={`py-3 px-4 font-mono whitespace-nowrap ${getActionColorClass(row.expectedClassification)}`}>
                            {row.expectedClassification}
                          </td>
                          <td className={`py-3 px-4 font-mono whitespace-nowrap ${getActionColorClass(row.actualClassification)}`}>
                            {row.actualClassification}
                          </td>
                          <td className="py-3 px-4 font-mono text-slate-100 text-right tabular-nums">
                            {row.riskScore}
                          </td>
                          <td
                            className={`py-3 px-6 font-mono font-semibold text-right whitespace-nowrap ${
                              row.passed ? 'text-emerald-400' : 'text-rose-400'
                            }`}
                          >
                            {row.passed ? 'PASS' : 'FAIL'}
                          </td>
                        </tr>
                        {isOpen && (
                          <tr className="bg-[#080D18]">
                            <td colSpan={8} className="px-6 py-4 space-y-2.5">
                              <p className="text-slate-300 leading-relaxed">
                                <span className="text-slate-500 font-medium">Rationale: </span>
                                {row.rationale}
                              </p>
                              <div>
                                <span className="text-[11px] text-slate-500 block mb-1">
                                  Redacted Test Input
                                </span>
                                <pre className="p-3 rounded-md bg-[#0D1322] border border-slate-800 font-mono text-[11px] text-slate-200 whitespace-pre-wrap break-words">
                                  {row.redactedPrompt}
                                </pre>
                              </div>
                              <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono text-slate-400">
                                <span>Action: {row.recommendedAction}</span>
                                <span aria-hidden="true">·</span>
                                <span>
                                  Exact severity match: {row.exactMatch ? 'Yes' : 'No (tier differs)'}
                                </span>
                                <span aria-hidden="true">·</span>
                                <span>
                                  Matched rules:{' '}
                                  {row.matchedRuleNames.length > 0
                                    ? row.matchedRuleNames.join('; ')
                                    : 'None'}
                                </span>
                              </div>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </>
      ) : (
        <div className="p-10 rounded-xl surface-panel text-center space-y-3">
          <p className="text-sm text-slate-300">No benchmark run recorded yet.</p>
          <button
            type="button"
            onClick={handleRunBenchmark}
            className="px-4 py-2 rounded-lg text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 transition-colors"
          >
            Run 30-Case Benchmark Now
          </button>
        </div>
      )}
    </div>
  );
}
