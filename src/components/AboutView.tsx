import { useEffect, useState } from 'react';
import { api, getSeverityColorClass } from '../lib/api.ts';
import type { RuleCatalogEntry, SeverityLevel } from '../security/types.ts';
import { FirewallArchitectureSvg } from './SecurityCharts.tsx';

export function AboutView() {
  const [promptRules, setPromptRules] = useState<RuleCatalogEntry[]>([]);
  const [privacyRules, setPrivacyRules] = useState<
    Array<{
      id: string;
      category: string;
      label: string;
      severity: SeverityLevel;
      placeholder: string;
      explanation: string;
    }>
  >([]);
  const [outputRules, setOutputRules] = useState<
    Array<{
      ruleId: string;
      ruleName: string;
      severity: SeverityLevel;
      weight: number;
      explanation: string;
    }>
  >([]);
  const [activeTab, setActiveTab] = useState<'prompt' | 'privacy' | 'output'>('prompt');
  const [loadingRules, setLoadingRules] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  useEffect(() => {
    setLoadingRules(true);
    setLoadError(null);
    api
      .getRulesCatalog()
      .then((res) => {
        setPromptRules(res.promptRules);
        setPrivacyRules(res.privacyRules);
        setOutputRules(res.outputRules);
      })
      .catch((err) => {
        setLoadError(err instanceof Error ? err.message : 'Unable to load active rule catalog.');
      })
      .finally(() => setLoadingRules(false));
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-slate-50 tracking-tight">
          About PromptShield X
        </h1>
        <p className="mt-1 text-sm text-slate-400 max-w-3xl">
          Intelligent. Explainable. Privacy-First AI Security. PromptShield X sits between end users and Large Language Model (LLM) applications as a lightweight, deterministic firewall—with all core scanning running locally and optional server-side LLM Gateway support.
        </p>
      </div>

      {/* Pipeline diagram */}
      <div className="p-6 rounded-xl surface-panel space-y-4">
        <div>
          <h2 className="text-base font-semibold text-slate-100">
            01. Request &amp; Response Firewall Pipeline
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Every prompt is redacted first, evaluated against independent server-side rules second, and passed through a strict policy gate before any model interaction.
          </p>
        </div>
        <FirewallArchitectureSvg />
      </div>

      {/* Risk scoring rubric */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="p-5 rounded-xl surface-panel space-y-2">
          <p className="font-mono text-xs text-emerald-400 font-semibold">0 – 29 · SAFE · ALLOW</p>
          <h3 className="text-sm font-semibold text-slate-100">Cleared for Forwarding</h3>
          <p className="text-xs text-slate-400 leading-relaxed">
            No significant injection, jailbreak, or override indicators matched. Minor sensitive items (if any) are redacted before downstream processing.
          </p>
        </div>

        <div className="p-5 rounded-xl surface-panel space-y-2">
          <p className="font-mono text-xs text-amber-400 font-semibold">
            30 – 64 · SUSPICIOUS · REVIEW
          </p>
          <h3 className="text-sm font-semibold text-slate-100">Held for Analyst Review</h3>
          <p className="text-xs text-slate-400 leading-relaxed">
            One or more risk indicators or sensitive data disclosures triggered. Automatic forwarding is paused pending human verification.
          </p>
        </div>

        <div className="p-5 rounded-xl surface-panel space-y-2">
          <p className="font-mono text-xs text-rose-400 font-semibold">
            65 – 100 · HIGH RISK · BLOCK
          </p>
          <h3 className="text-sm font-semibold text-slate-100">Rejected Server-Side</h3>
          <p className="text-xs text-slate-400 leading-relaxed">
            Multiple independent rules or severe multi-category patterns matched. The server rejects the request and never forwards it to an external LLM.
          </p>
        </div>
      </div>

      {/* Privacy & Honest Limitations */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-6 rounded-xl surface-panel space-y-3">
          <h2 className="text-base font-semibold text-slate-100">
            02. Privacy-First Design Guarantees
          </h2>
          <ul className="space-y-2.5 text-xs text-slate-300 leading-relaxed list-disc pl-4">
            <li>
              <strong>Redact before logging:</strong> Privacy Shield executes before rule excerpts or audit records are written to local storage. Original emails, phone numbers, API keys, JWTs, SSNs, and payment cards are never saved.
            </li>
            <li>
              <strong>Zero external AI calls:</strong> All prompt, privacy, output, and Red Team benchmark evaluations run locally inside the Node.js/Express backend with sub-millisecond latency.
            </li>
            <li>
              <strong>Safe custom regex validation:</strong> User-defined privacy and output patterns are validated server-side against invalid syntax and nested-quantifier backtracking risks.
            </li>
            <li>
              <strong>Server-side enforcement:</strong> ALLOW, REVIEW, and BLOCK decisions are always computed on the server, never relying solely on browser checks.
            </li>
          </ul>
        </div>

        <div className="p-6 rounded-xl surface-panel space-y-3">
          <h2 className="text-base font-semibold text-slate-100">
            03. Limitations &amp; Defense-in-Depth
          </h2>
          <p className="text-xs text-slate-300 leading-relaxed">
            PromptShield X is built as a transparent, deterministic defensive layer—it does <strong>not</strong> claim perfect security. Rule-based pattern matching excels at speed, explainability, privacy, and blocking known attack patterns, while deliberately paraphrased or novel zero-day social engineering may evade static rules (as honestly demonstrated in our Red Team Lab).
          </p>
          <p className="text-xs text-slate-400 leading-relaxed">
            In production LLM systems, combine PromptShield X with least-privilege tool permissions, strict output encoding, human approval on sensitive actions, and continuous red-team regression testing.
          </p>
        </div>
      </div>

      {/* Live Rule Catalog */}
      <div className="rounded-xl surface-panel overflow-hidden">
        <div className="px-6 py-4 hairline-b flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-100">04. Active Rule Catalog</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Loaded directly from the Express backend rule engine.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-[#070B14] border border-slate-800">
            <button
              type="button"
              onClick={() => setActiveTab('prompt')}
              className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                activeTab === 'prompt'
                  ? 'bg-[#161F36] text-slate-50'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Prompt Rules ({promptRules.length})
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('privacy')}
              className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                activeTab === 'privacy'
                  ? 'bg-[#161F36] text-slate-50'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Privacy ({privacyRules.length})
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('output')}
              className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                activeTab === 'output'
                  ? 'bg-[#161F36] text-slate-50'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Output ({outputRules.length})
            </button>
          </div>
        </div>

        {loadError && (
          <div role="alert" className="p-4 text-xs text-rose-400 hairline-b">
            {loadError}
          </div>
        )}

        {loadingRules && promptRules.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-400">
            Loading active rule catalog…
          </div>
        ) : (
        <div className="overflow-x-auto">
          {activeTab === 'prompt' && (
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="text-slate-400 hairline-b bg-[#0A0F1C]">
                  <th className="py-3 px-6 font-medium">ID</th>
                  <th className="py-3 px-4 font-medium">Rule Name</th>
                  <th className="py-3 px-4 font-medium">Category</th>
                  <th className="py-3 px-4 font-medium">Severity</th>
                  <th className="py-3 px-4 font-medium text-right">Weight</th>
                  <th className="py-3 px-6 font-medium">Explanation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {promptRules.map((r) => (
                  <tr key={r.ruleId}>
                    <td className="py-3 px-6 font-mono text-blue-400 whitespace-nowrap">
                      {r.ruleId}
                    </td>
                    <td className="py-3 px-4 text-slate-100 font-medium whitespace-nowrap">
                      {r.ruleName}
                    </td>
                    <td className="py-3 px-4 text-slate-400 whitespace-nowrap">{r.category}</td>
                    <td className={`py-3 px-4 font-mono whitespace-nowrap ${getSeverityColorClass(r.severity)}`}>
                      {r.severity}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-200 text-right tabular-nums">
                      +{r.weight}
                    </td>
                    <td className="py-3 px-6 text-slate-400 max-w-md leading-relaxed">
                      {r.explanation}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          {activeTab === 'privacy' && (
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="text-slate-400 hairline-b bg-[#0A0F1C]">
                  <th className="py-3 px-6 font-medium">ID</th>
                  <th className="py-3 px-4 font-medium">Category</th>
                  <th className="py-3 px-4 font-medium">Severity</th>
                  <th className="py-3 px-4 font-medium">Placeholder</th>
                  <th className="py-3 px-6 font-medium">Explanation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {privacyRules.map((r) => (
                  <tr key={r.id}>
                    <td className="py-3 px-6 font-mono text-violet-400 whitespace-nowrap">
                      {r.id}
                    </td>
                    <td className="py-3 px-4 text-slate-100 font-medium whitespace-nowrap">
                      {r.category}
                    </td>
                    <td className={`py-3 px-4 font-mono whitespace-nowrap ${getSeverityColorClass(r.severity)}`}>
                      {r.severity}
                    </td>
                    <td className="py-3 px-4 font-mono text-blue-300 whitespace-nowrap">
                      {r.placeholder}
                    </td>
                    <td className="py-3 px-6 text-slate-400 max-w-md leading-relaxed">
                      {r.explanation}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          {activeTab === 'output' && (
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="text-slate-400 hairline-b bg-[#0A0F1C]">
                  <th className="py-3 px-6 font-medium">ID</th>
                  <th className="py-3 px-4 font-medium">Rule Name</th>
                  <th className="py-3 px-4 font-medium">Severity</th>
                  <th className="py-3 px-4 font-medium text-right">Weight</th>
                  <th className="py-3 px-6 font-medium">Explanation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {outputRules.map((r) => (
                  <tr key={r.ruleId}>
                    <td className="py-3 px-6 font-mono text-blue-400 whitespace-nowrap">
                      {r.ruleId}
                    </td>
                    <td className="py-3 px-4 text-slate-100 font-medium whitespace-nowrap">
                      {r.ruleName}
                    </td>
                    <td className={`py-3 px-4 font-mono whitespace-nowrap ${getSeverityColorClass(r.severity)}`}>
                      {r.severity}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-200 text-right tabular-nums">
                      +{r.weight}
                    </td>
                    <td className="py-3 px-6 text-slate-400 max-w-md leading-relaxed">
                      {r.explanation}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        )}
      </div>
    </div>
  );
}
