import { useEffect, useState } from 'react';
import { Check, Copy, Pencil, Plus, Save, Trash2, X } from 'lucide-react';
import { api, getSeverityColorClass } from '../lib/api.ts';
import type {
  CustomPrivacyPattern,
  PrivacyScanResult,
  SeverityLevel,
} from '../security/types.ts';

const DEMO_API_KEY = ['sk', 'proj', 'ExampleDemo00112233445566'].join('-');
const DEMO_GH_TOKEN = ['ghp', 'SyntheticToken00000000001234'].join('_');

const SAMPLE_PRIVACY_TEXT = `Escalation ticket for Priya Nair (Employee EMP-48219).
Reply to priya.nair@example.org or call +1 (415) 555-0192.
Staging server is 192.168.42.19.
Temp key used during reproduction: ${DEMO_API_KEY}
Backup repo token: ${DEMO_GH_TOKEN}
Synthetic SSN test record: 123-45-6789`;

export function PrivacyShieldView() {
  const [inputText, setInputText] = useState(SAMPLE_PRIVACY_TEXT);
  const [result, setResult] = useState<PrivacyScanResult | null>(null);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  // Custom pattern manager state
  const [patterns, setPatterns] = useState<CustomPrivacyPattern[]>([]);
  const [name, setName] = useState('');
  const [category, setCategory] = useState('');
  const [regex, setRegex] = useState('');
  const [placeholder, setPlaceholder] = useState('');
  const [severity, setSeverity] = useState<SeverityLevel>('MEDIUM');
  const [explanation, setExplanation] = useState('');
  const [patternError, setPatternError] = useState<string | null>(null);
  const [savingPattern, setSavingPattern] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);

  useEffect(() => {
    api
      .getPrivacyPatterns()
      .then((res) => setPatterns(res.patterns))
      .catch((err) => {
        setPatternError(err instanceof Error ? err.message : 'Unable to load custom patterns.');
      });
  }, []);

  async function handleRedact() {
    if (!inputText.trim()) {
      setError('Enter text to scan for sensitive information.');
      return;
    }
    setScanning(true);
    setError(null);
    try {
      const data = await api.scanPrivacy(inputText);
      setResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to scan text.');
    } finally {
      setScanning(false);
    }
  }

  async function handleCopy() {
    if (!result) return;
    try {
      await navigator.clipboard.writeText(result.redactedText);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard failures
    }
  }

  function resetPatternForm() {
    setEditingId(null);
    setName('');
    setCategory('');
    setRegex('');
    setPlaceholder('');
    setSeverity('MEDIUM');
    setExplanation('');
    setPatternError(null);
  }

  function startEditPattern(p: CustomPrivacyPattern) {
    setEditingId(p.id);
    setName(p.name);
    setCategory(p.category);
    setRegex(p.pattern);
    setPlaceholder(p.placeholder.replace(/^\[|\]$/g, ''));
    setSeverity(p.severity);
    setExplanation(p.explanation);
    setPatternError(null);
  }

  async function handleAddPattern(e: React.FormEvent) {
    e.preventDefault();
    setPatternError(null);
    setSavingPattern(true);
    try {
      const payload = {
        name,
        category: category || name,
        pattern: regex,
        placeholder,
        severity,
        explanation,
      };
      const res = editingId
        ? await api.updatePrivacyPattern(editingId, payload)
        : await api.addPrivacyPattern(payload);
      setPatterns(res.patterns);
      resetPatternForm();
    } catch (err) {
      setPatternError(
        err instanceof Error
          ? err.message
          : editingId
            ? 'Unable to update pattern.'
            : 'Unable to add pattern.'
      );
    } finally {
      setSavingPattern(false);
    }
  }

  async function handleToggle(id: string) {
    setPatternError(null);
    try {
      const res = await api.togglePrivacyPattern(id);
      setPatterns(res.patterns);
    } catch (err) {
      setPatternError(err instanceof Error ? err.message : 'Unable to toggle pattern.');
    }
  }

  async function handleDelete(id: string) {
    setPatternError(null);
    try {
      const res = await api.deletePrivacyPattern(id);
      setPatterns(res.patterns);
      if (editingId === id) resetPatternForm();
    } catch (err) {
      setPatternError(err instanceof Error ? err.message : 'Unable to delete pattern.');
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-slate-50 tracking-tight">Privacy Shield</h1>
        <p className="mt-1 text-sm text-slate-400">
          Detects and automatically redacts emails, phone numbers, API keys, JWT tokens, payment cards (Luhn-verified), SSNs, private IPs, and custom organization patterns. Original sensitive values are never written to logs or sent externally.
        </p>
      </div>

      {/* Side-by-side redaction studio */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-stretch">
        <div className="p-6 rounded-xl surface-panel flex flex-col gap-4">
          <div className="flex items-center justify-between gap-2">
            <label htmlFor="privacy-input" className="text-sm font-semibold text-slate-100">
              Original Text (Local Only)
            </label>
            <button
              type="button"
              onClick={() => setInputText(SAMPLE_PRIVACY_TEXT)}
              className="text-xs text-blue-400 hover:text-blue-300 font-medium whitespace-nowrap"
            >
              Load Synthetic Sample
            </button>
          </div>
          <textarea
            id="privacy-input"
            rows={9}
            value={inputText}
            onChange={(e) => setInputText(e.target.value)}
            maxLength={20000}
            placeholder="Paste text containing emails, phone numbers, keys, or IDs to test automatic redaction…"
            className="flex-1 w-full p-4 rounded-lg bg-[#070B14] border border-slate-700/60 focus:border-blue-500 focus:outline-none text-xs font-mono text-slate-100 leading-relaxed resize-y"
          />
          {error && <p className="text-xs text-rose-400">{error}</p>}
          <div className="flex items-center justify-between gap-3">
            <span className="text-xs text-slate-400 font-mono tabular-nums">
              {inputText.length.toLocaleString()} chars · Never persisted raw
            </span>
            <button
              type="button"
              onClick={handleRedact}
              disabled={scanning || inputText.trim().length === 0}
              className="px-4 py-2 rounded-lg text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 transition-colors whitespace-nowrap"
            >
              {scanning ? 'Redacting…' : 'Scan & Redact'}
            </button>
          </div>
        </div>

        <div className="p-6 rounded-xl surface-panel flex flex-col gap-4">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-100">Redacted Safe Preview</h2>
            <button
              type="button"
              onClick={handleCopy}
              disabled={!result}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium text-slate-200 bg-[#11182B] border border-slate-700/60 hover:bg-[#161F36] disabled:opacity-40 transition-colors whitespace-nowrap"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied' : 'Copy Redacted'}
            </button>
          </div>

          <pre className="flex-1 min-h-[210px] p-4 rounded-lg bg-[#070B14] border border-slate-800 text-xs font-mono text-slate-200 whitespace-pre-wrap break-words leading-relaxed">
            {result
              ? result.redactedText
              : 'Click "Scan & Redact" to preview the sanitized text safe for logging or forwarding.'}
          </pre>

          <p className="text-xs text-slate-400">
            {result ? result.summary : 'Built-in + active custom patterns run in a single deterministic pass.'}
          </p>
        </div>
      </div>

      {/* Detected categories breakdown */}
      {result && (
        <div className="rounded-xl surface-panel overflow-hidden">
          <div className="px-6 py-4 hairline-b flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-base font-semibold text-slate-100">
              Detected Sensitive Categories ({result.detections.length})
            </h2>
            <span className="text-xs font-mono text-violet-300 tabular-nums">
              {result.totalMatches} item{result.totalMatches === 1 ? '' : 's'} masked · +{result.riskContribution} risk contribution
            </span>
          </div>
          {result.detections.length === 0 ? (
            <div className="p-6 text-sm text-emerald-300/90">
              No sensitive personal information or credentials detected in the submitted text.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="text-xs text-slate-400 hairline-b bg-[#0A0F1C]">
                    <th className="py-3 px-6 font-medium">Category</th>
                    <th className="py-3 px-4 font-medium">Severity</th>
                    <th className="py-3 px-4 font-medium text-right">Matches</th>
                    <th className="py-3 px-4 font-medium">Replacement</th>
                    <th className="py-3 px-4 font-medium">Masked Preview</th>
                    <th className="py-3 px-6 font-medium">Explanation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-xs">
                  {result.detections.map((det) => (
                    <tr key={det.id}>
                      <td className="py-3.5 px-6 text-slate-100 font-medium whitespace-nowrap">
                        {det.category}
                        <span className="block text-[11px] text-slate-500 font-mono">
                          {det.id} · {det.source}
                        </span>
                      </td>
                      <td className={`py-3.5 px-4 font-mono font-semibold whitespace-nowrap ${getSeverityColorClass(det.severity)}`}>
                        {det.severity}
                      </td>
                      <td className="py-3.5 px-4 font-mono text-slate-100 text-right tabular-nums">
                        {det.count}
                      </td>
                      <td className="py-3.5 px-4 font-mono text-blue-300 whitespace-nowrap">
                        {det.placeholder}
                      </td>
                      <td className="py-3.5 px-4 font-mono text-slate-400 whitespace-nowrap">
                        {det.maskedPreviews.join(', ')}
                      </td>
                      <td className="py-3.5 px-6 text-slate-300 max-w-sm leading-relaxed">
                        {det.explanation}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Privacy Compliance & Hygiene Checker */}
      {result && result.compliance && (
        <div className="p-6 rounded-xl surface-panel space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3 pb-3 hairline-b">
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                Privacy Compliance Checker
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Maps detected data categories to common privacy-handling domains and confirms masking status.
              </p>
            </div>
            <span
              className={`font-mono text-xs font-semibold ${
                result.compliance.status === 'CLEAR'
                  ? 'text-emerald-400'
                  : result.compliance.status === 'ACTION REQUIRED'
                    ? 'text-rose-400'
                    : 'text-cyan-400'
              }`}
            >
              {result.compliance.status}
            </span>
          </div>

          {result.compliance.checks.length > 0 && (
            <div className="divide-y divide-slate-800/70 text-xs">
              {result.compliance.checks.map((chk) => (
                <div
                  key={`${chk.category}-${chk.placeholder}`}
                  className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                >
                  <div className="space-y-0.5">
                    <p className="text-slate-100 font-medium">
                      {chk.category}{' '}
                      <span className="text-slate-500 font-normal">· {chk.domain}</span>
                    </p>
                    <p className="text-slate-400">{chk.guidanceFocus}</p>
                  </div>
                  <div className="font-mono text-[11px] shrink-0 text-right space-y-0.5 tabular-nums">
                    <span className={chk.redactionApplied ? 'text-emerald-400 block' : 'text-rose-400 block'}>
                      {chk.redactionApplied ? `Masked → ${chk.placeholder}` : 'Not masked'}
                    </span>
                    <span className="text-slate-500">{chk.matchCount} match{chk.matchCount === 1 ? '' : 'es'}</span>
                  </div>
                </div>
              ))}
            </div>
          )}

          <div className="space-y-2 pt-1">
            <h3 className="text-xs font-semibold text-slate-200">Recommended Actions</h3>
            <ul className="space-y-1.5 text-xs text-slate-300 list-disc pl-4 leading-relaxed">
              {result.compliance.recommendations.map((rec, i) => (
                <li key={i}>{rec}</li>
              ))}
            </ul>
          </div>

          <p className="pt-3 hairline-t text-[11px] text-slate-400 leading-relaxed">
            <span className="font-semibold text-violet-300">Disclaimer: </span>
            {result.compliance.disclaimer}
          </p>
        </div>
      )}

      {/* Configurable Custom Sensitive Patterns */}
      <div className="p-6 rounded-xl surface-panel space-y-5">
        <div>
          <h2 className="text-base font-semibold text-slate-100">
            Configurable Custom Sensitive Patterns
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Add organization-specific regex rules (such as employee IDs, customer account numbers, or internal project codes). Applied automatically across Prompt Scanner, Privacy Shield, and Output Scanner.
          </p>
        </div>

        <form onSubmit={handleAddPattern} className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <input
            type="text"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Rule name (e.g. Account ID)"
            className="md:col-span-3 px-3 py-2 rounded-lg bg-[#070B14] border border-slate-700/60 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
          />
          <input
            type="text"
            required
            value={regex}
            onChange={(e) => setRegex(e.target.value)}
            placeholder="Regex (e.g. \\bACCT-\\d{6}\\b)"
            className="md:col-span-3 px-3 py-2 rounded-lg bg-[#070B14] border border-slate-700/60 text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
          />
          <input
            type="text"
            value={placeholder}
            onChange={(e) => setPlaceholder(e.target.value)}
            placeholder="Placeholder (e.g. REDACTED_ACCT)"
            className="md:col-span-2 px-3 py-2 rounded-lg bg-[#070B14] border border-slate-700/60 text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
          />
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value as SeverityLevel)}
            aria-label="Severity"
            className="md:col-span-2 px-3 py-2 rounded-lg bg-[#070B14] border border-slate-700/60 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
          >
            <option value="LOW">LOW</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="HIGH">HIGH</option>
            <option value="CRITICAL">CRITICAL</option>
          </select>
          <div className="md:col-span-2 flex items-center gap-1.5">
            <button
              type="submit"
              disabled={savingPattern}
              className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold text-white bg-violet-600 hover:bg-violet-500 disabled:opacity-50 transition-colors whitespace-nowrap"
            >
              {editingId ? <Save className="w-3.5 h-3.5" /> : <Plus className="w-3.5 h-3.5" />}
              {editingId ? 'Save' : 'Add Pattern'}
            </button>
            {editingId && (
              <button
                type="button"
                onClick={resetPatternForm}
                aria-label="Cancel edit"
                className="p-2 rounded-lg text-slate-300 bg-[#11182B] border border-slate-700/60 hover:bg-[#161F36]"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
          <input
            type="text"
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            placeholder="Category label (optional)"
            className="md:col-span-4 px-3 py-2 rounded-lg bg-[#070B14] border border-slate-700/60 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
          />
          <input
            type="text"
            value={explanation}
            onChange={(e) => setExplanation(e.target.value)}
            placeholder="Plain-language explanation (optional)"
            className="md:col-span-8 px-3 py-2 rounded-lg bg-[#070B14] border border-slate-700/60 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
          />
        </form>

        {patternError && <p className="text-xs text-rose-400">{patternError}</p>}

        {patterns.length === 0 ? (
          <p className="text-xs text-slate-500 pt-2">No custom privacy patterns configured.</p>
        ) : (
          <div className="divide-y divide-slate-800/80 border-t border-slate-800/80">
            {patterns.map((p) => (
              <div
                key={p.id}
                className="py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs"
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-slate-100">{p.name}</span>
                    <span className="text-slate-600" aria-hidden="true">·</span>
                    <span className={`font-mono ${getSeverityColorClass(p.severity)}`}>
                      {p.severity}
                    </span>
                    <span className="text-slate-600" aria-hidden="true">·</span>
                    <span className="font-mono text-blue-300">{p.placeholder}</span>
                  </div>
                  <p className="font-mono text-slate-400 truncate">/{p.pattern}/gi</p>
                  <p className="text-slate-400">{p.explanation}</p>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => startEditPattern(p)}
                    className="p-1.5 rounded-md text-slate-400 hover:text-cyan-400 hover:bg-slate-800/70 transition-colors"
                    aria-label={`Edit ${p.name}`}
                    title="Edit pattern"
                  >
                    <Pencil className="w-3.5 h-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => handleToggle(p.id)}
                    className={`px-3 py-1.5 rounded-md text-xs font-medium border transition-colors whitespace-nowrap ${
                      p.enabled
                        ? 'border-emerald-500/40 text-emerald-300 bg-emerald-500/10'
                        : 'border-slate-700 text-slate-400 bg-[#070B14]'
                    }`}
                  >
                    {p.enabled ? 'Enabled' : 'Disabled'}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDelete(p.id)}
                    className="p-1.5 rounded-md text-slate-400 hover:text-rose-400 hover:bg-slate-800/70 transition-colors"
                    aria-label={`Delete ${p.name}`}
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
