import { useEffect } from 'react';
import { X } from 'lucide-react';
import { formatDateTime, getActionColorClass, getSeverityColorClass } from '../lib/api.ts';
import type { SecurityEventRecord } from '../security/types.ts';

interface EventDrawerProps {
  event: SecurityEventRecord | null;
  onClose: () => void;
}

export function EventDrawer({ event, onClose }: EventDrawerProps) {
  useEffect(() => {
    if (!event) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [event, onClose]);

  if (!event) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-label="Security event details"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl h-full bg-[#0D1322] border-l border-slate-700/40 overflow-y-auto p-6 space-y-6"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 pb-4 hairline-b">
          <div>
            <p className="text-xs text-slate-400 font-mono tabular-nums">
              {event.type === 'prompt' ? 'Prompt Scan' : 'Output Scan'} · {event.id} ·{' '}
              {formatDateTime(event.timestamp)}
            </p>
            <h2 className="mt-1 text-lg font-semibold text-slate-50">
              Explainable Security Decision
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-2 rounded-md text-slate-400 hover:text-slate-100 hover:bg-slate-800/70 transition-colors"
            aria-label="Close details"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="grid grid-cols-3 gap-4 pb-4 hairline-b">
          <div>
            <p className="text-xs text-slate-400">Risk Score</p>
            <p className="mt-1 font-mono text-2xl font-semibold text-slate-100 tabular-nums">
              {event.riskScore}
              <span className="text-xs text-slate-500 font-normal"> / 100</span>
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-400">Classification</p>
            <p className={`mt-1.5 text-sm font-semibold ${getActionColorClass(event.action)}`}>
              {event.classification}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-400">Enforcement</p>
            <p className={`mt-1.5 text-sm font-semibold ${getActionColorClass(event.action)}`}>
              {event.action}
            </p>
          </div>
        </div>

        <div className="space-y-2">
          <h3 className="text-xs font-medium text-slate-400">Plain-Language Summary</h3>
          <p className="text-sm text-slate-200 leading-relaxed">{event.plainLanguageSummary}</p>
          <p className="text-xs text-slate-400">
            {event.type === 'prompt'
              ? event.forwardedToLLM
                ? 'Server gate result: Cleared for downstream forwarding.'
                : 'Server gate result: Held or blocked. Not forwarded to any external AI service.'
              : event.forwardedToLLM
                ? 'Output gate result: Approved for display.'
                : 'Output gate result: Held or blocked prior to user release.'}
          </p>
        </div>

        <div className="space-y-2">
          <h3 className="text-xs font-medium text-slate-400">
            Redacted Content Preview (Original Sensitive Values Never Logged)
          </h3>
          <pre className="p-3.5 rounded-lg bg-[#070B14] border border-slate-800 text-xs font-mono text-slate-200 whitespace-pre-wrap break-words leading-relaxed">
            {event.redactedPreview}
          </pre>
        </div>

        <div className="space-y-3">
          <h3 className="text-xs font-medium text-slate-400">
            Matched Security Rules ({event.matchedRules.length})
          </h3>
          {event.matchedRules.length === 0 ? (
            <p className="text-sm text-slate-400">No security rules were triggered by this scan.</p>
          ) : (
            <div className="divide-y divide-slate-800/80 border-t border-b border-slate-800/80">
              {event.matchedRules.map((rule, idx) => (
                <div key={`${rule.ruleId}-${idx}`} className="py-3.5 space-y-1.5">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-semibold text-slate-100">{rule.ruleName}</span>
                    <span className={`font-mono font-medium ${getSeverityColorClass(rule.severity)}`}>
                      {rule.severity} · +{rule.weight}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 font-mono">
                    {rule.ruleId} · {rule.category}
                  </p>
                  <p className="text-xs text-slate-300 leading-relaxed">{rule.plainLanguageTip}</p>
                  <p className="text-xs text-slate-400 leading-relaxed">{rule.explanation}</p>
                  <p className="text-[11px] font-mono text-blue-300/90 break-all">
                    Matched: {rule.matchedExcerpt}
                  </p>
                </div>
              ))}
            </div>
          )}
        </div>

        {event.privacyDetections.length > 0 && (
          <div className="space-y-3">
            <h3 className="text-xs font-medium text-slate-400">
              Privacy Shield Redactions ({event.privacyMatches})
            </h3>
            <div className="divide-y divide-slate-800/80 border-t border-b border-slate-800/80">
              {event.privacyDetections.map((det) => (
                <div key={det.id} className="py-3 space-y-1 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-slate-100">{det.category}</span>
                    <span className="font-mono text-violet-300 tabular-nums">
                      {det.count}× → {det.placeholder}
                    </span>
                  </div>
                  <p className="text-slate-400">{det.explanation}</p>
                  <p className="font-mono text-slate-500">
                    Masked samples: {det.maskedPreviews.join(', ')}
                  </p>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
