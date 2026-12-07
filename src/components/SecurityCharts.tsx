import type { BenchmarkCategorySummary, EnforcementAction } from '../security/types.ts';

interface RiskGaugeProps {
  score: number;
  label: string;
  size?: number;
}

export function RiskGauge({ score, label, size = 148 }: RiskGaugeProps) {
  const clamped = Math.max(0, Math.min(100, score));
  const strokeWidth = 10;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const arcFraction = 0.75; // 270-degree instrument arc
  const arcLength = circumference * arcFraction;
  const filledLength = arcLength * (clamped / 100);

  let strokeColor = '#10B981'; // emerald SAFE
  let textColor = 'text-emerald-400';
  const upperLabel = label.toUpperCase();
  if (upperLabel === 'HIGH RISK' || upperLabel === 'BLOCKED' || upperLabel === 'BLOCK') {
    strokeColor = '#F43F5E'; // rose HIGH RISK
    textColor = 'text-rose-400';
  } else if (upperLabel === 'SUSPICIOUS' || upperLabel === 'NEEDS REVIEW' || upperLabel === 'REVIEW') {
    strokeColor = '#F59E0B'; // amber SUSPICIOUS
    textColor = 'text-amber-400';
  } else if (upperLabel !== 'SAFE' && upperLabel !== 'APPROVED' && upperLabel !== 'ALLOW') {
    if (clamped >= 65) {
      strokeColor = '#F43F5E';
      textColor = 'text-rose-400';
    } else if (clamped >= 30) {
      strokeColor = '#F59E0B';
      textColor = 'text-amber-400';
    }
  }

  return (
    <div className="relative inline-flex flex-col items-center justify-center" style={{ width: size, height: size }}>
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${size} ${size}`}
        className="overflow-visible"
        role="img"
        aria-label={`Risk score ${clamped} out of 100, classified as ${label}`}
      >
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="rgba(148, 163, 184, 0.16)"
          strokeWidth={strokeWidth}
          strokeDasharray={`${arcLength} ${circumference}`}
          strokeLinecap="round"
          transform={`rotate(135 ${size / 2} ${size / 2})`}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth={strokeWidth}
          strokeDasharray={`${filledLength} ${circumference}`}
          strokeLinecap="round"
          transform={`rotate(135 ${size / 2} ${size / 2})`}
          className="transition-[stroke-dasharray] duration-300 ease-out"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center pt-1">
        <span className="font-mono text-3xl font-semibold text-slate-50 tabular-nums leading-none">
          {clamped}
        </span>
        <span className="mt-1 text-[11px] text-slate-400 font-mono tabular-nums">/ 100</span>
        <span className={`mt-1.5 text-xs font-semibold tracking-wide ${textColor}`}>{label}</span>
      </div>
    </div>
  );
}

const CATEGORY_COLORS = [
  '#3B82F6', // electric blue
  '#8B5CF6', // violet
  '#F43F5E', // rose
  '#F59E0B', // amber
  '#06B6D4', // cyan
  '#10B981', // emerald
];

interface ThreatDistributionChartProps {
  items: Array<{ category: string; count: number; percentage: number; scanPercentage?: number }>;
}

export function ThreatDistributionChart({ items }: ThreatDistributionChartProps) {
  if (items.length === 0) {
    return (
      <div className="py-10 text-center text-sm text-slate-400">
        No threats recorded yet. Scan a prompt or AI output to populate category distribution.
      </div>
    );
  }

  const total = items.reduce((sum, i) => sum + i.count, 0);
  const size = 148;
  const strokeWidth = 18;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;

  let cumulative = 0;

  return (
    <div className="flex flex-col sm:flex-row items-center gap-6">
      <div className="relative shrink-0" style={{ width: size, height: size }}>
        <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" aria-label="Threat category distribution chart">
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="rgba(148,163,184,0.12)"
            strokeWidth={strokeWidth}
          />
          {items.map((item, idx) => {
            const fraction = total > 0 ? item.count / total : 0;
            const dash = fraction * circumference;
            const offset = -(cumulative * circumference);
            cumulative += fraction;
            return (
              <circle
                key={item.category}
                cx={size / 2}
                cy={size / 2}
                r={radius}
                fill="none"
                stroke={CATEGORY_COLORS[idx % CATEGORY_COLORS.length]}
                strokeWidth={strokeWidth}
                strokeDasharray={`${Math.max(0, dash - 1.5)} ${circumference}`}
                strokeDashoffset={offset}
                transform={`rotate(-90 ${size / 2} ${size / 2})`}
              />
            );
          })}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-mono text-2xl font-semibold text-slate-100 tabular-nums">{total}</span>
          <span className="text-[11px] text-slate-400">Total hits</span>
        </div>
      </div>

      <div className="flex-1 w-full space-y-3">
        {items.map((item, idx) => {
          const color = CATEGORY_COLORS[idx % CATEGORY_COLORS.length];
          return (
            <div key={item.category} className="space-y-1">
              <div className="flex items-center justify-between gap-3 text-xs">
                <span className="text-slate-200 truncate">{item.category}</span>
                <span className="font-mono text-slate-400 tabular-nums shrink-0">
                  {item.count} · {item.percentage}% hits
                  {typeof item.scanPercentage === 'number' ? ` (${item.scanPercentage}% scans)` : ''}
                </span>
              </div>
              <div className="h-1.5 w-full rounded-full bg-slate-800/90 overflow-hidden">
                <div
                  className="h-full rounded-full"
                  style={{ width: `${Math.max(4, item.percentage)}%`, backgroundColor: color }}
                />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

interface RiskTrendBarsProps {
  series: Array<{ id: string; timestamp: string; riskScore: number; action: EnforcementAction }>;
  reviewThreshold?: number;
  blockThreshold?: number;
}

export function RiskTrendBars({
  series,
  reviewThreshold = 30,
  blockThreshold = 65,
}: RiskTrendBarsProps) {
  if (series.length === 0) {
    return (
      <div className="h-28 flex items-center justify-center text-xs text-slate-500">
        No recent scan scores to display.
      </div>
    );
  }

  return (
    <div className="space-y-2">
      <div className="h-28 flex items-end gap-1.5 pt-2" role="img" aria-label="Recent scan risk scores">
        {series.map((point) => {
          const heightPct = Math.max(6, point.riskScore);
          const barColor =
            point.action === 'BLOCK'
              ? 'bg-rose-500/85'
              : point.action === 'REVIEW'
                ? 'bg-amber-400/85'
                : 'bg-blue-500/75';
          return (
            <div
              key={point.id}
              className="group relative flex-1 h-full flex flex-col justify-end"
              title={`Risk ${point.riskScore}/100 (${point.action})`}
            >
              <div
                className={`w-full rounded-t-sm transition-opacity duration-150 group-hover:opacity-100 opacity-90 ${barColor}`}
                style={{ height: `${heightPct}%` }}
              />
            </div>
          );
        })}
      </div>
      <div className="flex items-center justify-between text-[11px] text-slate-400 font-mono tabular-nums">
        <span>Oldest ({series.length} shown)</span>
        <span>
          Active Thresholds: {reviewThreshold} Review · {blockThreshold} Block
        </span>
        <span>Latest</span>
      </div>
    </div>
  );
}

interface BenchmarkCategoryChartProps {
  categories: BenchmarkCategorySummary[];
}

export function BenchmarkCategoryChart({ categories }: BenchmarkCategoryChartProps) {
  return (
    <div className="space-y-3.5">
      {categories.map((cat) => {
        const barColor =
          cat.passRate >= 90 ? '#3B82F6' : cat.passRate >= 75 ? '#8B5CF6' : '#F59E0B';
        return (
          <div key={cat.category} className="space-y-1.5">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="text-slate-200 font-medium">{cat.category}</span>
              <span className="font-mono text-slate-400 tabular-nums">
                {cat.passed}/{cat.total} passed · {cat.passRate}% · avg risk {cat.avgRiskScore}
              </span>
            </div>
            <div className="h-2 w-full rounded-full bg-slate-800/90 overflow-hidden">
              <div
                className="h-full rounded-full transition-all duration-300"
                style={{ width: `${cat.passRate}%`, backgroundColor: barColor }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function FirewallArchitectureSvg() {
  return (
    <div className="w-full overflow-x-auto">
      <svg
        viewBox="0 0 920 220"
        className="w-full min-w-[680px] h-auto"
        role="img"
        aria-label="PromptShield X Firewall request and response pipeline diagram"
      >
        <defs>
          <linearGradient id="psx-edge" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#3B82F6" />
            <stop offset="100%" stopColor="#8B5CF6" />
          </linearGradient>
          <marker id="arrow-blue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#60A5FA" />
          </marker>
          <marker id="arrow-rose" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#F43F5E" />
          </marker>
        </defs>

        {/* Firewall outer frame */}
        <rect
          x="185"
          y="20"
          width="525"
          height="132"
          rx="10"
          fill="#0B1222"
          stroke="url(#psx-edge)"
          strokeWidth="1.25"
          strokeDasharray="6 4"
        />
        <text x="202" y="42" fill="#A78BFA" fontSize="11" fontFamily="Plus Jakarta Sans, sans-serif" fontWeight="600">
          PromptShield X Server-Side Firewall (Local Deterministic Engine)
        </text>

        {/* Node 1: User Prompt */}
        <rect x="20" y="62" width="128" height="64" rx="8" fill="#11182B" stroke="rgba(148,163,184,0.28)" />
        <text x="84" y="90" textAnchor="middle" fill="#F1F5F9" fontSize="12.5" fontWeight="600" fontFamily="Plus Jakarta Sans, sans-serif">
          User Prompt
        </text>
        <text x="84" y="108" textAnchor="middle" fill="#94A3B8" fontSize="10.5" fontFamily="DM Sans, sans-serif">
          Untrusted input
        </text>

        {/* Arrow 1 -> 2 */}
        <line x1="148" y1="94" x2="205" y2="94" stroke="#60A5FA" strokeWidth="1.5" markerEnd="url(#arrow-blue)" />

        {/* Node 2: Privacy Shield */}
        <rect x="210" y="62" width="136" height="64" rx="8" fill="#131D34" stroke="rgba(96,165,250,0.45)" />
        <text x="278" y="88" textAnchor="middle" fill="#F1F5F9" fontSize="12" fontWeight="600" fontFamily="Plus Jakarta Sans, sans-serif">
          1. Privacy Shield
        </text>
        <text x="278" y="106" textAnchor="middle" fill="#94A3B8" fontSize="10" fontFamily="DM Sans, sans-serif">
          PII &amp; key redaction
        </text>

        {/* Arrow 2 -> 3 */}
        <line x1="346" y1="94" x2="378" y2="94" stroke="#60A5FA" strokeWidth="1.5" markerEnd="url(#arrow-blue)" />

        {/* Node 3: Rule Engine */}
        <rect x="383" y="62" width="142" height="64" rx="8" fill="#131D34" stroke="rgba(167,139,250,0.45)" />
        <text x="454" y="88" textAnchor="middle" fill="#F1F5F9" fontSize="12" fontWeight="600" fontFamily="Plus Jakarta Sans, sans-serif">
          2. Rule Engine
        </text>
        <text x="454" y="106" textAnchor="middle" fill="#94A3B8" fontSize="10" fontFamily="DM Sans, sans-serif">
          Multi-rule risk scoring
        </text>

        {/* Arrow 3 -> 4 */}
        <line x1="525" y1="94" x2="557" y2="94" stroke="#60A5FA" strokeWidth="1.5" markerEnd="url(#arrow-blue)" />

        {/* Node 4: Enforcement Gate */}
        <rect x="562" y="62" width="130" height="64" rx="8" fill="#131D34" stroke="rgba(96,165,250,0.45)" />
        <text x="627" y="88" textAnchor="middle" fill="#F1F5F9" fontSize="12" fontWeight="600" fontFamily="Plus Jakarta Sans, sans-serif">
          3. Policy Gate
        </text>
        <text x="627" y="106" textAnchor="middle" fill="#94A3B8" fontSize="10" fontFamily="DM Sans, sans-serif">
          ALLOW / REVIEW / BLOCK
        </text>

        {/* Arrow 4 -> LLM */}
        <line x1="692" y1="94" x2="754" y2="94" stroke="#60A5FA" strokeWidth="1.5" markerEnd="url(#arrow-blue)" />
        <text x="723" y="86" textAnchor="middle" fill="#34D399" fontSize="9.5" fontFamily="JetBrains Mono, monospace">
          ALLOW
        </text>

        {/* Node 5: Downstream LLM */}
        <rect x="759" y="62" width="140" height="64" rx="8" fill="#11182B" stroke="rgba(16,185,129,0.4)" />
        <text x="829" y="88" textAnchor="middle" fill="#F1F5F9" fontSize="12" fontWeight="600" fontFamily="Plus Jakarta Sans, sans-serif">
          LLM Application
        </text>
        <text x="829" y="106" textAnchor="middle" fill="#94A3B8" fontSize="10" fontFamily="DM Sans, sans-serif">
          + Output Scanner gate
        </text>

        {/* Block branch */}
        <line x1="627" y1="126" x2="627" y2="170" stroke="#F43F5E" strokeWidth="1.5" markerEnd="url(#arrow-rose)" />
        <rect x="530" y="174" width="194" height="34" rx="6" fill="#1F1220" stroke="rgba(244,63,94,0.45)" />
        <text x="627" y="195" textAnchor="middle" fill="#FDA4AF" fontSize="10.5" fontFamily="JetBrains Mono, monospace">
          BLOCKED · Never forwarded
        </text>

        {/* Redacted Log branch */}
        <line x1="278" y1="126" x2="278" y2="170" stroke="#60A5FA" strokeWidth="1.25" strokeDasharray="3 3" markerEnd="url(#arrow-blue)" />
        <rect x="176" y="174" width="204" height="34" rx="6" fill="#11182B" stroke="rgba(148,163,184,0.25)" />
        <text x="278" y="195" textAnchor="middle" fill="#CBD5E1" fontSize="10.5" fontFamily="DM Sans, sans-serif">
          Redacted Audit Log (no raw PII)
        </text>
      </svg>
    </div>
  );
}
