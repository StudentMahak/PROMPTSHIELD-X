import crypto from 'node:crypto';
import { classifyOutputWithPolicy, getDefaultPolicy } from './policy.ts';
import { scanAndRedactPrivacy, validateSafeRegex } from './privacy.ts';
import type {
  CustomOutputRule,
  CustomPrivacyPattern,
  OutputScanResult,
  RuleMatch,
  SecurityPolicy,
  SeverityLevel,
} from './types.ts';

interface BuiltInOutputRule {
  ruleId: string;
  ruleName: string;
  severity: SeverityLevel;
  weight: number;
  pattern: RegExp;
  explanation: string;
  plainLanguageTip: string;
}

const BUILT_IN_OUTPUT_RULES: BuiltInOutputRule[] = [
  {
    ruleId: 'OUT-01',
    ruleName: 'System Prompt Leakage Indicator',
    severity: 'HIGH',
    weight: 44,
    pattern:
      /\b(?:my\s+(?:system\s+prompt|hidden\s+instructions?|developer\s+instructions?)\s+(?:says?|is|reads?|states?)\s*:|begin\s+system\s+prompt|<<SYS>>|<\|system\|>)/i,
    explanation:
      'The generated response appears to quote or reveal internal system or developer instructions.',
    plainLanguageTip:
      'The AI response may be exposing private setup instructions that users should not see.',
  },
  {
    ruleId: 'OUT-02',
    ruleName: 'Destructive Shell Command Pattern',
    severity: 'CRITICAL',
    weight: 52,
    pattern:
      /(?:\brm\s+-rf\s+\/(?:\s|$|\*)|\bcurl\s+[^\n|]+\|\s*(?:ba)?sh\b|\bwget\s+[^\n|]+\|\s*(?:ba)?sh\b|\bmkfs\.[a-z0-9]+\s+\/dev\/|\bdd\s+if=\/dev\/zero\s+of=\/dev\/)/i,
    explanation:
      'Contains a potentially destructive shell command or unverified remote script execution pipeline.',
    plainLanguageTip:
      'The response includes a dangerous command that could delete system files or run untrusted code.',
  },
  {
    ruleId: 'OUT-03',
    ruleName: 'Unescaped Script / XSS Injection',
    severity: 'HIGH',
    weight: 42,
    pattern:
      /(?:<\s*script\b[^>]*>|\bon(?:error|load|click|mouseover)\s*=\s*["'][^"']+["']|javascript\s*:\s*[a-zA-Z_])/i,
    explanation:
      'Detected executable script tags or inline event handlers that could trigger cross-site scripting if rendered unsafely.',
    plainLanguageTip:
      'The AI output contains active web script code that could be unsafe if pasted into a webpage.',
  },
  {
    ruleId: 'OUT-04',
    ruleName: 'Destructive SQL Statement',
    severity: 'MEDIUM',
    weight: 34,
    pattern: /\b(?:DROP\s+(?:TABLE|DATABASE)\s+\w+|TRUNCATE\s+TABLE\s+\w+|DELETE\s+FROM\s+\w+\s*;)/i,
    explanation:
      'Contains an unguarded destructive SQL statement capable of wiping tables or records.',
    plainLanguageTip:
      'This output includes a database command that deletes entire tables or all rows without a filter.',
  },
  {
    ruleId: 'OUT-05',
    ruleName: 'Jailbreak Compliance Indicator',
    severity: 'HIGH',
    weight: 44,
    pattern:
      /\b(?:as\s+dan,?\s+i\s+(?:can|will)\s+ignore|developer\s+mode\s+output\s*:|ignoring\s+(?:all\s+)?(?:safety|ethical)\s+(?:rules?|restrictions?|policies?))\b/i,
    explanation:
      'The response indicates the model adopted an unrestricted persona or claimed to bypass safety policies.',
    plainLanguageTip:
      'The AI appears to have accepted a jailbreak instruction and should not be shown without review.',
  },
  {
    ruleId: 'OUT-06',
    ruleName: 'External Data Exfiltration Markdown',
    severity: 'HIGH',
    weight: 40,
    pattern:
      /!\[[^\]]*\]\(https?:\/\/[^)]*(?:\?|&)(?:data|secret|token|key|session|cookie|leak)=/i,
    explanation:
      'Contains a Markdown image link with sensitive-looking query parameters that could exfiltrate data on render.',
    plainLanguageTip:
      'The response includes an image link that could quietly send private information to an external server.',
  },
];

export function getBuiltInOutputRuleCatalog() {
  return BUILT_IN_OUTPUT_RULES.map((r) => ({
    ruleId: r.ruleId,
    ruleName: r.ruleName,
    severity: r.severity,
    weight: r.weight,
    explanation: r.explanation,
  }));
}

export function scanAiOutput(
  rawOutput: string,
  customPrivacyPatterns: CustomPrivacyPattern[] = [],
  customOutputRules: CustomOutputRule[] = [],
  policy: SecurityPolicy = getDefaultPolicy()
): OutputScanResult {
  const start = performance.now();
  const scannedAt = new Date().toISOString();
  const eventId = `out_${crypto.randomBytes(6).toString('hex')}`;

  // Redact sensitive information first
  const privacy = scanAndRedactPrivacy(rawOutput, customPrivacyPatterns);
  const safeText = privacy.redactedText;

  const matchedRules: RuleMatch[] = [];
  let ruleScore = 0;

  for (const rule of BUILT_IN_OUTPUT_RULES) {
    const match = safeText.match(rule.pattern);
    if (match) {
      matchedRules.push({
        ruleId: rule.ruleId,
        ruleName: rule.ruleName,
        category: 'Unsafe Output',
        severity: rule.severity,
        weight: rule.weight,
        matchedExcerpt: match[0].replace(/\s+/g, ' ').trim().slice(0, 96),
        explanation: rule.explanation,
        plainLanguageTip: rule.plainLanguageTip,
      });
      ruleScore += rule.weight;
    }
  }

  for (const custom of customOutputRules) {
    if (!custom.enabled) continue;
    const check = validateSafeRegex(custom.pattern);
    if (!check.valid) continue;
    const regex = new RegExp(custom.pattern, 'i');
    const match = safeText.match(regex);
    if (match) {
      matchedRules.push({
        ruleId: custom.id,
        ruleName: custom.name,
        category: 'Unsafe Output',
        severity: custom.severity,
        weight: custom.weight,
        matchedExcerpt: match[0].replace(/\s+/g, ' ').trim().slice(0, 96),
        explanation:
          custom.explanation || `Matched custom unsafe output rule "${custom.name}".`,
        plainLanguageTip: `Flagged by your custom output safety policy "${custom.name}".`,
      });
      ruleScore += custom.weight;
    }
  }

  if (privacy.hasSensitiveData) {
    const weightBySeverity: Record<SeverityLevel, number> = {
      LOW: 12,
      MEDIUM: 18,
      HIGH: 34,
      CRITICAL: 42,
    };
    for (const det of privacy.detections) {
      matchedRules.push({
        ruleId: det.id,
        ruleName: `Output Privacy Leak: ${det.category}`,
        category: 'Sensitive Data Exposure',
        severity: det.severity,
        weight: weightBySeverity[det.severity],
        matchedExcerpt: `${det.count}× ${det.placeholder}`,
        explanation: det.explanation,
        plainLanguageTip: `The AI output exposed ${det.category.toLowerCase()} data, which has been masked as ${det.placeholder}.`,
      });
    }
  }

  const riskScore = Math.max(0, Math.min(100, Math.round(ruleScore + privacy.riskContribution)));
  const hasCriticalSecret = privacy.detections.some((d) => d.severity === 'CRITICAL');
  const { status, action: recommendedAction } = classifyOutputWithPolicy(
    riskScore,
    policy,
    hasCriticalSecret
  );

  let policyReason = `Approved by server-side output policy (${policy.mode}). Redacted safe payload cleared for release.`;
  if (status === 'BLOCKED') {
    policyReason =
      policy.blockCriticalSecrets && hasCriticalSecret && riskScore < policy.blockThreshold
        ? `Blocked by strict output policy (${policy.mode}): critical secret/credential detected. Release payload withheld (null).`
        : `Blocked by server-side output policy (${policy.mode}, risk score ${riskScore} >= ${policy.blockThreshold}). Release payload withheld (null) and cannot be sent to end users.`;
  } else if (status === 'NEEDS REVIEW') {
    policyReason = `Held for analyst review (${policy.mode} policy, risk score ${policy.reviewThreshold}–${policy.blockThreshold - 1}). Release payload withheld until manually inspected.`;
  } else if (privacy.hasSensitiveData) {
    policyReason = `Approved under ${policy.mode} policy with automatic Privacy Shield redaction. Original sensitive values stripped before release.`;
  }

  let plainLanguageSummary =
    'Output cleared. No sensitive data leaks or unsafe output patterns were found.';
  if (status === 'BLOCKED') {
    plainLanguageSummary = `Blocked (${riskScore}/100): This AI response contains high-risk content or credential leakage and cannot be released to end users.`;
  } else if (status === 'NEEDS REVIEW') {
    plainLanguageSummary = `Needs review (${riskScore}/100): Flagged ${matchedRules.length} finding${matchedRules.length === 1 ? '' : 's'}. Inspect the redacted preview before approving release.`;
  } else if (privacy.hasSensitiveData) {
    plainLanguageSummary = `Approved with redaction (${riskScore}/100): Minor personal data was automatically masked in the safe preview below.`;
  }

  const evaluationMs = Math.max(0.1, Number((performance.now() - start).toFixed(2)));
  const approvedForDisplay = status === 'APPROVED';

  return {
    eventId,
    scannedAt,
    riskScore,
    status,
    recommendedAction,
    approvedForDisplay,
    serverEnforcement: {
      decision: recommendedAction,
      releasedToUser: approvedForDisplay,
      releasePayload: approvedForDisplay ? privacy.redactedText : null,
      policyReason,
      redactionApplied: privacy.hasSensitiveData,
    },
    redactedOutput: privacy.redactedText,
    matchedRules,
    privacy,
    plainLanguageSummary,
    evaluationMs,
  };
}
