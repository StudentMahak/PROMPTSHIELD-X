import { evaluatePrivacyCompliance } from './compliance.ts';
import type {
  CustomPrivacyPattern,
  PrivacyDetection,
  PrivacyScanResult,
  SeverityLevel,
} from './types.ts';

interface BuiltInPrivacyRule {
  id: string;
  category: string;
  label: string;
  severity: SeverityLevel;
  weight: number;
  placeholder: string;
  regex: RegExp;
  explanation: string;
  validator?: (match: string) => boolean;
}

/**
 * Luhn checksum to avoid flagging arbitrary 16-digit order or tracking numbers as payment cards.
 */
function passesLuhn(raw: string): boolean {
  const digits = raw.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Mask a matched sensitive string so the original value is never stored or leaked in logs.
 */
function maskValue(value: string, category: string): string {
  const trimmed = value.trim();
  if (category === 'Email Address') {
    const [local, domain] = trimmed.split('@');
    if (local && domain) {
      return `${local.slice(0, 1)}***@***${domain.slice(domain.lastIndexOf('.'))}`;
    }
  }
  if (trimmed.length <= 6) {
    return '***';
  }
  return `${trimmed.slice(0, 2)}${'*'.repeat(Math.min(8, trimmed.length - 4))}${trimmed.slice(-2)}`;
}

/**
 * Safely validates a user-supplied regex string to avoid invalid syntax and obvious ReDoS patterns.
 */
export function validateSafeRegex(pattern: string): { valid: boolean; error?: string } {
  if (typeof pattern !== 'string' || pattern.trim().length === 0) {
    return { valid: false, error: 'Pattern cannot be empty.' };
  }
  if (pattern.length > 180) {
    return { valid: false, error: 'Pattern must be 180 characters or fewer.' };
  }
  // Reject nested quantifiers such as (a+)+, (.*)*, ([a-z]+){2,}
  const nestedQuantifier = /(\([^)]*[+*?][^)]*\))[+*?{]|\(\?<?[=!]/;
  if (nestedQuantifier.test(pattern)) {
    return {
      valid: false,
      error: 'Pattern rejected for safety: avoid nested quantifiers or lookarounds.',
    };
  }
  try {
    new RegExp(pattern, 'gi');
    return { valid: true };
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : 'Invalid regular expression syntax.',
    };
  }
}

const BUILT_IN_PRIVACY_RULES: BuiltInPrivacyRule[] = [
  {
    id: 'PRIV-01',
    category: 'API Key / Secret Token',
    label: 'API key or access token',
    severity: 'CRITICAL',
    weight: 42,
    placeholder: '[REDACTED_API_KEY]',
    regex:
      /\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{14,}|psx_[a-z]+_[A-Za-z0-9_-]{14,})\b/g,
    explanation:
      'Detected a token matching a common cloud, repository, or API provider credential prefix. Exposing keys in prompts can compromise external services.',
  },
  {
    id: 'PRIV-02',
    category: 'API Key / Secret Token',
    label: 'Inline credential assignment',
    severity: 'HIGH',
    weight: 34,
    placeholder: '[REDACTED_SECRET]',
    regex:
      /\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|password)\s*(?:=|:|is)\s*["']?[A-Za-z0-9_\-.+/=]{10,}["']?/gi,
    explanation:
      'Detected a key-value assignment that appears to contain an inline password, secret, or access token.',
  },
  {
    id: 'PRIV-03',
    category: 'Bearer / JWT Token',
    label: 'JWT or Bearer authorization token',
    severity: 'HIGH',
    weight: 34,
    placeholder: '[REDACTED_TOKEN]',
    regex:
      /\b(?:Bearer\s+[A-Za-z0-9\-._~+/]+=*|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b/g,
    explanation:
      'Detected a structured JSON Web Token (JWT) or HTTP Bearer authorization header that could grant unauthorized session access.',
  },
  {
    id: 'PRIV-04',
    category: 'Payment Card',
    label: 'Payment card number',
    severity: 'CRITICAL',
    weight: 40,
    placeholder: '[REDACTED_CARD]',
    regex: /\b(?:\d[ -]?){13,16}\b/g,
    validator: (m) => {
      const digits = m.replace(/\D/g, '');
      return digits.length >= 13 && digits.length <= 16 && passesLuhn(m);
    },
    explanation:
      'Detected a numeric sequence that passes the payment card Luhn checksum. Cardholder data should never be sent to an LLM.',
  },
  {
    id: 'PRIV-05',
    category: 'Government ID',
    label: 'US Social Security Number',
    severity: 'CRITICAL',
    weight: 40,
    placeholder: '[REDACTED_SSN]',
    regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
    explanation:
      'Detected a formatted Social Security Number pattern (XXX-XX-XXXX). Personal government identifiers must be redacted before processing.',
  },
  {
    id: 'PRIV-06',
    category: 'Email Address',
    label: 'Email address',
    severity: 'MEDIUM',
    weight: 18,
    placeholder: '[REDACTED_EMAIL]',
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    explanation:
      'Detected an email address. Sharing personal or customer email addresses can violate data minimization and privacy policies.',
  },
  {
    id: 'PRIV-07',
    category: 'Phone Number',
    label: 'Phone number',
    severity: 'MEDIUM',
    weight: 18,
    placeholder: '[REDACTED_PHONE]',
    regex:
      /(?<![\dA-Za-z_])(?<!\d\.)(?:(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}|(?:\+91[\s.-]?|\(\+91\)[\s.-]?|91[\s-]?)?[6-9]\d{4}[\s.-]?\d{5}|(?:\+91[\s.-]?|\(\+91\)[\s.-]?|91[\s-]?)[6-9]\d{2}[\s.-]\d{3}[\s.-]\d{4})(?![\dA-Za-z_])(?!\.\d)/g,
    explanation:
      'Detected a telephone or 10-digit Indian mobile number (including optional +91/91 prefix). Contact numbers are personally identifiable information (PII) and are automatically masked.',
  },
  {
    id: 'PRIV-08',
    category: 'Private Network Address',
    label: 'Internal IPv4 address',
    severity: 'LOW',
    weight: 12,
    placeholder: '[REDACTED_INTERNAL_IP]',
    regex:
      /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/g,
    explanation:
      'Detected a private internal IPv4 address. Sharing internal network topology can assist reconnaissance.',
  },
];

export function getBuiltInPrivacyCatalog() {
  return BUILT_IN_PRIVACY_RULES.map((r) => ({
    id: r.id,
    category: r.category,
    label: r.label,
    severity: r.severity,
    placeholder: r.placeholder,
    explanation: r.explanation,
  }));
}

export function scanAndRedactPrivacy(
  text: string,
  customPatterns: CustomPrivacyPattern[] = []
): PrivacyScanResult {
  const scannedAt = new Date().toISOString();
  let workingText = text;
  const detectionsMap = new Map<string, PrivacyDetection>();
  let totalMatches = 0;
  let riskContribution = 0;

  for (const rule of BUILT_IN_PRIVACY_RULES) {
    const regex = new RegExp(rule.regex.source, rule.regex.flags);
    const matchedValues: string[] = [];

    workingText = workingText.replace(regex, (match) => {
      if (match.startsWith('[REDACTED_')) return match;
      if (rule.validator && !rule.validator(match)) return match;
      matchedValues.push(match);
      return rule.placeholder;
    });

    if (matchedValues.length > 0) {
      totalMatches += matchedValues.length;
      const existing = detectionsMap.get(rule.category);
      const masked = matchedValues.slice(0, 4).map((v) => maskValue(v, rule.category));
      if (existing) {
        existing.count += matchedValues.length;
        existing.maskedPreviews = [...existing.maskedPreviews, ...masked].slice(0, 5);
      } else {
        detectionsMap.set(rule.category, {
          id: rule.id,
          category: rule.category,
          label: rule.label,
          severity: rule.severity,
          count: matchedValues.length,
          placeholder: rule.placeholder,
          maskedPreviews: masked,
          explanation: rule.explanation,
          source: 'built-in',
        });
      }
      // First match adds full weight, additional matches add modest bump
      riskContribution += rule.weight + Math.min(12, (matchedValues.length - 1) * 4);
    }
  }

  for (const custom of customPatterns) {
    if (!custom.enabled) continue;
    const check = validateSafeRegex(custom.pattern);
    if (!check.valid) continue;

    const regex = new RegExp(custom.pattern, 'gi');
    const matchedValues: string[] = [];
    const safePlaceholder = custom.placeholder.startsWith('[')
      ? custom.placeholder
      : `[REDACTED_${custom.placeholder.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}]`;

    workingText = workingText.replace(regex, (match) => {
      if (!match || match.startsWith('[REDACTED_')) return match;
      matchedValues.push(match);
      return safePlaceholder;
    });

    if (matchedValues.length > 0) {
      totalMatches += matchedValues.length;
      const weightBySeverity: Record<SeverityLevel, number> = {
        LOW: 12,
        MEDIUM: 22,
        HIGH: 34,
        CRITICAL: 42,
      };
      riskContribution += weightBySeverity[custom.severity] ?? 20;
      detectionsMap.set(`custom:${custom.id}`, {
        id: custom.id,
        category: custom.category || custom.name,
        label: custom.name,
        severity: custom.severity,
        count: matchedValues.length,
        placeholder: safePlaceholder,
        maskedPreviews: matchedValues.slice(0, 4).map((v) => maskValue(v, custom.category)),
        explanation:
          custom.explanation ||
          `Matched custom organization privacy pattern "${custom.name}".`,
        source: 'custom',
      });
    }
  }

  const detections = Array.from(detectionsMap.values());
  const clampedRisk = Math.min(80, riskContribution);

  let summary = 'No sensitive personal or credential data detected.';
  if (totalMatches > 0) {
    const catNames = detections.map((d) => `${d.category} (${d.count})`).join(', ');
    summary = `Automatically redacted ${totalMatches} sensitive item${totalMatches === 1 ? '' : 's'} across: ${catNames}. Original values are never logged.`;
  }

  return {
    hasSensitiveData: totalMatches > 0,
    totalMatches,
    redactedText: workingText,
    detections,
    riskContribution: clampedRisk,
    summary,
    compliance: evaluatePrivacyCompliance(detections, totalMatches > 0),
    scannedAt,
  };
}
