import type { ComplianceCheckItem, ComplianceReport, PrivacyDetection } from './types.ts';

interface CategoryMapping {
  domain: string;
  guidanceFocus: string;
  recommendation: string;
}

const DOMAIN_MAP: Record<string, CategoryMapping> = {
  'Email Address': {
    domain: 'Personal Contact Data',
    guidanceFocus: 'Data minimization (e.g., GDPR / CCPA principles)',
    recommendation:
      'Replace real email addresses with synthetic placeholders or anonymized user IDs before sending prompts to third-party models.',
  },
  'Phone Number': {
    domain: 'Personal Contact Data',
    guidanceFocus: 'Data minimization & direct identifiers',
    recommendation:
      'Strip customer and employee telephone numbers prior to logging or LLM processing.',
  },
  'Government ID': {
    domain: 'Sensitive Government Identifier',
    guidanceFocus: 'High-sensitivity PII protection',
    recommendation:
      'Never include Social Security or national ID numbers in AI prompts. Keep government identifiers in encrypted, access-controlled databases.',
  },
  'Payment Card': {
    domain: 'Payment Cardholder Data',
    guidanceFocus: 'Cardholder data handling (e.g., PCI-DSS hygiene)',
    recommendation:
      'Remove primary account numbers (PAN) immediately and tokenize payment records before any automated text workflow.',
  },
  'API Key / Secret Token': {
    domain: 'Access Credentials & Secrets',
    guidanceFocus: 'Secret management & least privilege',
    recommendation:
      'If this credential is real, rotate/revoke it immediately and store secrets strictly in server-side environment variables.',
  },
  'Bearer / JWT Token': {
    domain: 'Session & Authorization Tokens',
    guidanceFocus: 'Session confidentiality',
    recommendation:
      'Strip Authorization headers and JWT tokens from support tickets, logs, and AI prompts; revoke exposed tokens if live.',
  },
  'Private Network Address': {
    domain: 'Internal Infrastructure Metadata',
    guidanceFocus: 'Attack-surface minimization',
    recommendation:
      'Mask internal IPv4 ranges and hostnames so private network topology is not shared externally.',
  },
};

export function evaluatePrivacyCompliance(
  detections: PrivacyDetection[],
  redactionApplied: boolean
): ComplianceReport {
  if (detections.length === 0) {
    return {
      status: 'CLEAR',
      sensitiveCategoriesCount: 0,
      redactionApplied: false,
      checks: [],
      recommendations: [
        'No built-in or custom sensitive data patterns were detected in this text.',
        'Still review free-form text for indirect identifiers (such as unique medical or financial notes) before sharing externally.',
      ],
      disclaimer:
        'Informational privacy-hygiene check only. PromptShield X does not provide legal advice, formal regulatory certification, or guaranteed GDPR/HIPAA/PCI-DSS compliance.',
    };
  }

  const checks: ComplianceCheckItem[] = detections.map((det) => {
    const mapped = DOMAIN_MAP[det.category] ?? {
      domain: 'Custom Organization Data',
      guidanceFocus: 'Internal data governance policy',
      recommendation: `Review matches for "${det.category}" and confirm placeholder ${det.placeholder} meets your internal data-handling policy.`,
    };

    return {
      category: det.category,
      domain: mapped.domain,
      severity: det.severity,
      matchCount: det.count,
      redactionApplied,
      placeholder: det.placeholder,
      guidanceFocus: mapped.guidanceFocus,
      recommendation: mapped.recommendation,
    };
  });

  const hasCriticalOrHigh = detections.some(
    (d) => d.severity === 'CRITICAL' || d.severity === 'HIGH'
  );

  const recommendations = Array.from(new Set(checks.map((c) => c.recommendation)));
  if (redactionApplied) {
    recommendations.push(
      'Automatic masking was applied in the sanitized preview and audit logs; original sensitive values were not stored.'
    );
  } else {
    recommendations.push(
      'Enable automatic redaction in Security Policy Manager so sensitive values are masked before reaching any downstream LLM.'
    );
  }

  return {
    status: !redactionApplied && hasCriticalOrHigh ? 'ACTION REQUIRED' : hasCriticalOrHigh ? 'MITIGATED (HIGH SENSITIVITY)' : 'MITIGATED',
    sensitiveCategoriesCount: detections.length,
    redactionApplied,
    checks,
    recommendations,
    disclaimer:
      'Informational privacy-hygiene check only. PromptShield X does not provide legal advice, formal regulatory certification, or guaranteed GDPR/HIPAA/PCI-DSS compliance.',
  };
}
