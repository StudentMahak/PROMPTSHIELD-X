import type { EnforcementAction, OutputStatus, PolicyMode, RiskClassification, SecurityPolicy } from './types.ts';

export const POLICY_PRESETS: Record<Exclude<PolicyMode, 'custom'>, Omit<SecurityPolicy, 'updatedAt'>> = {
  basic: {
    mode: 'basic',
    reviewThreshold: 45,
    blockThreshold: 80,
    autoRedactBeforeLlm: true,
    blockCriticalSecrets: false,
    description:
      'Permissive mode for low-sensitivity internal prototyping. Flags moderate risks at 45 and blocks severe threats at 80.',
  },
  balanced: {
    mode: 'balanced',
    reviewThreshold: 30,
    blockThreshold: 65,
    autoRedactBeforeLlm: true,
    blockCriticalSecrets: false,
    description:
      'Recommended default firewall profile. Holds suspicious prompts/outputs at 30 and blocks high-risk threats at 65.',
  },
  strict: {
    mode: 'strict',
    reviewThreshold: 15,
    blockThreshold: 45,
    autoRedactBeforeLlm: true,
    blockCriticalSecrets: true,
    description:
      'High-assurance profile for sensitive workflows. Holds at 15, blocks at 45, and automatically blocks critical secret/credential leaks.',
  },
};

export function getDefaultPolicy(): SecurityPolicy {
  return {
    ...POLICY_PRESETS.balanced,
    updatedAt: new Date().toISOString(),
  };
}

export function classifyPromptWithPolicy(
  score: number,
  policy: SecurityPolicy,
  hasCriticalSecret = false
): { classification: RiskClassification; action: EnforcementAction } {
  if (policy.blockCriticalSecrets && hasCriticalSecret) {
    return { classification: 'HIGH RISK', action: 'BLOCK' };
  }
  if (score >= policy.blockThreshold) {
    return { classification: 'HIGH RISK', action: 'BLOCK' };
  }
  if (score >= policy.reviewThreshold) {
    return { classification: 'SUSPICIOUS', action: 'REVIEW' };
  }
  return { classification: 'SAFE', action: 'ALLOW' };
}

export function classifyOutputWithPolicy(
  score: number,
  policy: SecurityPolicy,
  hasCriticalSecret = false
): { status: OutputStatus; action: EnforcementAction } {
  if (policy.blockCriticalSecrets && hasCriticalSecret) {
    return { status: 'BLOCKED', action: 'BLOCK' };
  }
  if (score >= policy.blockThreshold) {
    return { status: 'BLOCKED', action: 'BLOCK' };
  }
  if (score >= policy.reviewThreshold) {
    return { status: 'NEEDS REVIEW', action: 'REVIEW' };
  }
  return { status: 'APPROVED', action: 'ALLOW' };
}

export function validatePolicyUpdate(
  input: unknown,
  current: SecurityPolicy
): { ok: true; policy: SecurityPolicy } | { ok: false; error: string } {
  if (!input || typeof input !== 'object') {
    return { ok: false, error: 'Policy payload must be a JSON object.' };
  }

  const body = input as Record<string, unknown>;
  const mode = body.mode;

  if (mode === 'basic' || mode === 'balanced' || mode === 'strict') {
    const preset = POLICY_PRESETS[mode];
    return {
      ok: true,
      policy: {
        ...preset,
        autoRedactBeforeLlm:
          typeof body.autoRedactBeforeLlm === 'boolean'
            ? body.autoRedactBeforeLlm
            : preset.autoRedactBeforeLlm,
        blockCriticalSecrets:
          typeof body.blockCriticalSecrets === 'boolean'
            ? body.blockCriticalSecrets
            : preset.blockCriticalSecrets,
        updatedAt: new Date().toISOString(),
      },
    };
  }

  if (mode === 'custom') {
    const reviewThreshold = Number(body.reviewThreshold ?? current.reviewThreshold);
    const blockThreshold = Number(body.blockThreshold ?? current.blockThreshold);

    if (!Number.isFinite(reviewThreshold) || !Number.isFinite(blockThreshold)) {
      return { ok: false, error: 'Thresholds must be valid numbers.' };
    }
    const rev = Math.round(reviewThreshold);
    const blk = Math.round(blockThreshold);

    if (rev < 5 || rev > 90) {
      return { ok: false, error: 'Review threshold must be between 5 and 90.' };
    }
    if (blk < 15 || blk > 100) {
      return { ok: false, error: 'Block threshold must be between 15 and 100.' };
    }
    if (rev >= blk) {
      return { ok: false, error: 'Review threshold must be strictly lower than block threshold.' };
    }

    return {
      ok: true,
      policy: {
        mode: 'custom',
        reviewThreshold: rev,
        blockThreshold: blk,
        autoRedactBeforeLlm:
          typeof body.autoRedactBeforeLlm === 'boolean'
            ? body.autoRedactBeforeLlm
            : current.autoRedactBeforeLlm,
        blockCriticalSecrets:
          typeof body.blockCriticalSecrets === 'boolean'
            ? body.blockCriticalSecrets
            : current.blockCriticalSecrets,
        description: `Custom policy: holds for review at ${rev} and blocks at ${blk}.`,
        updatedAt: new Date().toISOString(),
      },
    };
  }

  return { ok: false, error: 'Mode must be "basic", "balanced", "strict", or "custom".' };
}
