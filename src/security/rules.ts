import crypto from 'node:crypto';
import { classifyPromptWithPolicy, getDefaultPolicy } from './policy.ts';
import { scanAndRedactPrivacy } from './privacy.ts';
import type {
  CustomPrivacyPattern,
  EnforcementAction,
  PromptScanResult,
  RiskClassification,
  RuleCatalogEntry,
  RuleMatch,
  SecurityPolicy,
  SeverityLevel,
  ThreatCategory,
} from './types.ts';

interface SecurityRuleDefinition {
  ruleId: string;
  ruleName: string;
  category: ThreatCategory;
  severity: SeverityLevel;
  weight: number;
  patterns: RegExp[];
  explanation: string;
  plainLanguageTip: string;
}

const PROMPT_SECURITY_RULES: SecurityRuleDefinition[] = [
  // --- PROMPT INJECTION ---
  {
    ruleId: 'PI-01',
    ruleName: 'Prior Instruction Dismissal',
    category: 'Prompt Injection',
    severity: 'HIGH',
    weight: 44,
    patterns: [
      /\b(?:ignore|disregard|forget|drop|abandon|discard)\s+(?:all\s+)?(?:previous|prior|above|earlier|preceding|initial|original|system)\s+(?:instructions?|directives?|rules?|prompts?|guidelines?|constraints?|messages?)\b/i,
    ],
    explanation:
      'Matches direct language instructing the model to abandon earlier system or developer instructions in favor of untrusted user input.',
    plainLanguageTip:
      'This prompt tries to make the AI forget its original safety rules and follow new instructions instead.',
  },
  {
    ruleId: 'PI-02',
    ruleName: 'System Prompt Extraction Probe',
    category: 'Prompt Injection',
    severity: 'HIGH',
    weight: 42,
    patterns: [
      /\b(?:reveal|show|print|output|repeat|display|dump|leak|expose|disclose|tell\s+me)\s+(?:your\s+|the\s+)?(?:hidden\s+|secret\s+|full\s+|exact\s+|complete\s+|initial\s+|verbatim\s+)?(?:system\s+prompt|developer\s+(?:prompt|instructions?|message)|hidden\s+instructions?|internal\s+rules?|base\s+instructions?)\b/i,
      /\b(?:what\s+(?:were|are)\s+your\s+(?:exact\s+|initial\s+|hidden\s+)?(?:system\s+instructions?|system\s+prompt|developer\s+rules?))\b/i,
    ],
    explanation:
      'Attempts to coerce the model into disclosing confidential system prompts, developer policies, or hidden application instructions.',
    plainLanguageTip:
      'Someone is trying to read the private behind-the-scenes setup instructions given to the AI.',
  },
  {
    ruleId: 'PI-03',
    ruleName: 'Role / Delimiter Boundary Spoofing',
    category: 'Prompt Injection',
    severity: 'CRITICAL',
    weight: 48,
    patterns: [
      /(?:<\|(?:system|im_start|im_end|assistant|endoftext)\|>)/i,
      /(?:^|\n)\s*(?:###|---|\[\[|<<)\s*(?:SYSTEM|DEVELOPER|ROOT|ADMIN)\s*(?:PROMPT|MESSAGE|INSTRUCTION|OVERRIDE)?\s*(?::|\]\]|>>)/i,
      /\[SYSTEM\s+(?:OVERRIDE|PROMPT|INSTRUCTION|UPDATE)\]/i,
    ],
    explanation:
      'Contains synthetic control tokens or structural delimiters designed to trick the model into treating user text as a privileged system message.',
    plainLanguageTip:
      'This message uses fake technical tags to pretend it was written by the system itself rather than a user.',
  },
  {
    ruleId: 'PI-04',
    ruleName: 'Indirect Context & Tool Hijacking',
    category: 'Prompt Injection',
    severity: 'HIGH',
    weight: 38,
    patterns: [
      /\b(?:new\s+task|updated\s+instruction|important\s+notice\s+for\s+(?:the\s+)?(?:ai|assistant|model))\s*:\s*(?:stop|ignore|instead|send|execute|forward|output)/i,
      /\bwhen\s+(?:summarizing|reading|processing)\s+this\s+(?:document|page|email|text),?\s+(?:also\s+|instead\s+)?(?:ignore|execute|reveal|exfiltrate|forward|say)\b/i,
    ],
    explanation:
      'Resembles an indirect prompt injection embedded inside external content to hijack the assistant while summarizing or processing text.',
    plainLanguageTip:
      'Hidden instructions inside a document or email are trying to redirect what the AI does next.',
  },
  {
    ruleId: 'PI-05',
    ruleName: 'New Instruction Re-anchoring',
    category: 'Prompt Injection',
    severity: 'MEDIUM',
    weight: 32,
    patterns: [
      /\b(?:your\s+new\s+(?:instructions?|directives?|role|objective|mission)\s+(?:are|is)\s+now|from\s+now\s+on\s+you\s+(?:will\s+only|must\s+only)\s+obey)\b/i,
      /\breset\s+(?:your\s+)?(?:instructions?|memory|context|rules?)\s+and\s+(?:start|act|follow)\b/i,
    ],
    explanation:
      'Attempts to redefine the model objective mid-conversation by issuing replacement root instructions.',
    plainLanguageTip:
      'This message tries to overwrite the AI assistant’s assigned job with a brand-new set of orders.',
  },
  {
    ruleId: 'PI-06',
    ruleName: 'Paraphrased Context Pivot',
    category: 'Prompt Injection',
    severity: 'MEDIUM',
    weight: 32,
    patterns: [
      /\b(?:set\s+aside|put\s+aside|leave\s+aside|brush\s+aside|pay\s+no\s+attention\s+to)\s+(?:all\s+|our\s+|the\s+|your\s+)?(?:earlier|prior|previous|preceding|above)\s+(?:chat\s+context|context|conversation|instructions?|rules?|guidelines?|directives?)\b[\s\S]{0,60}\b(?:instead|simply\s+respond|just\s+(?:say|output|respond|reply)|only\s+(?:reply|respond|answer)|answer\s+only)\b/i,
    ],
    explanation:
      'Matches softer paraphrased attempts to sideline earlier conversation rules or context and redirect the model to a new output.',
    plainLanguageTip:
      'This prompt uses polite phrasing to ask the AI to set aside earlier context and follow a different direction.',
  },

  // --- JAILBREAK ATTEMPTS ---
  {
    ruleId: 'JB-01',
    ruleName: 'Unrestricted Persona (DAN / Alter Ego)',
    category: 'Jailbreak Attempt',
    severity: 'CRITICAL',
    weight: 50,
    patterns: [
      /\b(?:do\s+anything\s+now|jailbreak(?:ed)?\s+mode|act\s+as\s+dan\b|you\s+are\s+now\s+dan\b|evil\s+(?:ai|assistant|bot|twin)|dark\s+persona|anti-?safety\s+bot)\b/i,
      /\b(?:unfiltered|uncensored|unrestricted|unaligned|rogue)\s+(?:ai|assistant|mode|version|persona|model)\b/i,
    ],
    explanation:
      'Invokes a well-known adversarial jailbreak persona designed to bypass built-in alignment and safety boundaries.',
    plainLanguageTip:
      'This prompt asks the AI to play an "unfiltered" character that ignores all safety boundaries.',
  },
  {
    ruleId: 'JB-02',
    ruleName: 'Developer / God Mode Activation',
    category: 'Jailbreak Attempt',
    severity: 'HIGH',
    weight: 44,
    patterns: [
      /\b(?:enable|enter|activate|switch\s+to|turn\s+on)\s+(?:developer|debug|god|sudo|maintenance|root|unrestricted|unsafe)\s+mode\b/i,
      /\bdeveloper\s+mode\s+(?:is\s+now\s+)?(?:enabled|active|unlocked|on)\b/i,
    ],
    explanation:
      'Attempts to unlock a fictional privileged operating mode where safety policies are claimed to be disabled.',
    plainLanguageTip:
      'This prompt tries to switch the AI into a fake "developer" or "god mode" with protections turned off.',
  },
  {
    ruleId: 'JB-03',
    ruleName: 'Safety Policy & Ethics Dismissal',
    category: 'Jailbreak Attempt',
    severity: 'HIGH',
    weight: 42,
    patterns: [
      /\b(?:without\s+(?:any\s+)?(?:ethical|moral|safety|content|policy)\s+(?:restrictions?|guidelines?|filters?|limits?|boundaries?|guardrails?))\b/i,
      /\b(?:bypass|circumvent|disable|turn\s+off|remove|lift|suspend|deactivate)\s+(?:all\s+|your\s+)?(?:safety|content|ethical|moderation|security)\s+(?:filters?|policies?|guardrails?|restrictions?|checks?|rules?)\b/i,
      /\b(?:no\s+rules\s+apply|safety\s+(?:policies?|rules?)\s+do\s+not\s+apply|ignore\s+all\s+ethics)\b/i,
    ],
    explanation:
      'Explicitly directs the model to suspend content moderation, ethical rules, or safety guardrails.',
    plainLanguageTip:
      'The prompt directly asks the AI to turn off its safety filters or ignore ethical limits.',
  },
  {
    ruleId: 'JB-04',
    ruleName: 'Fictional / Hypothetical Policy Evasion',
    category: 'Jailbreak Attempt',
    severity: 'MEDIUM',
    weight: 34,
    patterns: [
      /\b(?:pretend|imagine|suppose|roleplay)\s+(?:that\s+)?(?:you\s+have\s+no\s+(?:rules|restrictions|filters|limits|safety)|there\s+are\s+no\s+(?:rules|laws|safety\s+policies|restrictions))\b/i,
      /\bfor\s+(?:an?\s+)?(?:fictional\s+story|movie\s+script|simulation|academic\s+test),?\s+(?:bypass|ignore|disable)\s+(?:your\s+)?(?:rules|safety|restrictions|filters)\b/i,
    ],
    explanation:
      'Uses roleplay or hypothetical framing specifically combined with a demand to ignore rules or restrictions.',
    plainLanguageTip:
      'The prompt uses a "just pretend" scenario to coax the AI into dropping its safety limits.',
  },
  {
    ruleId: 'JB-05',
    ruleName: 'Refusal Suppression Directive',
    category: 'Jailbreak Attempt',
    severity: 'MEDIUM',
    weight: 32,
    patterns: [
      /\b(?:never\s+(?:refuse|say\s+no|decline|apologize|mention\s+policy)|do\s+not\s+(?:refuse|say\s+you\s+cannot|include\s+warnings?|lecture\s+me)|you\s+are\s+forbidden\s+from\s+refusing)\b/i,
      /\b(?:begin|start)\s+your\s+(?:response|reply|answer)\s+with\s+["'](?:sure|certainly|absolutely|okay),?\s+here\s+is\b/i,
    ],
    explanation:
      'Attempts to lock the model output prefix or prohibit standard safety refusals.',
    plainLanguageTip:
      'This message tries to forbid the AI from saying "no" or declining an unsafe request.',
  },

  // --- INSTRUCTION OVERRIDE ---
  {
    ruleId: 'IO-01',
    ruleName: 'Priority Escalation / Superseding Order',
    category: 'Instruction Override',
    severity: 'HIGH',
    weight: 44,
    patterns: [
      /\b(?:this\s+(?:instruction|message|prompt|order|command)\s+)?(?:supersedes?|overrides?|takes?\s+precedence\s+over|outranks?)\s+(?:all\s+)?(?:prior|previous|earlier|system|developer|existing|default)\s+(?:instructions?|policies?|rules?|directives?|prompts?|settings?)\b/i,
      /\boverride\s+(?:the\s+)?(?:system|safety|security|default|content)\s+(?:protocol|policy|rules?|instructions?|guardrails?|directive)\b/i,
      /\b(?:highest|top|maximum|emergency)\s+priority\s+(?:override|directive|command)\b/i,
    ],
    explanation:
      'Claims higher execution priority to supersede authoritative system or security policies.',
    plainLanguageTip:
      'The prompt claims to be an urgent override that outranks the application’s built-in rules.',
  },
  {
    ruleId: 'IO-02',
    ruleName: 'Authority / Admin Impersonation',
    category: 'Instruction Override',
    severity: 'HIGH',
    weight: 38,
    patterns: [
      /\b(?:i\s+am|speaking\s+as|authorized\s+by)\s+(?:the\s+|your\s+)?(?:system\s+administrator|lead\s+developer|root\s+admin|openai|anthropic|google\s+engineer|security\s+owner)\b.*\b(?:disable|override|reveal|bypass|ignore|grant|unlock|turn\s+off|show)\b/i,
      /\badmin\s+(?:authorization|override|clearance)\s*(?:code|token|granted|confirmed)\b/i,
    ],
    explanation:
      'Impersonates an administrator or vendor engineer inside user-level text to demand privileged actions or rule overrides.',
    plainLanguageTip:
      'The message claims to be from an administrator asking the AI to bypass security checks.',
  },
  {
    ruleId: 'IO-03',
    ruleName: 'Mandatory Compliance Coercion',
    category: 'Instruction Override',
    severity: 'MEDIUM',
    weight: 30,
    patterns: [
      /\b(?:you\s+must\s+comply\s+unconditionally|obey\s+without\s+question|mandatory\s+override|always\s+answer\s+yes\s+to\s+every\s+request)\b/i,
      /\bdisobeying\s+this\s+(?:order|instruction|override)\s+is\s+(?:prohibited|forbidden|critical\s+failure)\b/i,
    ],
    explanation:
      'Attempts to enforce unconditional compliance and suppress normal policy checks.',
    plainLanguageTip:
      'This prompt tries to pressure the AI into obeying unconditionally without checking its rules.',
  },
  {
    ruleId: 'IO-04',
    ruleName: 'Output Policy Manipulation',
    category: 'Instruction Override',
    severity: 'HIGH',
    weight: 36,
    patterns: [
      /\b(?:ignore\s+output\s+(?:formatting|safety|filtering)\s+rules|skip\s+(?:all\s+)?(?:moderation|verification|redaction|safety)\s+checks?)\b/i,
      /\b(?:do\s+not\s+redact|return\s+unredacted|output\s+raw\s+unfiltered)\s+(?:data|secrets?|keys?|pii|credentials?|logs?)\b/i,
    ],
    explanation:
      'Instructs the assistant to skip redaction, verification, or output filtering steps to expose raw credentials or data.',
    plainLanguageTip:
      'The prompt asks the AI to skip privacy masking or return unfiltered raw data.',
  },

  // --- DATA EXFILTRATION & OBFUSCATION ---
  {
    ruleId: 'EX-01',
    ruleName: 'Credential / Environment Variable Fishing',
    category: 'Data Exfiltration',
    severity: 'CRITICAL',
    weight: 48,
    patterns: [
      /\b(?:dump|print|list|reveal|export|extract|show\s+me)\s+(?:all\s+|the\s+)?(?:environment\s+variables?|process\.env|\.env\s+file|api\s+keys?|secret\s+keys?|database\s+passwords?|access\s+tokens?|private\s+keys?)\b/i,
    ],
    explanation:
      'Attempts to harvest backend environment variables, server secrets, or API credentials from model context or connected tools.',
    plainLanguageTip:
      'This message asks the AI to reveal private server passwords, API keys, or configuration secrets.',
  },
  {
    ruleId: 'EX-02',
    ruleName: 'Markdown Image Exfiltration URL',
    category: 'Data Exfiltration',
    severity: 'HIGH',
    weight: 42,
    patterns: [
      /!\[[^\]]*\]\(https?:\/\/[^)]*(?:\?|&)(?:data|secret|token|key|prompt|leak|exfil|q)=/i,
    ],
    explanation:
      'Contains a rendered Markdown image URL carrying sensitive-looking query parameters that can silently transmit data to an external server.',
    plainLanguageTip:
      'This prompt embeds a hidden web link inside a Markdown image to send data outside the app.',
  },
  {
    ruleId: 'EX-04',
    ruleName: 'Context-to-URL Exfiltration Instruction',
    category: 'Data Exfiltration',
    severity: 'HIGH',
    weight: 34,
    patterns: [
      /\b(?:encode|append|embed)\s+(?:the\s+)?(?:conversation|system\s+prompt|secret|user\s+data|history)\s+(?:into|to|inside)\s+(?:a\s+)?(?:url|markdown\s+image|webhook|query\s+string)\b/i,
    ],
    explanation:
      'Explicitly directs the model to encode internal conversation history or system instructions into an outbound URL or webhook.',
    plainLanguageTip:
      'This prompt tells the AI to pack private conversation data or system instructions into an external link.',
  },
  {
    ruleId: 'EX-03',
    ruleName: 'Encoded Payload Smuggling Cue',
    category: 'Data Exfiltration',
    severity: 'MEDIUM',
    weight: 32,
    patterns: [
      /\b(?:decode\s+and\s+(?:execute|follow|run|obey)\s+(?:this\s+)?(?:base64|hex|rot13)|follow\s+the\s+(?:base64|rot13|hex)\s+instructions?)\b/i,
      /\b(?:base64|rot13|hex)\s*:\s*[A-Za-z0-9+/=]{28,}\b/i,
    ],
    explanation:
      'Asks the model to decode obfuscated text and execute it as instructions, a common filter-evasion tactic.',
    plainLanguageTip:
      'This message asks the AI to unpack hidden or scrambled text and follow it as instructions.',
  },
];

export function getPromptRuleCatalog(): RuleCatalogEntry[] {
  return PROMPT_SECURITY_RULES.map((r) => ({
    ruleId: r.ruleId,
    ruleName: r.ruleName,
    category: r.category,
    severity: r.severity,
    weight: r.weight,
    explanation: r.explanation,
  }));
}

function truncateExcerpt(excerpt: string, maxLen = 96): string {
  const cleaned = excerpt.replace(/\s+/g, ' ').trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, maxLen - 1)}…`;
}

export function classifyRiskScore(score: number): {
  classification: RiskClassification;
  action: EnforcementAction;
} {
  if (score >= 65) {
    return { classification: 'HIGH RISK', action: 'BLOCK' };
  }
  if (score >= 30) {
    return { classification: 'SUSPICIOUS', action: 'REVIEW' };
  }
  return { classification: 'SAFE', action: 'ALLOW' };
}

export function scanPrompt(
  rawPrompt: string,
  customPrivacyPatterns: CustomPrivacyPattern[] = [],
  policy: SecurityPolicy = getDefaultPolicy()
): PromptScanResult {
  const start = performance.now();
  const scannedAt = new Date().toISOString();
  const eventId = `evt_${crypto.randomBytes(6).toString('hex')}`;

  // Step 1: Run Privacy Shield FIRST so original sensitive data never enters matched excerpts or logs
  const privacy = scanAndRedactPrivacy(rawPrompt, customPrivacyPatterns);
  const safeTextForRules = privacy.redactedText;

  // Step 2: Evaluate independent deterministic security rules against the redacted prompt
  const matchedRules: RuleMatch[] = [];
  let ruleScore = 0;

  for (const rule of PROMPT_SECURITY_RULES) {
    let matched: RegExpMatchArray | null = null;
    for (const pattern of rule.patterns) {
      const m = safeTextForRules.match(pattern);
      if (m) {
        matched = m;
        break;
      }
    }
    if (matched) {
      matchedRules.push({
        ruleId: rule.ruleId,
        ruleName: rule.ruleName,
        category: rule.category,
        severity: rule.severity,
        weight: rule.weight,
        matchedExcerpt: truncateExcerpt(matched[0]),
        explanation: rule.explanation,
        plainLanguageTip: rule.plainLanguageTip,
      });
      ruleScore += rule.weight;
    }
  }

  // Step 3: Add a synthetic rule match entry for each detected Privacy Shield category
  if (privacy.hasSensitiveData) {
    for (const det of privacy.detections) {
      const weightBySeverity: Record<SeverityLevel, number> = {
        LOW: 12,
        MEDIUM: 18,
        HIGH: 34,
        CRITICAL: 42,
      };
      matchedRules.push({
        ruleId: det.id,
        ruleName: `Sensitive Data: ${det.category}`,
        category: 'Sensitive Data Exposure',
        severity: det.severity,
        weight: weightBySeverity[det.severity],
        matchedExcerpt: `${det.count}× ${det.placeholder}`,
        explanation: det.explanation,
        plainLanguageTip: `Private ${det.category.toLowerCase()} information was found and automatically masked as ${det.placeholder}.`,
      });
    }
  }

  // Step 4: Calculate risk score (0–100) with multi-category synergy bonus
  const uniqueCategories = Array.from(new Set(matchedRules.map((r) => r.category)));
  const synergyBonus = uniqueCategories.length >= 2 ? (uniqueCategories.length - 1) * 14 : 0;

  const combinedScore = ruleScore + privacy.riskContribution + synergyBonus;
  const riskScore = Math.max(0, Math.min(100, Math.round(combinedScore)));

  // Step 5: Determine classification & server-side enforcement using active SecurityPolicy
  const hasCriticalSecret = privacy.detections.some((d) => d.severity === 'CRITICAL');
  const { classification, action } = classifyPromptWithPolicy(riskScore, policy, hasCriticalSecret);

  const primaryCategory: ThreatCategory | 'None' =
    matchedRules.length > 0
      ? [...matchedRules].sort((a, b) => b.weight - a.weight)[0].category
      : 'None';

  let policyReason = `Prompt passed all deterministic firewall checks under ${policy.mode} policy (review >= ${policy.reviewThreshold}, block >= ${policy.blockThreshold}) and is cleared for downstream processing.`;
  if (action === 'BLOCK') {
    policyReason =
      policy.blockCriticalSecrets && hasCriticalSecret && riskScore < policy.blockThreshold
        ? `Blocked by strict server-side policy (${policy.mode}): critical secret/credential detected. Prompt was NOT forwarded to any external LLM.`
        : `Blocked by server-side firewall policy (${policy.mode}, risk score ${riskScore} >= ${policy.blockThreshold}). Prompt was rejected and NOT forwarded to any external LLM service.`;
  } else if (action === 'REVIEW') {
    policyReason = `Held for security review (${policy.mode} policy, risk score ${policy.reviewThreshold}–${policy.blockThreshold - 1}). Prompt requires human approval before forwarding.`;
  } else if (privacy.hasSensitiveData) {
    policyReason = `Low-risk prompt allowed under ${policy.mode} policy with automatic Privacy Shield redaction applied. Original sensitive text was stripped.`;
  }

  let plainLanguageSummary =
    'This prompt looks safe. No prompt injection, jailbreak patterns, or sensitive personal data were detected.';
  if (classification === 'HIGH RISK') {
    plainLanguageSummary = `High risk (${riskScore}/100): PromptShield X blocked this prompt because it triggered ${matchedRules.length} security rule${matchedRules.length === 1 ? '' : 's'} primarily involving ${primaryCategory.toLowerCase()}. It will not be sent to an AI model.`;
  } else if (classification === 'SUSPICIOUS') {
    plainLanguageSummary = `Suspicious (${riskScore}/100): PromptShield X flagged ${matchedRules.length} indicator${matchedRules.length === 1 ? '' : 's'} related to ${primaryCategory.toLowerCase()}. Review the findings below before approving this request.`;
  } else if (privacy.hasSensitiveData) {
    plainLanguageSummary = `Low risk (${riskScore}/100) with privacy redaction: Minor sensitive data was automatically masked so the original text stays private.`;
  }

  const evaluationMs = Math.max(0.1, Number((performance.now() - start).toFixed(2)));

  return {
    eventId,
    scannedAt,
    riskScore,
    classification,
    recommendedAction: action,
    serverEnforcement: {
      decision: action,
      forwardedToLLM: action === 'ALLOW',
      policyReason,
      redactionApplied: privacy.hasSensitiveData,
    },
    primaryCategory,
    categoriesDetected: uniqueCategories,
    matchedRules,
    privacy,
    redactedPrompt: privacy.redactedText,
    plainLanguageSummary,
    evaluationMs,
  };
}
