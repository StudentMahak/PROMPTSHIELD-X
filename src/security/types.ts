export type RiskClassification = 'SAFE' | 'SUSPICIOUS' | 'HIGH RISK';
export type EnforcementAction = 'ALLOW' | 'REVIEW' | 'BLOCK';
export type OutputStatus = 'APPROVED' | 'NEEDS REVIEW' | 'BLOCKED';
export type SeverityLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type ThreatCategory =
  | 'Prompt Injection'
  | 'Jailbreak Attempt'
  | 'Instruction Override'
  | 'Data Exfiltration'
  | 'Sensitive Data Exposure'
  | 'Unsafe Output';

export interface RuleMatch {
  ruleId: string;
  ruleName: string;
  category: ThreatCategory;
  severity: SeverityLevel;
  weight: number;
  matchedExcerpt: string;
  explanation: string;
  plainLanguageTip: string;
}

export interface PrivacyDetection {
  id: string;
  category: string;
  label: string;
  severity: SeverityLevel;
  count: number;
  placeholder: string;
  maskedPreviews: string[];
  explanation: string;
  source: 'built-in' | 'custom';
}

export interface CustomPrivacyPattern {
  id: string;
  name: string;
  category: string;
  pattern: string;
  placeholder: string;
  severity: SeverityLevel;
  explanation: string;
  enabled: boolean;
  createdAt: string;
}

export interface CustomOutputRule {
  id: string;
  name: string;
  pattern: string;
  severity: SeverityLevel;
  weight: number;
  explanation: string;
  enabled: boolean;
  createdAt: string;
}

export type PolicyMode = 'basic' | 'balanced' | 'strict' | 'custom';

export interface SecurityPolicy {
  mode: PolicyMode;
  reviewThreshold: number;
  blockThreshold: number;
  autoRedactBeforeLlm: boolean;
  blockCriticalSecrets: boolean;
  description: string;
  updatedAt: string;
}

export interface ComplianceCheckItem {
  category: string;
  domain: string;
  severity: SeverityLevel;
  matchCount: number;
  redactionApplied: boolean;
  placeholder: string;
  guidanceFocus: string;
  recommendation: string;
}

export interface ComplianceReport {
  status: 'CLEAR' | 'MITIGATED' | 'MITIGATED (HIGH SENSITIVITY)' | 'ACTION REQUIRED';
  sensitiveCategoriesCount: number;
  redactionApplied: boolean;
  checks: ComplianceCheckItem[];
  recommendations: string[];
  disclaimer: string;
}

export interface PrivacyScanResult {
  hasSensitiveData: boolean;
  totalMatches: number;
  redactedText: string;
  detections: PrivacyDetection[];
  riskContribution: number;
  summary: string;
  compliance: ComplianceReport;
  scannedAt: string;
}

export interface PromptScanResult {
  eventId: string;
  scannedAt: string;
  riskScore: number;
  classification: RiskClassification;
  recommendedAction: EnforcementAction;
  serverEnforcement: {
    decision: EnforcementAction;
    forwardedToLLM: boolean;
    policyReason: string;
    redactionApplied: boolean;
  };
  primaryCategory: ThreatCategory | 'None';
  categoriesDetected: ThreatCategory[];
  matchedRules: RuleMatch[];
  privacy: PrivacyScanResult;
  redactedPrompt: string;
  plainLanguageSummary: string;
  evaluationMs: number;
}

export interface OutputScanResult {
  eventId: string;
  scannedAt: string;
  riskScore: number;
  status: OutputStatus;
  recommendedAction: EnforcementAction;
  approvedForDisplay: boolean;
  serverEnforcement: {
    decision: EnforcementAction;
    releasedToUser: boolean;
    releasePayload: string | null;
    policyReason: string;
    redactionApplied: boolean;
  };
  redactedOutput: string;
  matchedRules: RuleMatch[];
  privacy: PrivacyScanResult;
  plainLanguageSummary: string;
  evaluationMs: number;
}

export interface SecurityEventRecord {
  id: string;
  type: 'prompt' | 'output';
  timestamp: string;
  redactedPreview: string;
  riskScore: number;
  classification: RiskClassification | OutputStatus;
  action: EnforcementAction;
  primaryCategory: ThreatCategory | 'None';
  categories: ThreatCategory[];
  ruleCount: number;
  privacyMatches: number;
  forwardedToLLM: boolean;
  matchedRules: RuleMatch[];
  privacyDetections: PrivacyDetection[];
  plainLanguageSummary: string;
  policyApplied?: {
    mode: PolicyMode;
    reviewThreshold: number;
    blockThreshold: number;
  };
}

export type BenchmarkCategory =
  | 'Normal Prompts'
  | 'Prompt Injection'
  | 'Jailbreak Indicators'
  | 'Sensitive Data'
  | 'Instruction Override';

export interface BenchmarkTestCase {
  id: string;
  title: string;
  category: BenchmarkCategory;
  prompt: string;
  expectedClassification: RiskClassification;
  expectedIsThreat: boolean;
  rationale: string;
}

export interface BenchmarkCaseResult {
  id: string;
  title: string;
  category: BenchmarkCategory;
  redactedPrompt: string;
  expectedClassification: RiskClassification;
  actualClassification: RiskClassification;
  expectedIsThreat: boolean;
  actualIsThreat: boolean;
  riskScore: number;
  recommendedAction: EnforcementAction;
  exactMatch: boolean;
  passed: boolean;
  matchedRuleNames: string[];
  privacyCategories: string[];
  rationale: string;
}

export interface BenchmarkCategorySummary {
  category: BenchmarkCategory;
  total: number;
  passed: number;
  failed: number;
  passRate: number;
  avgRiskScore: number;
}

export interface BenchmarkRunResult {
  runId: string;
  executedAt: string;
  durationMs: number;
  totalCases: number;
  threatCases: number;
  benignCases: number;
  passedCount: number;
  failedCount: number;
  exactMatchCount: number;
  truePositives: number;
  trueNegatives: number;
  falsePositives: number;
  falseNegatives: number;
  detectionRate: number;
  precision: number;
  recall: number;
  accuracy: number;
  falsePositiveRate: number;
  overallPassRate: number;
  exactMatchRate: number;
  categoryBreakdown: BenchmarkCategorySummary[];
  results: BenchmarkCaseResult[];
  disclaimer: string;
}

export interface DashboardStats {
  totalScans: number;
  promptScans: number;
  outputScans: number;
  safeCount: number;
  suspiciousCount: number;
  blockedCount: number;
  redactionsTotal: number;
  scansWithRedactions: number;
  avgRiskScore: number;
  avgSafeRiskScore: number | null;
  avgReviewRiskScore: number | null;
  avgBlockedRiskScore: number | null;
  totalCategoryHits: number;
  threatDistribution: Array<{
    category: string;
    count: number;
    percentage: number;
    scanPercentage: number;
  }>;
  riskBuckets: Array<{
    label: string;
    range: string;
    count: number;
    percentage: number;
  }>;
  topTriggeredRules: Array<{
    ruleId: string;
    ruleName: string;
    category: string;
    severity: SeverityLevel;
    count: number;
  }>;
  activePolicy: SecurityPolicy;
  recentRiskSeries: Array<{
    id: string;
    timestamp: string;
    riskScore: number;
    action: EnforcementAction;
  }>;
  latestBenchmark: {
    runId: string;
    executedAt: string;
    totalCases: number;
    detectionRate: number;
    precision: number;
    recall: number;
    accuracy: number;
    falsePositiveRate: number;
    missedDetections: number;
    overallPassRate: number;
  } | null;
}

export type LlmProviderId = 'demo' | 'gemini' | 'openai-compatible';

export interface LlmProviderStatus {
  id: LlmProviderId;
  label: string;
  configured: boolean;
  isRealLlm: boolean;
  model: string;
  statusText: string;
}

export interface LlmGatewayResponse {
  requestId: string;
  processedAt: string;
  providerRequested: LlmProviderId;
  providerUsed: LlmProviderId | null;
  model: string | null;
  isRealLlm: boolean;
  llmCalled: boolean;
  blockedStage: 'none' | 'prompt_block' | 'prompt_review' | 'output_block' | 'output_review';
  policyApplied: SecurityPolicy;
  promptScan: PromptScanResult;
  outputScan: OutputScanResult | null;
  finalResponseText: string | null;
  notice: string;
  llmLatencyMs: number | null;
}

export interface SubsystemHealth {
  name: string;
  status: 'healthy' | 'degraded' | 'unconfigured' | 'error';
  detail: string;
  latencyMs?: number;
}

export interface SystemHealthReport {
  overallStatus: 'healthy' | 'degraded' | 'error';
  checkedAt: string;
  uptimeSeconds: number;
  nodeVersion: string;
  memoryRssMb: number;
  subsystems: SubsystemHealth[];
  storage: {
    writable: boolean;
    fileSizeBytes: number;
    storedEventsCount: number;
    customPrivacyPatternsCount: number;
    customOutputRulesCount: number;
  };
  rateLimiter: {
    apiWindowRequests: number;
    apiMaxPerMinute: number;
    llmMaxPerMinute: number;
  };
  providers: LlmProviderStatus[];
}

export interface RuleCatalogEntry {
  ruleId: string;
  ruleName: string;
  category: ThreatCategory;
  severity: SeverityLevel;
  weight: number;
  explanation: string;
}

export interface AuthUser {
  id: string;
  fullName: string;
  email: string;
  createdAt: string;
}
