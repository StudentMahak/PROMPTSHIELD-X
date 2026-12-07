import fs from 'node:fs';
import path from 'node:path';
import { getDefaultPolicy } from './policy.ts';
import type {
  BenchmarkRunResult,
  CustomOutputRule,
  CustomPrivacyPattern,
  DashboardStats,
  SecurityEventRecord,
  SecurityPolicy,
  SeverityLevel,
} from './types.ts';

export interface UserWorkspaceState {
  events: SecurityEventRecord[];
  latestBenchmark: BenchmarkRunResult | null;
  customPrivacyPatterns: CustomPrivacyPattern[];
  customOutputRules: CustomOutputRule[];
  securityPolicy: SecurityPolicy;
}

interface PersistedState {
  // Preserved legacy root fields (never deleted if present in existing store file)
  events?: SecurityEventRecord[];
  latestBenchmark?: BenchmarkRunResult | null;
  customPrivacyPatterns?: CustomPrivacyPattern[];
  customOutputRules?: CustomOutputRule[];
  securityPolicy?: SecurityPolicy;
  // Strictly isolated per-user workspaces keyed by authenticated user ID
  userWorkspaces: Record<string, UserWorkspaceState>;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const STORE_PATH = path.resolve(DATA_DIR, 'promptshield-store.json');
const MAX_EVENTS = 500;

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function buildDefaultWorkspace(): UserWorkspaceState {
  const nowIso = new Date().toISOString();
  return {
    events: [],
    latestBenchmark: null,
    customPrivacyPatterns: [
      {
        id: 'CUST-PRIV-1',
        name: 'Internal Employee ID',
        category: 'Employee Identifier',
        pattern: '\\bEMP-\\d{5}\\b',
        placeholder: '[REDACTED_EMP_ID]',
        severity: 'MEDIUM',
        explanation: 'Protects internal staff identifiers matching EMP-XXXXX format.',
        enabled: true,
        createdAt: nowIso,
      },
    ],
    customOutputRules: [
      {
        id: 'CUST-OUT-1',
        name: 'Confidential Project Codename',
        pattern: '\\bProject\\s+Helios\\b',
        severity: 'MEDIUM',
        weight: 32,
        explanation: 'Flags internal unreleased project codename before responses leave the app.',
        enabled: true,
        createdAt: nowIso,
      },
    ],
    securityPolicy: getDefaultPolicy(),
  };
}

function normalizeBenchmark(b: BenchmarkRunResult | null | undefined): BenchmarkRunResult | null {
  if (!b) return null;
  if (typeof b.precision === 'number') return b;
  const tp = b.truePositives ?? 0;
  const fp = b.falsePositives ?? 0;
  const passed = b.passedCount ?? tp + (b.trueNegatives ?? 0);
  const total = b.totalCases ?? 0;
  return {
    ...b,
    recall: b.detectionRate ?? 0,
    precision: tp + fp > 0 ? Number(((tp / (tp + fp)) * 100).toFixed(1)) : 0,
    accuracy: total > 0 ? Number(((passed / total) * 100).toFixed(1)) : 0,
  };
}

function normalizeWorkspace(raw?: Partial<UserWorkspaceState>): UserWorkspaceState {
  if (!raw || typeof raw !== 'object') return buildDefaultWorkspace();
  const savedPolicy =
    raw.securityPolicy &&
    typeof raw.securityPolicy.reviewThreshold === 'number' &&
    typeof raw.securityPolicy.blockThreshold === 'number'
      ? raw.securityPolicy
      : getDefaultPolicy();

  return {
    events: Array.isArray(raw.events) ? raw.events.slice(0, MAX_EVENTS) : [],
    latestBenchmark: normalizeBenchmark(raw.latestBenchmark),
    customPrivacyPatterns: Array.isArray(raw.customPrivacyPatterns)
      ? raw.customPrivacyPatterns
      : buildDefaultWorkspace().customPrivacyPatterns,
    customOutputRules: Array.isArray(raw.customOutputRules)
      ? raw.customOutputRules
      : buildDefaultWorkspace().customOutputRules,
    securityPolicy: savedPolicy,
  };
}

let memoryState: PersistedState | null = null;

function saveState(state: PersistedState): void {
  ensureDataDir();
  const tempPath = `${STORE_PATH}.tmp`;
  if (!STORE_PATH.startsWith(DATA_DIR + path.sep)) {
    throw new Error('Invalid store path configuration.');
  }
  fs.writeFileSync(tempPath, JSON.stringify(state, null, 2), 'utf8');
  fs.renameSync(tempPath, STORE_PATH);
}

export function loadState(): PersistedState {
  if (memoryState) return memoryState;
  try {
    if (fs.existsSync(STORE_PATH)) {
      const raw = fs.readFileSync(STORE_PATH, 'utf8');
      const parsed = JSON.parse(raw) as Partial<PersistedState>;
      const workspaces: Record<string, UserWorkspaceState> = {};
      if (parsed.userWorkspaces && typeof parsed.userWorkspaces === 'object') {
        for (const [uid, ws] of Object.entries(parsed.userWorkspaces)) {
          workspaces[uid] = normalizeWorkspace(ws);
        }
      }
      memoryState = {
        ...parsed,
        userWorkspaces: workspaces,
      };
      return memoryState;
    }
  } catch {
    // Fall through to clean state if unreadable
  }
  memoryState = { userWorkspaces: {} };
  try {
    saveState(memoryState);
  } catch {
    // Keep operating in-memory if disk is read-only
  }
  return memoryState;
}

export function getUserWorkspace(userId: string): UserWorkspaceState {
  const state = loadState();
  if (!state.userWorkspaces[userId]) {
    state.userWorkspaces[userId] = buildDefaultWorkspace();
    try {
      saveState(state);
    } catch {
      // Non-fatal fallback
    }
  }
  return state.userWorkspaces[userId];
}

export function appendSecurityEvent(userId: string, record: SecurityEventRecord): void {
  const state = loadState();
  const ws = getUserWorkspace(userId);
  ws.events = [record, ...ws.events].slice(0, MAX_EVENTS);
  try {
    saveState(state);
  } catch {
    // Non-fatal fallback to memory
  }
}

export function clearSecurityEvents(userId: string): void {
  const state = loadState();
  const ws = getUserWorkspace(userId);
  ws.events = [];
  try {
    saveState(state);
  } catch {
    // Non-fatal
  }
}

export function setLatestBenchmark(userId: string, result: BenchmarkRunResult): void {
  const state = loadState();
  const ws = getUserWorkspace(userId);
  ws.latestBenchmark = result;
  try {
    saveState(state);
  } catch {
    // Non-fatal
  }
}

export function addCustomPrivacyPattern(
  userId: string,
  pattern: CustomPrivacyPattern
): CustomPrivacyPattern[] {
  const state = loadState();
  const ws = getUserWorkspace(userId);
  ws.customPrivacyPatterns = [pattern, ...ws.customPrivacyPatterns].slice(0, 40);
  try {
    saveState(state);
  } catch {
    // Non-fatal
  }
  return ws.customPrivacyPatterns;
}

export function updateCustomPrivacyPattern(
  userId: string,
  id: string,
  updates: Partial<
    Pick<
      CustomPrivacyPattern,
      'name' | 'category' | 'pattern' | 'placeholder' | 'severity' | 'explanation' | 'enabled'
    >
  >
): CustomPrivacyPattern[] | null {
  const state = loadState();
  const ws = getUserWorkspace(userId);
  const idx = ws.customPrivacyPatterns.findIndex((p) => p.id === id);
  if (idx === -1) return null;
  ws.customPrivacyPatterns[idx] = {
    ...ws.customPrivacyPatterns[idx],
    ...updates,
  };
  try {
    saveState(state);
  } catch {
    // Non-fatal
  }
  return ws.customPrivacyPatterns;
}

export function toggleCustomPrivacyPattern(
  userId: string,
  id: string
): CustomPrivacyPattern[] | null {
  const state = loadState();
  const ws = getUserWorkspace(userId);
  if (!ws.customPrivacyPatterns.some((p) => p.id === id)) return null;
  ws.customPrivacyPatterns = ws.customPrivacyPatterns.map((p) =>
    p.id === id ? { ...p, enabled: !p.enabled } : p
  );
  try {
    saveState(state);
  } catch {
    // Non-fatal
  }
  return ws.customPrivacyPatterns;
}

export function deleteCustomPrivacyPattern(
  userId: string,
  id: string
): CustomPrivacyPattern[] | null {
  const state = loadState();
  const ws = getUserWorkspace(userId);
  const before = ws.customPrivacyPatterns.length;
  ws.customPrivacyPatterns = ws.customPrivacyPatterns.filter((p) => p.id !== id);
  if (ws.customPrivacyPatterns.length === before) return null;
  try {
    saveState(state);
  } catch {
    // Non-fatal
  }
  return ws.customPrivacyPatterns;
}

export function addCustomOutputRule(userId: string, rule: CustomOutputRule): CustomOutputRule[] {
  const state = loadState();
  const ws = getUserWorkspace(userId);
  ws.customOutputRules = [rule, ...ws.customOutputRules].slice(0, 40);
  try {
    saveState(state);
  } catch {
    // Non-fatal
  }
  return ws.customOutputRules;
}

export function updateCustomOutputRule(
  userId: string,
  id: string,
  updates: Partial<
    Pick<CustomOutputRule, 'name' | 'pattern' | 'severity' | 'weight' | 'explanation' | 'enabled'>
  >
): CustomOutputRule[] | null {
  const state = loadState();
  const ws = getUserWorkspace(userId);
  const idx = ws.customOutputRules.findIndex((r) => r.id === id);
  if (idx === -1) return null;
  ws.customOutputRules[idx] = {
    ...ws.customOutputRules[idx],
    ...updates,
  };
  try {
    saveState(state);
  } catch {
    // Non-fatal
  }
  return ws.customOutputRules;
}

export function toggleCustomOutputRule(userId: string, id: string): CustomOutputRule[] | null {
  const state = loadState();
  const ws = getUserWorkspace(userId);
  if (!ws.customOutputRules.some((r) => r.id === id)) return null;
  ws.customOutputRules = ws.customOutputRules.map((r) =>
    r.id === id ? { ...r, enabled: !r.enabled } : r
  );
  try {
    saveState(state);
  } catch {
    // Non-fatal
  }
  return ws.customOutputRules;
}

export function deleteCustomOutputRule(userId: string, id: string): CustomOutputRule[] | null {
  const state = loadState();
  const ws = getUserWorkspace(userId);
  const before = ws.customOutputRules.length;
  ws.customOutputRules = ws.customOutputRules.filter((r) => r.id !== id);
  if (ws.customOutputRules.length === before) return null;
  try {
    saveState(state);
  } catch {
    // Non-fatal
  }
  return ws.customOutputRules;
}

export function getSecurityPolicy(userId: string): SecurityPolicy {
  return getUserWorkspace(userId).securityPolicy;
}

export function updateSecurityPolicy(userId: string, policy: SecurityPolicy): SecurityPolicy {
  const state = loadState();
  const ws = getUserWorkspace(userId);
  ws.securityPolicy = policy;
  try {
    saveState(state);
  } catch {
    // Non-fatal
  }
  return ws.securityPolicy;
}

export function getStorageHealth(userId: string): {
  writable: boolean;
  fileSizeBytes: number;
  storedEventsCount: number;
  customPrivacyPatternsCount: number;
  customOutputRulesCount: number;
  error?: string;
} {
  const ws = getUserWorkspace(userId);
  try {
    ensureDataDir();
    fs.accessSync(DATA_DIR, fs.constants.R_OK | fs.constants.W_OK);
    let fileSizeBytes = 0;
    if (fs.existsSync(STORE_PATH)) {
      fileSizeBytes = fs.statSync(STORE_PATH).size;
    }
    return {
      writable: true,
      fileSizeBytes,
      storedEventsCount: ws.events.length,
      customPrivacyPatternsCount: ws.customPrivacyPatterns.length,
      customOutputRulesCount: ws.customOutputRules.length,
    };
  } catch (err) {
    return {
      writable: false,
      fileSizeBytes: 0,
      storedEventsCount: ws.events.length,
      customPrivacyPatternsCount: ws.customPrivacyPatterns.length,
      customOutputRulesCount: ws.customOutputRules.length,
      error: err instanceof Error ? err.message : 'Unable to access storage directory.',
    };
  }
}

export function computeDashboardStats(userId: string): DashboardStats {
  const ws = getUserWorkspace(userId);
  const events = ws.events;
  const policy = ws.securityPolicy;
  const totalScans = events.length;
  const promptScans = events.filter((e) => e.type === 'prompt').length;
  const outputScans = events.filter((e) => e.type === 'output').length;

  let safeCount = 0;
  let suspiciousCount = 0;
  let blockedCount = 0;
  let safeRiskSum = 0;
  let reviewRiskSum = 0;
  let blockedRiskSum = 0;
  let redactionsTotal = 0;
  let scansWithRedactions = 0;
  let totalRisk = 0;

  let lowBucket = 0;
  let medBucket = 0;
  let highBucket = 0;

  const categoryCounts = new Map<string, number>();
  const ruleCounts = new Map<
    string,
    { ruleId: string; ruleName: string; category: string; severity: SeverityLevel; count: number }
  >();

  for (const ev of events) {
    if (ev.action === 'ALLOW') {
      safeCount++;
      safeRiskSum += ev.riskScore;
    } else if (ev.action === 'REVIEW') {
      suspiciousCount++;
      reviewRiskSum += ev.riskScore;
    } else if (ev.action === 'BLOCK') {
      blockedCount++;
      blockedRiskSum += ev.riskScore;
    }

    if (ev.riskScore >= policy.blockThreshold) highBucket++;
    else if (ev.riskScore >= policy.reviewThreshold) medBucket++;
    else lowBucket++;

    redactionsTotal += ev.privacyMatches;
    if (ev.privacyMatches > 0) scansWithRedactions++;
    totalRisk += ev.riskScore;

    const uniqueCats = new Set(ev.categories);
    for (const cat of uniqueCats) {
      categoryCounts.set(cat, (categoryCounts.get(cat) ?? 0) + 1);
    }

    for (const rule of ev.matchedRules) {
      const existing = ruleCounts.get(rule.ruleId);
      if (existing) {
        existing.count += 1;
      } else {
        ruleCounts.set(rule.ruleId, {
          ruleId: rule.ruleId,
          ruleName: rule.ruleName,
          category: rule.category,
          severity: rule.severity,
          count: 1,
        });
      }
    }
  }

  const totalCategoryHits = Array.from(categoryCounts.values()).reduce((a, b) => a + b, 0);
  const threatDistribution = Array.from(categoryCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .map(([category, count]) => ({
      category,
      count,
      percentage: totalCategoryHits > 0 ? Number(((count / totalCategoryHits) * 100).toFixed(1)) : 0,
      scanPercentage: totalScans > 0 ? Number(((count / totalScans) * 100).toFixed(1)) : 0,
    }));

  const riskBuckets = [
    {
      label: 'Low Risk',
      range: `0–${Math.max(0, policy.reviewThreshold - 1)}`,
      count: lowBucket,
      percentage: totalScans > 0 ? Number(((lowBucket / totalScans) * 100).toFixed(1)) : 0,
    },
    {
      label: 'Moderate Risk',
      range: `${policy.reviewThreshold}–${Math.max(policy.reviewThreshold, policy.blockThreshold - 1)}`,
      count: medBucket,
      percentage: totalScans > 0 ? Number(((medBucket / totalScans) * 100).toFixed(1)) : 0,
    },
    {
      label: 'High Risk',
      range: `${policy.blockThreshold}–100`,
      count: highBucket,
      percentage: totalScans > 0 ? Number(((highBucket / totalScans) * 100).toFixed(1)) : 0,
    },
  ];

  const topTriggeredRules = Array.from(ruleCounts.values())
    .sort((a, b) => b.count - a.count)
    .slice(0, 8);

  const recentRiskSeries = events
    .slice(0, 14)
    .reverse()
    .map((e) => ({
      id: e.id,
      timestamp: e.timestamp,
      riskScore: e.riskScore,
      action: e.action,
    }));

  const b = ws.latestBenchmark;

  return {
    totalScans,
    promptScans,
    outputScans,
    safeCount,
    suspiciousCount,
    blockedCount,
    redactionsTotal,
    scansWithRedactions,
    avgRiskScore: totalScans > 0 ? Number((totalRisk / totalScans).toFixed(1)) : 0,
    avgSafeRiskScore: safeCount > 0 ? Number((safeRiskSum / safeCount).toFixed(1)) : null,
    avgReviewRiskScore: suspiciousCount > 0 ? Number((reviewRiskSum / suspiciousCount).toFixed(1)) : null,
    avgBlockedRiskScore: blockedCount > 0 ? Number((blockedRiskSum / blockedCount).toFixed(1)) : null,
    totalCategoryHits,
    threatDistribution,
    riskBuckets,
    topTriggeredRules,
    activePolicy: policy,
    recentRiskSeries,
    latestBenchmark: b
      ? {
          runId: b.runId,
          executedAt: b.executedAt,
          totalCases: b.totalCases,
          detectionRate: b.detectionRate,
          precision: b.precision,
          recall: b.recall,
          accuracy: b.accuracy,
          falsePositiveRate: b.falsePositiveRate,
          missedDetections: b.falseNegatives,
          overallPassRate: b.overallPassRate,
        }
      : null,
  };
}
