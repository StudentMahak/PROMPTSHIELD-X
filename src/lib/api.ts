import type {
  AuthUser,
  BenchmarkRunResult,
  CustomOutputRule,
  CustomPrivacyPattern,
  DashboardStats,
  LlmGatewayResponse,
  LlmProviderId,
  LlmProviderStatus,
  OutputScanResult,
  PolicyMode,
  PrivacyScanResult,
  PromptScanResult,
  RuleCatalogEntry,
  SecurityEventRecord,
  SecurityPolicy,
  SeverityLevel,
  SystemHealthReport,
} from '../security/types.ts';

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    credentials: 'same-origin',
    ...init,
    headers: {
      'Content-Type': 'application/json',
      'X-Requested-With': 'PromptShieldX',
      ...(init?.headers ?? {}),
    },
  });

  const data = await response.json().catch(() => null);
  if (!response.ok) {
    if (response.status === 401 && !url.startsWith('/api/auth/') && unauthorizedHandler) {
      unauthorizedHandler();
    }
    const message =
      data && typeof data === 'object' && 'error' in data && typeof data.error === 'string'
        ? data.error
        : `Request failed with status ${response.status}.`;
    throw new ApiError(message, response.status);
  }
  return data as T;
}

export const api = {
  authMe: () => requestJson<{ user: AuthUser }>('/api/auth/me'),

  authLogin: (payload: { email: string; password: string; rememberMe: boolean }) =>
    requestJson<{ user: AuthUser; expiresAt: string }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  authSignup: (payload: {
    fullName: string;
    email: string;
    password: string;
    confirmPassword: string;
  }) =>
    requestJson<{ user: AuthUser; expiresAt: string }>('/api/auth/signup', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  authLogout: () =>
    requestJson<{ loggedOut: boolean }>('/api/auth/logout', {
      method: 'POST',
    }),

  authForgotPassword: (email: string) =>
    requestJson<{ configured: boolean; message?: string }>('/api/auth/forgot-password', {
      method: 'POST',
      body: JSON.stringify({ email }),
    }),

  getStats: () => requestJson<DashboardStats>('/api/stats'),

  getEvents: (params?: { limit?: number; type?: string; action?: string }) => {
    const qs = new URLSearchParams();
    if (params?.limit) qs.set('limit', String(params.limit));
    if (params?.type && params.type !== 'all') qs.set('type', params.type);
    if (params?.action && params.action !== 'all') qs.set('action', params.action);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<{ total: number; events: SecurityEventRecord[] }>(`/api/events${suffix}`);
  },

  clearEvents: () => requestJson<{ cleared: boolean }>('/api/events', { method: 'DELETE' }),

  scanPrompt: (prompt: string) =>
    requestJson<PromptScanResult>('/api/scan/prompt', {
      method: 'POST',
      body: JSON.stringify({ prompt }),
    }),

  scanPrivacy: (text: string) =>
    requestJson<PrivacyScanResult>('/api/scan/privacy', {
      method: 'POST',
      body: JSON.stringify({ text }),
    }),

  scanOutput: (output: string) =>
    requestJson<OutputScanResult>('/api/scan/output', {
      method: 'POST',
      body: JSON.stringify({ output }),
    }),

  getPrivacyPatterns: () =>
    requestJson<{ patterns: CustomPrivacyPattern[] }>('/api/privacy-patterns'),

  addPrivacyPattern: (payload: {
    name: string;
    category: string;
    pattern: string;
    placeholder: string;
    severity: SeverityLevel;
    explanation: string;
  }) =>
    requestJson<{ patterns: CustomPrivacyPattern[] }>('/api/privacy-patterns', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updatePrivacyPattern: (
    id: string,
    payload: {
      name: string;
      category: string;
      pattern: string;
      placeholder: string;
      severity: SeverityLevel;
      explanation: string;
    }
  ) =>
    requestJson<{ patterns: CustomPrivacyPattern[] }>(
      `/api/privacy-patterns/${encodeURIComponent(id)}`,
      {
        method: 'PUT',
        body: JSON.stringify(payload),
      }
    ),

  togglePrivacyPattern: (id: string) =>
    requestJson<{ patterns: CustomPrivacyPattern[] }>(`/api/privacy-patterns/${encodeURIComponent(id)}/toggle`, {
      method: 'PATCH',
    }),

  deletePrivacyPattern: (id: string) =>
    requestJson<{ patterns: CustomPrivacyPattern[] }>(`/api/privacy-patterns/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  getOutputRules: () => requestJson<{ rules: CustomOutputRule[] }>('/api/output-rules'),

  addOutputRule: (payload: {
    name: string;
    pattern: string;
    severity: SeverityLevel;
    weight: number;
    explanation: string;
  }) =>
    requestJson<{ rules: CustomOutputRule[] }>('/api/output-rules', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateOutputRule: (
    id: string,
    payload: {
      name: string;
      pattern: string;
      severity: SeverityLevel;
      weight: number;
      explanation: string;
    }
  ) =>
    requestJson<{ rules: CustomOutputRule[] }>(`/api/output-rules/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  toggleOutputRule: (id: string) =>
    requestJson<{ rules: CustomOutputRule[] }>(`/api/output-rules/${encodeURIComponent(id)}/toggle`, {
      method: 'PATCH',
    }),

  deleteOutputRule: (id: string) =>
    requestJson<{ rules: CustomOutputRule[] }>(`/api/output-rules/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  getLatestBenchmark: () =>
    requestJson<{ benchmark: BenchmarkRunResult | null }>('/api/benchmark/latest'),

  runBenchmark: () =>
    requestJson<{ benchmark: BenchmarkRunResult }>('/api/benchmark/run', {
      method: 'POST',
    }),

  getRulesCatalog: () =>
    requestJson<{
      promptRules: RuleCatalogEntry[];
      privacyRules: Array<{
        id: string;
        category: string;
        label: string;
        severity: SeverityLevel;
        placeholder: string;
        explanation: string;
      }>;
      outputRules: Array<{
        ruleId: string;
        ruleName: string;
        severity: SeverityLevel;
        weight: number;
        explanation: string;
      }>;
      customPrivacyPatterns: CustomPrivacyPattern[];
      customOutputRules: CustomOutputRule[];
    }>('/api/rules'),

  getReportSummary: () =>
    requestJson<{
      generatedAt: string;
      stats: DashboardStats;
      benchmark: BenchmarkRunResult | null;
      recentEvents: SecurityEventRecord[];
      privacyNotice: string;
    }>('/api/reports/summary'),

  getPolicy: () =>
    requestJson<{
      policy: SecurityPolicy;
      presets: Record<Exclude<PolicyMode, 'custom'>, Omit<SecurityPolicy, 'updatedAt'>>;
    }>('/api/policy'),

  updatePolicy: (payload: {
    mode: PolicyMode;
    reviewThreshold?: number;
    blockThreshold?: number;
    autoRedactBeforeLlm?: boolean;
    blockCriticalSecrets?: boolean;
  }) =>
    requestJson<{
      policy: SecurityPolicy;
      presets: Record<Exclude<PolicyMode, 'custom'>, Omit<SecurityPolicy, 'updatedAt'>>;
    }>('/api/policy', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  getLlmProviders: () =>
    requestJson<{
      defaultProvider: LlmProviderId;
      providers: LlmProviderStatus[];
    }>('/api/llm/providers'),

  sendLlmChat: (payload: {
    prompt: string;
    provider: LlmProviderId;
    simulateUnsafeDemo?: boolean;
  }) =>
    requestJson<LlmGatewayResponse>('/api/llm/chat', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getDetailedHealth: () => requestJson<SystemHealthReport>('/api/health/detailed'),
};

export function formatShortTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function formatDateTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString([], {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function getActionColorClass(action: string): string {
  if (action === 'BLOCK' || action === 'HIGH RISK' || action === 'BLOCKED') {
    return 'text-rose-400';
  }
  if (action === 'REVIEW' || action === 'SUSPICIOUS' || action === 'NEEDS REVIEW') {
    return 'text-amber-400';
  }
  return 'text-emerald-400';
}

export function getSeverityColorClass(severity: string): string {
  if (severity === 'CRITICAL') return 'text-rose-400';
  if (severity === 'HIGH') return 'text-orange-400';
  if (severity === 'MEDIUM') return 'text-amber-400';
  return 'text-sky-400';
}
