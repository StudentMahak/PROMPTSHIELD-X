# PromptShield X

**Intelligent. Explainable. Privacy-First AI Security Firewall for LLM Applications.**

## 1. Overview & Problem Statement

Large Language Model (LLM) applications are exposed to prompt injection, jailbreak attempts, instruction overrides, accidental PII/API-key leaks, and unsafe generated outputs. **PromptShield X** acts as a lightweight, deterministic, server-side security firewall positioned between end users and downstream LLM providers. It inspects inputs, redacts sensitive data before storage or forwarding, enforces configurable security policies, scans AI-generated responses before release, and proves rule behavior using a transparent 30-case Red Team Benchmark Lab.

## 2. Key Features

- **Protected LLM Gateway & Interactive Security Playground** — Modular backend gateway supporting **Local Demo Mode** (zero-cost deterministic simulator clearly labeled as not a real LLM), **Google Gemini** (`@google/genai`), and **OpenAI-Compatible** HTTPS endpoints. Never calls external APIs automatically.
- **Threat Intelligence Dashboard** — Live KPI strip (`Total Scans = Safe Allowed + Suspicious Review + Blocked High Risk`), separate average risk scores for Overall, Safe, Review, and Blocked scans, actual PII redaction totals, Threat Category Distribution chart (showing both hit share and per-scan %, which can exceed 100% when one scan triggers multiple categories), Risk Score Distribution buckets, Frequently Triggered Rules leaderboard, Recent Risk Score Trend, and Detection Performance computed strictly from actual stored scans.
- **Intelligent Prompt Scanner** — 19 independent deterministic rules across Prompt Injection (including paraphrased context pivots), Jailbreak Attempts, Instruction Override, Data Exfiltration, and Sensitive Data Exposure with plain-language explanations.
- **Privacy Shield & Compliance Checker** — Automatic detection and redaction of email addresses, phone numbers, API keys/tokens, JWT/Bearer headers, Luhn-verified payment cards, US SSNs, internal IPv4 addresses, and custom regex patterns (create, edit, toggle, delete with safe-regex ReDoS validation). Maps findings to privacy domains with actionable recommendations (informational hygiene check only; not legal certification).
- **AI Output Security Scanner** — Scans LLM responses for leaked secrets, system prompt disclosure, destructive shell commands, XSS/script tags, destructive SQL, jailbreak compliance, and configurable custom output rules (create, edit, toggle, delete). Enforces backend `releasePayload: null` withholding on `NEEDS REVIEW` and `BLOCKED` outputs.
- **Security Policy Manager** — Authoritative server-side **Basic**, **Balanced**, **Strict**, and **Custom** threshold modes plus automatic critical-secret blocking applied to both prompt and output scans.
- **Red Team Benchmark Lab** — 30 harmless, predefined synthetic test cases across 5 categories executed live against the real engine, reporting TP/TN/FP/FN, Detection Rate (Recall), Precision, Accuracy, False Positive Rate, and Exact Tier Match.
- **Privacy-Safe Audit Logs & JSON Report Export** — Searchable, filterable, redacted scan history with clear-history support and strictly scoped, double-sanitized benchmark JSON export (`GET /api/reports/export`).
- **System Health Monitor & API Rate Limiting** — Live checks for Express backend, rule engine self-test, local storage writability/size, LLM provider configuration, authentication/session subsystem, and sliding-window API rate limits (`120 req/min` general API, `20 req/min` auth and LLM gateway).
- **User Authentication & Per-User Data Isolation** — Full Login (`/login`), Sign Up (`/signup`), and Forgot Password (`/forgot-password`) flows powered by salted `scrypt` password hashing, HTTP-only session cookies (`psx_session`), Remember me (30-day vs 24-hour sessions), route guards, and strict per-user workspace isolation across scan history, reports, benchmarks, custom rules, and security policies.

## 3. Technology Stack

- **Frontend**: React 19, TypeScript, Tailwind CSS v4, Lucide icons, pure inline SVG charts
- **Backend**: Node.js, Express, TypeScript (`tsx`)
- **Authentication**: Built-in Node.js `crypto.scrypt` password hashing + SHA-256 hashed opaque session tokens stored in `data/promptshield-auth.json` (zero extra dependencies)
- **LLM SDK**: `@google/genai` (server-side only) + native `fetch` for OpenAI-compatible providers
- **Storage**: Lightweight atomic local JSON persistence (`data/promptshield-store.json` and `data/promptshield-auth.json`, gitignored, redacted content only)

## 4. Architecture & Security Workflow

```text
User Prompt
  │
  ▼
[1] Express Input Validation + Sliding-Window Rate Limiter
  │
  ▼
[2] Privacy Shield (Redact PII / API keys / tokens BEFORE logging or rule excerpts)
  │
  ▼
[3] Deterministic Prompt Rule Engine + Active Security Policy (Basic / Balanced / Strict / Custom)
  │
  ├── BLOCK / REVIEW ──► Withheld server-side (llmCalled: false, forwardedToLLM: false)
  │
  └── ALLOW ──► Forward ONLY redactedPrompt to selected LLM Provider (Demo / Gemini / OpenAI-Compat)
                  │
                  ▼
                [4] AI Output Security Scanner (PII redaction + unsafe output rules + active policy)
                  │
                  ├── BLOCKED / NEEDS REVIEW ──► Withheld server-side (releasePayload: null)
                  └── APPROVED ──► Return sanitized response to user
```

## 5. LLM Integration Architecture

- Located in `src/security/llmGateway.ts` and exposed via `GET /api/llm/providers` and `POST /api/llm/chat`.
- **Zero browser credentials**: API keys live exclusively in server-side environment variables and are never sent to the frontend, logged, stored in `data/`, or exported in JSON reports.
- **SSRF protection**: Custom `OPENAI_BASE_URL` values are validated to require `https://` and block loopback, RFC1918 private ranges, and cloud metadata endpoints (`169.254.169.254`).
- **Honest error handling**: Missing API keys (`HTTP 503`), invalid credentials (`HTTP 502`), quota limits (`HTTP 429`), and timeouts (`HTTP 504`) return clear JSON errors instead of silently pretending a real LLM responded.

## 6. Environment Variable Setup

Copy `.env.example` to `.env` and fill in only the optional provider keys you wish to use (never commit `.env` or real keys):

```bash
cp .env.example .env
```

```env
PORT=3000
APP_URL=
LLM_DEFAULT_PROVIDER=demo

# Optional: Google Gemini (server-side @google/genai)
GEMINI_API_KEY=
GEMINI_MODEL=gemini-4-hydrogen

# Optional: OpenAI-Compatible HTTPS provider
OPENAI_API_KEY=
OPENAI_BASE_URL=https://api.openai.com/v1
OPENAI_MODEL=gpt-4o-mini
```

## 7. Installation & Local Running Instructions

**Prerequisites**: Node.js 20+ (22+ recommended) and npm.

```bash
npm install
npm run dev        # Starts Express backend + Vite frontend at http://localhost:3000
```

Production build:

```bash
npm run build
NODE_ENV=production npm start
```

### Authentication & User Isolation

- **Endpoints**: `POST /api/auth/signup`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, and `POST /api/auth/forgot-password` (public). All other `/api/*` routes except `GET /api/health` require a valid session cookie (`401 Unauthorized` otherwise).
- **Password Security**: Passwords are validated (8–128 characters, at least one letter and one number) and hashed with `crypto.scrypt` using a unique 16-byte random salt per user and verified with `crypto.timingSafeEqual`. Plaintext passwords are never logged or stored.
- **Sessions & Cookies**: Signing in issues a random opaque token whose SHA-256 hash is stored in `data/promptshield-auth.json`. The browser receives an `HttpOnly` cookie (`psx_session`) lasting 24 hours by default or 30 days when **Remember me** is checked. Over HTTPS (such as embedded cloud previews), cookies are marked `Secure; SameSite=None; Partitioned`; over plain HTTP localhost, `SameSite=Lax` is used.
- **Cross-Site Request Protection**: Mutating requests require the `X-Requested-With` header or a matching `Origin` / `Host` header.
- **Per-User Workspaces**: Every registered user gets an isolated workspace inside `data/promptshield-store.json` (`userWorkspaces[userId]`). Scan history, dashboard metrics, reports, JSON exports, benchmarks, custom privacy/output rules, and security policy settings are never shared across accounts. Any legacy root-level data in `data/promptshield-store.json` is preserved untouched.
- **Password Recovery Note**: `POST /api/auth/forgot-password` intentionally returns `HTTP 501` with an honest notice because no SMTP/email service is configured out of the box. Connect an email provider on the server before enabling automated password reset emails.
- **Embedded Preview Cookies**: If your browser blocks third-party cookies in an embedded cloud preview (common in incognito mode or strict tracking protection), allow cookies for the preview frame or open the app directly in its own tab.

## 8. Testing & Benchmark Instructions

```bash
npm test           # Runs automated unit & security tests (tests/security.test.ts)
npm run lint       # Runs TypeScript type checking (tsc --noEmit)
npm run build      # Verifies production Vite build
```

To run the 30-case Red Team Benchmark Lab:
- Open **Red Team Lab** in the sidebar and click **Run Full Benchmark**, or
- Call `POST http://localhost:3000/api/benchmark/run` and download the sanitized JSON report from `GET http://localhost:3000/api/reports/export`.

## 9. Production Deployment Instructions

PromptShield X runs natively on **Node.js 22+** with **zero dev-only dependencies loaded in production** (`vite` is imported only when `NODE_ENV !== 'production'`).

```bash
npm install
npm run build
NODE_ENV=production PORT=3000 npm start   # Runs: node server.ts
```

- **Health-check probes (unthrottled):**
  - `GET /healthz` → `{ status: "ok", service: "PromptShield X", timestamp }`
  - `GET /api/health` → `{ status: "ok", service: "PromptShield X", environment, uptimeSeconds, timestamp }`
  - `GET /api/health/detailed` → Full subsystem diagnostics (Express, rule engine self-test, storage writability, rate limiter, env-key status without paid probes)
- **Reverse-proxy & caching:** `trust proxy` is enabled for Cloud Run / proxy deployments. Hashed static assets under `dist/` are served with `Cache-Control: public, max-age=31536000, immutable`, while `index.html` and SPA fallback routes use `Cache-Control: no-cache`, and `/api/*` routes use `Cache-Control: no-store`.
- **Google AI Studio / Cloud Run:** Configure optional provider keys (`GEMINI_API_KEY`, `OPENAI_API_KEY`) strictly in **Settings → Secrets** or server environment variables—never in frontend code or git commits. Use the **Share / Deploy** action in AI Studio to publish the verified build to the Shared App URL and select your desired access visibility.
- **No-key fallback:** If no LLM API key is configured, all firewall, scanner, privacy, output, benchmark, policy, health, audit log, and **Local Demo Mode** gateway features remain fully operational.

## 10. Known Limitations & Future Scope

- **Deterministic scope**: Static rule and regex matching is fast, private, and explainable, but cannot guarantee 100% protection against novel, adaptive, multi-turn, or obfuscated zero-day social engineering.
- **Compliance disclaimer**: The Privacy Compliance Checker is an informational hygiene aid—not legal advice, certification, or guaranteed regulatory compliance.
- **In-memory rate limiting**: Suitable for single-instance deployments; multi-replica production deployments should use shared storage (e.g., Redis) and authentication middleware.
- **Ephemeral container storage**: Local JSON persistence (`data/promptshield-store.json`) resets when stateless containers redeploy unless backed by a persistent volume or external database.
- **Future scope**: Optional multi-language rule packs, semantic classifier tiering, webhook alerting, and role-based audit log access.
