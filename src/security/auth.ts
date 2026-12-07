import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Request, Response } from 'express';
import type { AuthUser } from './types.ts';

interface StoredUser {
  id: string;
  fullName: string;
  email: string;
  passwordHash: string;
  salt: string;
  createdAt: string;
}

interface StoredSession {
  tokenHash: string;
  userId: string;
  rememberMe: boolean;
  createdAt: string;
  expiresAt: string;
}

interface AuthStoreData {
  users: StoredUser[];
  sessions: StoredSession[];
}

export const SESSION_COOKIE_NAME = 'psx_session';
const DEFAULT_SESSION_TTL_SEC = 24 * 60 * 60; // 24 hours
const REMEMBER_SESSION_TTL_SEC = 30 * 24 * 60 * 60; // 30 days
const SCRYPT_KEYLEN = 64;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

const DATA_DIR = path.resolve(process.cwd(), 'data');
const AUTH_STORE_PATH = path.resolve(DATA_DIR, 'promptshield-auth.json');

let authMemory: AuthStoreData | null = null;

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function saveAuthStore(data: AuthStoreData): void {
  ensureDataDir();
  if (!AUTH_STORE_PATH.startsWith(DATA_DIR + path.sep)) {
    throw new Error('Invalid auth store path configuration.');
  }
  const tmpPath = `${AUTH_STORE_PATH}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmpPath, AUTH_STORE_PATH);
}

function loadAuthStore(): AuthStoreData {
  if (authMemory) return authMemory;
  try {
    if (fs.existsSync(AUTH_STORE_PATH)) {
      const raw = fs.readFileSync(AUTH_STORE_PATH, 'utf8');
      const parsed = JSON.parse(raw) as Partial<AuthStoreData>;
      const now = Date.now();
      const sessions = Array.isArray(parsed.sessions)
        ? parsed.sessions.filter((s) => new Date(s.expiresAt).getTime() > now)
        : [];
      authMemory = {
        users: Array.isArray(parsed.users) ? parsed.users : [],
        sessions,
      };
      return authMemory;
    }
  } catch {
    // Fall back to empty store if unreadable
  }
  authMemory = { users: [], sessions: [] };
  return authMemory;
}

function toPublicUser(user: StoredUser): AuthUser {
  return {
    id: user.id,
    fullName: user.fullName,
    email: user.email,
    createdAt: user.createdAt,
  };
}

function hashToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

export function hashPassword(password: string): Promise<{ hash: string; salt: string }> {
  return new Promise((resolve, reject) => {
    const salt = crypto.randomBytes(16).toString('hex');
    crypto.scrypt(password, salt, SCRYPT_KEYLEN, (err, derivedKey) => {
      if (err) {
        reject(err);
        return;
      }
      resolve({ hash: derivedKey.toString('hex'), salt });
    });
  });
}

export function verifyPassword(password: string, salt: string, storedHash: string): Promise<boolean> {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, SCRYPT_KEYLEN, (err, derivedKey) => {
      if (err) {
        reject(err);
        return;
      }
      const storedBuf = Buffer.from(storedHash, 'hex');
      if (storedBuf.length !== derivedKey.length) {
        resolve(false);
        return;
      }
      resolve(crypto.timingSafeEqual(storedBuf, derivedKey));
    });
  });
}

export function validateSignupInput(body: unknown):
  | { ok: true; fullName: string; email: string; password: string }
  | { ok: false; error: string } {
  const input = (body && typeof body === 'object' ? body : {}) as Record<string, unknown>;
  const fullName = typeof input.fullName === 'string' ? input.fullName.trim() : '';
  const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : '';
  const password = typeof input.password === 'string' ? input.password : '';
  const confirmPassword =
    typeof input.confirmPassword === 'string' ? input.confirmPassword : undefined;

  if (fullName.length < 2 || fullName.length > 80) {
    return { ok: false, error: 'Full name must be between 2 and 80 characters.' };
  }
  if (!email || email.length > 120 || !EMAIL_REGEX.test(email)) {
    return { ok: false, error: 'Please enter a valid email address.' };
  }
  if (password.length < 8 || password.length > 128) {
    return { ok: false, error: 'Password must be between 8 and 128 characters.' };
  }
  if (!/[A-Za-z]/.test(password) || !/\d/.test(password)) {
    return { ok: false, error: 'Password must contain at least one letter and one number.' };
  }
  if (confirmPassword !== undefined && password !== confirmPassword) {
    return { ok: false, error: 'Passwords do not match.' };
  }
  return { ok: true, fullName, email, password };
}

export function validateLoginInput(body: unknown):
  | { ok: true; email: string; password: string; rememberMe: boolean }
  | { ok: false; error: string } {
  const input = (body && typeof body === 'object' ? body : {}) as Record<string, unknown>;
  const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : '';
  const password = typeof input.password === 'string' ? input.password : '';
  const rememberMe = Boolean(input.rememberMe);

  if (!email || !EMAIL_REGEX.test(email)) {
    return { ok: false, error: 'Please enter a valid email address.' };
  }
  if (!password) {
    return { ok: false, error: 'Password is required.' };
  }
  if (password.length > 128) {
    return { ok: false, error: 'Invalid email or password.' };
  }
  return { ok: true, email, password, rememberMe };
}

export async function registerUser(params: {
  fullName: string;
  email: string;
  password: string;
}): Promise<{ ok: true; user: AuthUser } | { ok: false; status: number; error: string }> {
  const store = loadAuthStore();
  const normalizedEmail = params.email.trim().toLowerCase();

  if (store.users.some((u) => u.email === normalizedEmail)) {
    return {
      ok: false,
      status: 409,
      error: 'An account with this email address already exists.',
    };
  }

  const { hash, salt } = await hashPassword(params.password);
  const newUser: StoredUser = {
    id: `usr_${crypto.randomBytes(8).toString('hex')}`,
    fullName: params.fullName.trim(),
    email: normalizedEmail,
    passwordHash: hash,
    salt,
    createdAt: new Date().toISOString(),
  };

  store.users.push(newUser);
  try {
    saveAuthStore(store);
  } catch {
    // Continue in-memory if disk is read-only
  }

  return { ok: true, user: toPublicUser(newUser) };
}

export async function authenticateUser(params: {
  email: string;
  password: string;
}): Promise<{ ok: true; user: AuthUser } | { ok: false; error: string }> {
  const store = loadAuthStore();
  const normalizedEmail = params.email.trim().toLowerCase();
  const user = store.users.find((u) => u.email === normalizedEmail);

  if (!user) {
    // Perform a dummy scrypt work factor to reduce timing discrepancies
    await hashPassword(params.password);
    return { ok: false, error: 'Invalid email or password.' };
  }

  const valid = await verifyPassword(params.password, user.salt, user.passwordHash);
  if (!valid) {
    return { ok: false, error: 'Invalid email or password.' };
  }

  return { ok: true, user: toPublicUser(user) };
}

export function createSession(
  userId: string,
  rememberMe: boolean
): { rawToken: string; maxAgeSec: number; expiresAt: string } {
  const store = loadAuthStore();
  const now = Date.now();
  const maxAgeSec = rememberMe ? REMEMBER_SESSION_TTL_SEC : DEFAULT_SESSION_TTL_SEC;
  const expiresAt = new Date(now + maxAgeSec * 1000).toISOString();
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashToken(rawToken);

  // Prune expired sessions and cap active sessions per user
  store.sessions = store.sessions.filter((s) => new Date(s.expiresAt).getTime() > now);
  const userSessions = store.sessions.filter((s) => s.userId === userId);
  if (userSessions.length >= 10) {
    const oldestHash = userSessions[0].tokenHash;
    store.sessions = store.sessions.filter((s) => s.tokenHash !== oldestHash);
  }

  store.sessions.push({
    tokenHash,
    userId,
    rememberMe,
    createdAt: new Date(now).toISOString(),
    expiresAt,
  });

  try {
    saveAuthStore(store);
  } catch {
    // Non-fatal fallback
  }

  return { rawToken, maxAgeSec, expiresAt };
}

export function getSessionUser(rawToken: string | undefined): AuthUser | null {
  if (!rawToken || rawToken.length < 32) return null;
  const store = loadAuthStore();
  const tokenHash = hashToken(rawToken);
  const now = Date.now();
  const session = store.sessions.find((s) => s.tokenHash === tokenHash);
  if (!session) return null;

  if (new Date(session.expiresAt).getTime() <= now) {
    store.sessions = store.sessions.filter((s) => s.tokenHash !== tokenHash);
    try {
      saveAuthStore(store);
    } catch {
      // Non-fatal
    }
    return null;
  }

  const user = store.users.find((u) => u.id === session.userId);
  return user ? toPublicUser(user) : null;
}

export function destroySession(rawToken: string | undefined): void {
  if (!rawToken) return;
  const store = loadAuthStore();
  const tokenHash = hashToken(rawToken);
  const before = store.sessions.length;
  store.sessions = store.sessions.filter((s) => s.tokenHash !== tokenHash);
  if (store.sessions.length !== before) {
    try {
      saveAuthStore(store);
    } catch {
      // Non-fatal
    }
  }
}

export function parseCookieHeader(header: string | undefined): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!header) return cookies;
  const parts = header.split(';');
  for (const part of parts) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (key) {
      cookies[key] = decodeURIComponent(val);
    }
  }
  return cookies;
}

export function readSessionToken(req: Request): string | undefined {
  const cookies = parseCookieHeader(req.headers.cookie);
  return cookies[SESSION_COOKIE_NAME];
}

function isSecureRequest(req: Request): boolean {
  const proto = req.headers['x-forwarded-proto'];
  if (typeof proto === 'string' && proto.split(',')[0].trim().toLowerCase() === 'https') {
    return true;
  }
  return Boolean(req.secure);
}

export function setSessionCookie(
  req: Request,
  res: Response,
  rawToken: string,
  maxAgeSec: number
): void {
  const secure = isSecureRequest(req);
  const directives = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${maxAgeSec}`,
    secure ? 'SameSite=None' : 'SameSite=Lax',
  ];
  if (secure) {
    directives.push('Secure', 'Partitioned');
  }
  res.setHeader('Set-Cookie', directives.join('; '));
}

export function clearSessionCookie(req: Request, res: Response): void {
  const secure = isSecureRequest(req);
  const directives = [
    `${SESSION_COOKIE_NAME}=`,
    'Path=/',
    'HttpOnly',
    'Max-Age=0',
    'Expires=Thu, 01 Jan 1970 00:00:00 GMT',
    secure ? 'SameSite=None' : 'SameSite=Lax',
  ];
  if (secure) {
    directives.push('Secure', 'Partitioned');
  }
  res.setHeader('Set-Cookie', directives.join('; '));
}

export function isValidCsrfOrigin(req: Request): boolean {
  // Custom header cannot be sent cross-origin without CORS preflight approval
  const customHeader = req.headers['x-requested-with'];
  if (typeof customHeader === 'string' && customHeader.trim().length > 0) {
    return true;
  }
  const origin = req.headers.origin;
  if (typeof origin !== 'string' || !origin) {
    return true; // Non-browser clients (e.g. curl with no Origin) or same-origin non-preflight
  }
  try {
    const originHost = new URL(origin).host.toLowerCase();
    const forwardedHost = req.headers['x-forwarded-host'];
    const hostHeader =
      typeof forwardedHost === 'string' && forwardedHost.trim()
        ? forwardedHost.split(',')[0].trim().toLowerCase()
        : (req.headers.host ?? '').toLowerCase();
    return Boolean(hostHeader && originHost === hostHeader);
  } catch {
    return false;
  }
}

export function getAuthStats(): { usersCount: number; activeSessionsCount: number } {
  const store = loadAuthStore();
  const now = Date.now();
  const active = store.sessions.filter((s) => new Date(s.expiresAt).getTime() > now).length;
  return { usersCount: store.users.length, activeSessionsCount: active };
}
