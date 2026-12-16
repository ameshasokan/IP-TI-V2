import crypto from 'node:crypto';
import type { VerifiedAdminSession } from './firebaseAuth.ts';
import { getRuntimeEnv } from './runtimeEnv.ts';

interface StoredCredential {
  username: string;
  salt: Buffer;
  hash: Buffer;
}

interface LocalSession {
  username: string;
  role: 'owner';
  expiresAt: number;
}

const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const SCRYPT_KEYLEN = 64;
const TOKEN_PREFIX = 'local_';
const USERNAME_PATTERN = /^[a-zA-Z0-9._\-]{2,64}$/;

let claimedCredential: StoredCredential | null = null;
const activeSessions = new Map<string, LocalSession>();

function hashPassword(password: string, salt: Buffer): Buffer {
  return crypto.scryptSync(password, salt, SCRYPT_KEYLEN);
}

function timingSafeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    // Compare against itself to keep execution path uniform
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function getEnvCredential(): { username: string; password: string } | null {
  const username = getRuntimeEnv('LOCAL_ADMIN_USERNAME');
  const password = getRuntimeEnv('LOCAL_ADMIN_PASSWORD');
  if (!username || !password) return null;
  return { username, password };
}

function pruneExpiredSessions(now: number): void {
  if (activeSessions.size > 500) {
    for (const [token, session] of activeSessions.entries()) {
      if (session.expiresAt <= now) {
        activeSessions.delete(token);
      }
    }
  }
}

function sanitizeUid(username: string): string {
  const safe = username.replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 64) || 'owner';
  return `local-${safe.toLowerCase()}`;
}

export function getLocalAuthStatus(): {
  envConfigured: boolean;
  claimed: boolean;
  needsSetup: boolean;
} {
  const envConfigured = getEnvCredential() !== null;
  const claimed = claimedCredential !== null;
  return {
    envConfigured,
    claimed,
    needsSetup: !envConfigured && !claimed,
  };
}

export function claimFirstRunLocalAdmin(
  usernameInput: string,
  passwordInput: string
): { token: string; username: string; role: 'owner'; expiresAt: string } {
  const status = getLocalAuthStatus();
  if (!status.needsSetup) {
    throw new Error('Admin account is already configured. Please sign in.');
  }
  const username = usernameInput.trim();
  if (!USERNAME_PATTERN.test(username)) {
    throw new Error('Username must be 2–64 characters using letters, numbers, dots, underscores, or hyphens.');
  }
  if (passwordInput.length < 8 || passwordInput.length > 256) {
    throw new Error('Password must be between 8 and 256 characters.');
  }

  const salt = crypto.randomBytes(16);
  const hash = hashPassword(passwordInput, salt);
  claimedCredential = { username, salt, hash };

  return createLocalSession(username);
}

function createLocalSession(username: string): {
  token: string;
  username: string;
  role: 'owner';
  expiresAt: string;
} {
  const now = Date.now();
  pruneExpiredSessions(now);
  const token = `${TOKEN_PREFIX}${crypto.randomBytes(32).toString('base64url')}`;
  const expiresAt = now + SESSION_TTL_MS;
  activeSessions.set(token, { username, role: 'owner', expiresAt });
  return {
    token,
    username,
    role: 'owner',
    expiresAt: new Date(expiresAt).toISOString(),
  };
}

export function authenticateLocalAdmin(
  usernameInput: string,
  passwordInput: string
): { token: string; username: string; role: 'owner'; expiresAt: string } | null {
  const username = usernameInput.trim();
  if (!username || !passwordInput || passwordInput.length > 256) {
    return null;
  }

  // Configured environment credentials always override any claimed fallback hash
  const envCred = getEnvCredential();
  if (envCred) {
    const userMatch = timingSafeEqualString(username.toLowerCase(), envCred.username.toLowerCase());
    const passMatch = timingSafeEqualString(passwordInput, envCred.password);
    if (userMatch && passMatch) {
      return createLocalSession(envCred.username);
    }
    return null;
  }

  if (!claimedCredential) {
    return null;
  }

  const userMatch = timingSafeEqualString(
    username.toLowerCase(),
    claimedCredential.username.toLowerCase()
  );
  const candidateHash = hashPassword(passwordInput, claimedCredential.salt);
  const passMatch = crypto.timingSafeEqual(candidateHash, claimedCredential.hash);
  if (userMatch && passMatch) {
    return createLocalSession(claimedCredential.username);
  }
  return null;
}

export function extractBearerToken(authorizationHeader: string | null | undefined): string | null {
  if (!authorizationHeader || typeof authorizationHeader !== 'string') return null;
  const match = /^Bearer\s+(\S+)$/i.exec(authorizationHeader.trim());
  return match ? match[1] : null;
}

export function verifyLocalAdminToken(
  authorizationHeader: string | null | undefined
): VerifiedAdminSession | null {
  const token = extractBearerToken(authorizationHeader);
  if (!token || !token.startsWith(TOKEN_PREFIX)) return null;
  const session = activeSessions.get(token);
  if (!session) return null;
  if (session.expiresAt <= Date.now()) {
    activeSessions.delete(token);
    return null;
  }
  return {
    uid: sanitizeUid(session.username),
    email: `${session.username.toLowerCase()}@local.admin`,
    role: session.role,
  };
}

export function getLocalSessionInfo(
  authorizationHeader: string | null | undefined
): { username: string; role: 'owner'; expiresAt: string } | null {
  const token = extractBearerToken(authorizationHeader);
  if (!token || !token.startsWith(TOKEN_PREFIX)) return null;
  const session = activeSessions.get(token);
  if (!session || session.expiresAt <= Date.now()) {
    if (session) activeSessions.delete(token);
    return null;
  }
  return {
    username: session.username,
    role: session.role,
    expiresAt: new Date(session.expiresAt).toISOString(),
  };
}

export function revokeLocalAdminToken(authorizationHeader: string | null | undefined): void {
  const token = extractBearerToken(authorizationHeader);
  if (token && token.startsWith(TOKEN_PREFIX)) {
    activeSessions.delete(token);
  }
}
