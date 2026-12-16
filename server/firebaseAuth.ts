import { getRuntimeEnv } from './runtimeEnv.ts';

const FIREBASE_PROJECT_ID = 'ai-studio-applet-webapp-38869';
const EXPECTED_ISSUER = `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`;
const JWK_ENDPOINT =
  'https://www.googleapis.com/robot/v1/metadata/jwk/securetoken@system.gserviceaccount.com';

const BOOTSTRAPPED_ADMIN_EMAILS = new Set([
  'hello@ameshasokan.com',
  'llmresearch007@gmail.com',
]);

export interface VerifiedAdminSession {
  uid: string;
  email: string;
  role: 'owner' | 'analyst';
}

interface CachedJwks {
  keys: JsonWebKeyWithKid[];
  expiresAt: number;
}

interface JsonWebKeyWithKid extends JsonWebKey {
  kid?: string;
}

let jwkCache: CachedJwks | null = null;
const syncedActiveAdmins = new Map<string, { email: string; role: 'owner' | 'analyst' }>();

export function updateSyncedActiveAdmins(
  admins: Array<{ uid: string; email: string; role: 'owner' | 'analyst'; active: boolean }>
): void {
  syncedActiveAdmins.clear();
  for (const item of admins) {
    if (item.active && item.uid && item.email) {
      syncedActiveAdmins.set(item.uid, {
        email: item.email.trim().toLowerCase(),
        role: item.role,
      });
    }
  }
}

export function getSyncedAdminsCount(): number {
  return syncedActiveAdmins.size;
}

function getAllowedAdminEmailsFromEnv(): Set<string> {
  const result = new Set(BOOTSTRAPPED_ADMIN_EMAILS);
  const raw = getRuntimeEnv('ADMIN_EMAILS');
  if (raw) {
    for (const part of raw.split(',')) {
      const cleaned = part.trim().toLowerCase();
      if (cleaned) result.add(cleaned);
    }
  }
  return result;
}

function resolveAdminRole(uid: string, email: string): 'owner' | 'analyst' | null {
  const normalizedEmail = email.trim().toLowerCase();
  const allowedEmails = getAllowedAdminEmailsFromEnv();
  if (allowedEmails.has(normalizedEmail)) {
    return 'owner';
  }
  const byUid = syncedActiveAdmins.get(uid);
  if (byUid && byUid.email === normalizedEmail) {
    return byUid.role;
  }
  for (const entry of syncedActiveAdmins.values()) {
    if (entry.email === normalizedEmail) {
      return entry.role;
    }
  }
  return null;
}

function decodeBase64UrlToBytes(input: string): Uint8Array {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + '='.repeat(padLen);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function decodeBase64UrlJson<T>(input: string): T | null {
  try {
    const bytes = decodeBase64UrlToBytes(input);
    const json = new TextDecoder().decode(bytes);
    return JSON.parse(json) as T;
  } catch {
    return null;
  }
}

async function fetchGoogleJwks(forceRefresh = false): Promise<JsonWebKeyWithKid[]> {
  const now = Date.now();
  if (!forceRefresh && jwkCache && jwkCache.expiresAt > now) {
    return jwkCache.keys;
  }
  const res = await fetch(JWK_ENDPOINT, {
    signal: AbortSignal.timeout(4500),
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) {
    throw new Error('Unable to retrieve Firebase public signing keys.');
  }
  const cacheControl = res.headers.get('cache-control') ?? '';
  const maxAgeMatch = /max-age=(\d+)/i.exec(cacheControl);
  const maxAgeSec = maxAgeMatch ? Math.max(60, Math.min(86400, Number(maxAgeMatch[1]))) : 3600;
  const body = (await res.json()) as { keys?: JsonWebKeyWithKid[] };
  if (!body || !Array.isArray(body.keys)) {
    throw new Error('Malformed Firebase JWKS payload.');
  }
  jwkCache = {
    keys: body.keys,
    expiresAt: Date.now() + maxAgeSec * 1000,
  };
  return body.keys;
}

export async function verifyFirebaseAdminToken(
  authorizationHeader: string | null | undefined
): Promise<VerifiedAdminSession | null> {
  if (!authorizationHeader || typeof authorizationHeader !== 'string') {
    return null;
  }
  const match = /^Bearer\s+([A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+)$/i.exec(
    authorizationHeader.trim()
  );
  if (!match) {
    return null;
  }

  const token = match[1];
  const segments = token.split('.');
  if (segments.length !== 3) return null;

  const [headerB64, payloadB64, sigB64] = segments;
  const header = decodeBase64UrlJson<{ alg?: string; kid?: string }>(headerB64);
  const payload = decodeBase64UrlJson<{
    aud?: string;
    iss?: string;
    sub?: string;
    exp?: number;
    iat?: number;
    auth_time?: number;
    email?: string;
    email_verified?: boolean;
  }>(payloadB64);

  if (!header || !payload) return null;
  if (header.alg !== 'RS256' || typeof header.kid !== 'string' || !header.kid) {
    return null;
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (payload.aud !== FIREBASE_PROJECT_ID) return null;
  if (payload.iss !== EXPECTED_ISSUER) return null;
  if (typeof payload.sub !== 'string' || !/^[a-zA-Z0-9_\-]{1,128}$/.test(payload.sub)) {
    return null;
  }
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) return null;
  if (typeof payload.iat !== 'number' || payload.iat > nowSec + 300) return null;
  if (typeof payload.auth_time === 'number' && payload.auth_time > nowSec + 300) return null;
  if (payload.email_verified !== true || typeof payload.email !== 'string' || !payload.email) {
    return null;
  }

  let keys: JsonWebKeyWithKid[];
  try {
    keys = await fetchGoogleJwks(false);
    let jwk = keys.find((k) => k.kid === header.kid);
    if (!jwk) {
      keys = await fetchGoogleJwks(true);
      jwk = keys.find((k) => k.kid === header.kid);
    }
    if (!jwk) return null;

    const cryptoKey = await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify']
    );

    const signedBytes = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
    const sigBytes = decodeBase64UrlToBytes(sigB64);
    const valid = await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      cryptoKey,
      sigBytes as unknown as BufferSource,
      signedBytes as unknown as BufferSource
    );
    if (!valid) return null;
  } catch {
    return null;
  }

  const role = resolveAdminRole(payload.sub, payload.email);
  if (!role) return null;

  return {
    uid: payload.sub,
    email: payload.email.trim().toLowerCase(),
    role,
  };
}
