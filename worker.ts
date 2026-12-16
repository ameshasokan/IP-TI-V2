import {
  applyAdminSecretsMutation,
  executeSingleCustomProvider,
  getAdminStatusSnapshot,
  syncAdminConfigurationState,
} from './server/adminState.ts';
import {
  getApiUsageSnapshot,
  probeLiveProviderQuotas,
  resetUsageCounters,
} from './server/apiUsage.ts';
import { analyzeIocIndicator, lookupCveDetails } from './server/cveAndIocIntel.ts';
import { verifyFirebaseAdminToken } from './server/firebaseAuth.ts';
import {
  classifyReservedIp,
  clearLookupCache,
  detectIpVersion,
  getActiveCacheEntryCount,
  lookupIpIntelligence,
  lookupIpIntelligenceBatch,
} from './server/ipIntelligence.ts';
import { getRuntimeEnv, setRuntimeEnv } from './server/runtimeEnv.ts';
import type { CustomProviderRecord } from './src/types/admin.ts';

interface WorkerAssetsBinding {
  fetch(request: Request): Promise<Response>;
}

export interface WorkerEnv {
  ASSETS?: WorkerAssetsBinding;
  APP_URL?: string;
  ALLOWED_ORIGINS?: string;
  ABUSEIPDB_API_KEY?: string;
  VIRUSTOTAL_API_KEY?: string;
  CRIMINALIP_API_KEY?: string;
  IPQS_API_KEY?: string;
  SHODAN_API_KEY?: string;
  CENSYS_API_ID?: string;
  CENSYS_API_SECRET?: string;
  GREYNOISE_API_KEY?: string;
  OTX_API_KEY?: string;
  GEMINI_API_KEY?: string;
  [key: string]: unknown;
}

interface RateBucket {
  count: number;
  resetAt: number;
}

interface RateCheckResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetSec: number;
  retryAfterSec: number;
}

const MAX_BATCH_BODY_BYTES = 64 * 1024;

function createRateLimiter(maxRequests: number, windowMs: number) {
  const buckets = new Map<string, RateBucket>();
  return (key: string): RateCheckResult => {
    const now = Date.now();
    if (buckets.size > 2000) {
      for (const [k, b] of buckets.entries()) {
        if (b.resetAt <= now) buckets.delete(k);
      }
    }
    const existing = buckets.get(key);
    if (!existing || existing.resetAt <= now) {
      const resetAt = now + windowMs;
      buckets.set(key, { count: 1, resetAt });
      return {
        allowed: true,
        limit: maxRequests,
        remaining: Math.max(0, maxRequests - 1),
        resetSec: Math.ceil(windowMs / 1000),
        retryAfterSec: 0,
      };
    }
    const resetSec = Math.max(1, Math.ceil((existing.resetAt - now) / 1000));
    if (existing.count >= maxRequests) {
      return {
        allowed: false,
        limit: maxRequests,
        remaining: 0,
        resetSec,
        retryAfterSec: resetSec,
      };
    }
    existing.count += 1;
    return {
      allowed: true,
      limit: maxRequests,
      remaining: Math.max(0, maxRequests - existing.count),
      resetSec,
      retryAfterSec: 0,
    };
  };
}

const lookupRateLimit = createRateLimiter(60, 60_000);
const batchRateLimit = createRateLimiter(20, 60_000);
const refreshRateLimit = createRateLimiter(15, 60_000);
const myIpRateLimit = createRateLimiter(30, 60_000);
const usageRateLimit = createRateLimiter(60, 60_000);
const usageProbeRateLimit = createRateLimiter(24, 60_000);
const resetRateLimit = createRateLimiter(10, 60_000);
const apiFallbackRateLimit = createRateLimiter(120, 60_000);

function getClientRateKey(request: Request): string {
  const cfIp = request.headers.get('cf-connecting-ip')?.trim();
  const trueClientIp = request.headers.get('true-client-ip')?.trim();
  const realIp = request.headers.get('x-real-ip')?.trim();
  const raw = cfIp || trueClientIp || realIp || 'unknown';
  return raw.replace(/^::ffff:/, '') || 'unknown';
}

function getRequestHost(request: Request, requestUrl: URL): string | null {
  const forwardedHost = request.headers.get('x-forwarded-host');
  const hostHeader = request.headers.get('host');
  const raw = forwardedHost?.trim()
    ? forwardedHost.split(',')[0].trim().toLowerCase()
    : hostHeader?.trim()
    ? hostHeader.trim().toLowerCase()
    : requestUrl.host.toLowerCase();
  if (!raw) return null;
  return raw.replace(/:(80|443)$/, '');
}

function isAllowedOrigin(originOrReferer: string, request: Request, requestUrl: URL): boolean {
  try {
    const parsedOrigin = new URL(originOrReferer);
    if (parsedOrigin.protocol !== 'http:' && parsedOrigin.protocol !== 'https:') {
      return false;
    }
    const reqHost = getRequestHost(request, requestUrl);
    if (reqHost && parsedOrigin.host.toLowerCase() === reqHost) {
      return true;
    }
    const appUrl = getRuntimeEnv('APP_URL');
    if (appUrl) {
      try {
        if (new URL(appUrl).origin === parsedOrigin.origin) {
          return true;
        }
      } catch {
        // Ignore invalid APP_URL
      }
    }
    const extraOrigins = getRuntimeEnv('ALLOWED_ORIGINS');
    if (extraOrigins) {
      for (const candidate of extraOrigins.split(',')) {
        const trimmed = candidate.trim();
        if (!trimmed) continue;
        try {
          if (new URL(trimmed).origin === parsedOrigin.origin) {
            return true;
          }
        } catch {
          // Ignore malformed allowed origin entry
        }
      }
    }
    return false;
  } catch {
    return false;
  }
}

function isSameOriginMutation(request: Request, requestUrl: URL): boolean {
  const secFetchSite = request.headers.get('sec-fetch-site');
  if (
    secFetchSite &&
    !['same-origin', 'same-site', 'none'].includes(secFetchSite.toLowerCase())
  ) {
    return false;
  }

  const origin = request.headers.get('origin');
  if (origin !== null) {
    if (!isAllowedOrigin(origin, request, requestUrl)) {
      return false;
    }
  } else {
    const referer = request.headers.get('referer');
    if (referer === null || !isAllowedOrigin(referer, request, requestUrl)) {
      return false;
    }
  }

  const requestedWith = request.headers.get('x-requested-with');
  if (!requestedWith || !requestedWith.trim()) {
    return false;
  }

  return true;
}

const BLOCKED_PATH_PREFIXES = ['/@fs/', '/server/', '/.git', '/.aistudio', '/.vscode'];

const BLOCKED_EXACT_PATHS = new Set([
  '/server',
  '/server.ts',
  '/server.js',
  '/worker.ts',
  '/worker.js',
  '/wrangler.jsonc',
  '/wrangler.toml',
  '/package.json',
  '/package-lock.json',
  '/bun.lock',
  '/bun.lockb',
  '/yarn.lock',
  '/pnpm-lock.yaml',
  '/tsconfig.json',
  '/vite.config.ts',
  '/vite.config.js',
  '/metadata.json',
  '/firebase-applet-config.json',
  '/firebase-blueprint.json',
  '/firestore.rules',
  '/walkthrough.md',
  '/readme.md',
]);

function isBlockedSensitivePath(rawPathname: string): boolean {
  let decoded: string;
  try {
    decoded = decodeURIComponent(rawPathname);
  } catch {
    return true;
  }

  const normalized = decoded.replace(/\\/g, '/').replace(/\/{2,}/g, '/').toLowerCase();
  if (normalized.includes('\0') || normalized.includes('..')) return true;
  if (BLOCKED_EXACT_PATHS.has(normalized)) return true;
  if (BLOCKED_PATH_PREFIXES.some((prefix) => normalized.startsWith(prefix))) return true;

  const segments = normalized.split('/').filter(Boolean);
  for (const seg of segments) {
    if (seg.startsWith('.') && seg !== '.well-known') {
      return true;
    }
  }

  if (/\.(env|pem|key|crt|log|lock|lockb)$/i.test(normalized)) {
    return true;
  }

  return false;
}

function applySecurityHeaders(
  headers: Headers,
  request: Request,
  requestUrl: URL,
  isApiRoute: boolean
): void {
  const csp = [
    "default-src 'self'",
    "script-src 'self' https://apis.google.com",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob: https://*.googleusercontent.com",
    "connect-src 'self' https://api.ipify.org https://ipinfo.io https://ipwho.is https://dns.google https://api.ipapi.is https://internetdb.shodan.io https://otx.alienvault.com https://stat.ripe.net https://rdap.arin.net https://*.googleapis.com https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://firestore.googleapis.com https://*.firebaseio.com https://accounts.google.com https://cvedb.shodan.io https://api.first.org",
    "frame-src 'self' https://ai-studio-applet-webapp-38869.firebaseapp.com https://accounts.google.com",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'self' https://aistudio.google.com https://*.aistudio.google.com https://*.google.com https://*.googleusercontent.com https://*.usercontent.goog https://*.run.app",
  ].join('; ');

  headers.set('Content-Security-Policy', csp);
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  headers.set(
    'Permissions-Policy',
    'geolocation=(), camera=(), microphone=(), payment=(), usb=(), interest-cohort=()'
  );
  headers.set('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
  headers.set('Cross-Origin-Resource-Policy', 'same-origin');
  headers.set('Origin-Agent-Cluster', '?1');
  headers.set('X-DNS-Prefetch-Control', 'off');
  headers.set('X-Permitted-Cross-Domain-Policies', 'none');
  headers.set('X-Download-Options', 'noopen');

  if (
    requestUrl.protocol === 'https:' ||
    request.headers.get('x-forwarded-proto') === 'https'
  ) {
    headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }

  if (isApiRoute) {
    headers.set('Cache-Control', 'no-store, max-age=0');
  }
}

function applyRateHeaders(headers: Headers, rate: RateCheckResult): void {
  headers.set('RateLimit-Limit', String(rate.limit));
  headers.set('RateLimit-Remaining', String(rate.remaining));
  headers.set('RateLimit-Reset', String(rate.resetSec));
  if (!rate.allowed) {
    headers.set('Retry-After', String(rate.retryAfterSec));
  }
}

function createApiJsonResponse(
  payload: unknown,
  status: number,
  request: Request,
  requestUrl: URL,
  rate?: RateCheckResult,
  corsOrigin?: string | null
): Response {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    Vary: 'Origin',
  });
  applySecurityHeaders(headers, request, requestUrl, true);
  if (rate) {
    applyRateHeaders(headers, rate);
  }
  if (corsOrigin) {
    headers.set('Access-Control-Allow-Origin', corsOrigin);
    headers.set('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
    headers.set(
      'Access-Control-Allow-Headers',
      'Content-Type, Accept, Authorization, X-Requested-With'
    );
    headers.set('Access-Control-Max-Age', '600');
  }
  return new Response(JSON.stringify(payload), { status, headers });
}

async function readJsonBodyWithLimit(
  request: Request,
  maxBytes: number
): Promise<{ ok: true; data: unknown } | { ok: false; status: number; error: string }> {
  const contentLengthHeader = request.headers.get('content-length');
  if (contentLengthHeader) {
    const declaredLength = Number(contentLengthHeader);
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
      return { ok: false, status: 413, error: 'Request payload exceeds maximum allowed size.' };
    }
  }

  let rawBytes: ArrayBuffer;
  try {
    rawBytes = await request.arrayBuffer();
  } catch {
    return { ok: false, status: 400, error: 'Unable to read request payload.' };
  }

  if (rawBytes.byteLength > maxBytes) {
    return { ok: false, status: 413, error: 'Request payload exceeds maximum allowed size.' };
  }

  const rawText = new TextDecoder().decode(rawBytes);
  if (!rawText.trim()) {
    return { ok: false, status: 400, error: 'Invalid JSON request payload.' };
  }

  try {
    return { ok: true, data: JSON.parse(rawText) as unknown };
  } catch {
    return { ok: false, status: 400, error: 'Invalid JSON request payload.' };
  }
}

async function handleApiRequest(
  request: Request,
  requestUrl: URL
): Promise<Response> {
  const origin = request.headers.get('origin');
  let corsOrigin: string | null = null;

  if (origin !== null) {
    if (!isAllowedOrigin(origin, request, requestUrl)) {
      return createApiJsonResponse(
        { error: 'Cross-origin API access is not allowed.' },
        403,
        request,
        requestUrl
      );
    }
    corsOrigin = origin;
  }

  const secFetchSite = request.headers.get('sec-fetch-site');
  if (secFetchSite && secFetchSite.toLowerCase() === 'cross-site') {
    return createApiJsonResponse(
      { error: 'Cross-site API requests are not allowed.' },
      403,
      request,
      requestUrl,
      undefined,
      corsOrigin
    );
  }

  if (request.method === 'OPTIONS') {
    const headers = new Headers({ Vary: 'Origin' });
    applySecurityHeaders(headers, request, requestUrl, true);
    if (corsOrigin) {
      headers.set('Access-Control-Allow-Origin', corsOrigin);
      headers.set('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
      headers.set(
        'Access-Control-Allow-Headers',
        'Content-Type, Accept, Authorization, X-Requested-With'
      );
      headers.set('Access-Control-Max-Age', '600');
    }
    return new Response(null, { status: 204, headers });
  }

  const pathname = requestUrl.pathname.replace(/\/+$/, '') || '/';
  const clientKey = getClientRateKey(request);

  if (pathname === '/api/health' && request.method === 'GET') {
    return createApiJsonResponse({ ok: true }, 200, request, requestUrl, undefined, corsOrigin);
  }

  if (pathname === '/api/my-ip' && request.method === 'GET') {
    const rate = myIpRateLimit(clientKey);
    if (!rate.allowed) {
      return createApiJsonResponse(
        { error: 'Too many IP detection requests. Try again shortly.' },
        429,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }

    try {
      const candidateRaw =
        request.headers.get('cf-connecting-ip') ||
        request.headers.get('true-client-ip') ||
        request.headers.get('x-real-ip') ||
        '';
      const cleaned = candidateRaw.trim().replace(/^::ffff:/, '');
      if (detectIpVersion(cleaned) !== 0 && !classifyReservedIp(cleaned).isReserved) {
        return createApiJsonResponse(
          { ip: cleaned },
          200,
          request,
          requestUrl,
          rate,
          corsOrigin
        );
      }

      const ext = await fetch('https://ipwho.is/', {
        signal: AbortSignal.timeout(4500),
        headers: { 'User-Agent': 'MY-TI-Workbench/1.0' },
      });
      if (ext.ok) {
        const json = (await ext.json()) as { ip?: string; success?: boolean };
        if (json.ip && detectIpVersion(json.ip) !== 0) {
          return createApiJsonResponse(
            { ip: json.ip },
            200,
            request,
            requestUrl,
            rate,
            corsOrigin
          );
        }
      }

      return createApiJsonResponse(
        { error: 'Unable to determine public IP address.' },
        502,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    } catch {
      return createApiJsonResponse(
        { error: 'Unable to determine public IP address.' },
        502,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }
  }

  if (pathname === '/api/lookup' && request.method === 'GET') {
    const rate = lookupRateLimit(clientKey);
    if (!rate.allowed) {
      return createApiJsonResponse(
        { error: 'Too many lookup requests. Please wait a moment and try again.' },
        429,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }

    const rawTarget = requestUrl.searchParams.get('target') ?? '';
    const refreshParam = requestUrl.searchParams.get('refresh');
    const refresh = refreshParam === 'true' || refreshParam === '1';

    if (refresh) {
      const refreshRate = refreshRateLimit(clientKey);
      if (!refreshRate.allowed) {
        return createApiJsonResponse(
          { error: 'Too many cache-bypass refresh requests. Please wait a moment.' },
          429,
          request,
          requestUrl,
          refreshRate,
          corsOrigin
        );
      }
    }

    if (!rawTarget.trim()) {
      return createApiJsonResponse(
        { error: 'Please provide an IP address or domain hostname.' },
        400,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }

    if (rawTarget.length > 512) {
      return createApiJsonResponse(
        { error: 'Target input exceeds maximum allowed length.' },
        400,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }

    try {
      const adminSession = await verifyFirebaseAdminToken(request.headers.get('authorization'));
      const report = await lookupIpIntelligence(rawTarget, refresh, {
        isVerifiedAdmin: adminSession !== null,
      });
      return createApiJsonResponse(report, 200, request, requestUrl, rate, corsOrigin);
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Unable to complete IP intelligence lookup.';
      return createApiJsonResponse(
        { error: message },
        400,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }
  }

  if (pathname === '/api/lookup/batch' && request.method === 'POST') {
    if (!isSameOriginMutation(request, requestUrl)) {
      return createApiJsonResponse(
        { error: 'Cross-site batch lookup requests are not allowed.' },
        403,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }

    const rate = batchRateLimit(clientKey);
    if (!rate.allowed) {
      return createApiJsonResponse(
        { error: 'Too many batch lookup requests. Please wait a moment and try again.' },
        429,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }

    const parsedBody = await readJsonBodyWithLimit(request, MAX_BATCH_BODY_BYTES);
    if (!parsedBody.ok) {
      return createApiJsonResponse(
        { error: parsedBody.error },
        parsedBody.status,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }

    const body = parsedBody.data as { targets?: unknown; refresh?: unknown } | undefined;
    if (!body || !Array.isArray(body.targets)) {
      return createApiJsonResponse(
        { error: 'Provide an array of IP addresses or hostnames.' },
        400,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }

    const refresh = body.refresh === true;
    if (refresh) {
      const refreshRate = refreshRateLimit(clientKey);
      if (!refreshRate.allowed) {
        return createApiJsonResponse(
          { error: 'Too many cache-bypass refresh requests. Please wait a moment.' },
          429,
          request,
          requestUrl,
          refreshRate,
          corsOrigin
        );
      }
    }

    const cleanedTargets: string[] = [];
    const seen = new Set<string>();
    for (const item of body.targets) {
      if (typeof item !== 'string') {
        return createApiJsonResponse(
          { error: 'All batch targets must be text strings.' },
          400,
          request,
          requestUrl,
          rate,
          corsOrigin
        );
      }
      const trimmed = item.trim();
      if (!trimmed) continue;
      if (trimmed.length > 512) {
        return createApiJsonResponse(
          { error: 'One or more targets exceed the 512-character limit.' },
          400,
          request,
          requestUrl,
          rate,
          corsOrigin
        );
      }
      const key = trimmed.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        cleanedTargets.push(trimmed);
      }
    }

    if (cleanedTargets.length === 0) {
      return createApiJsonResponse(
        { error: 'Enter at least one IP address or domain hostname.' },
        400,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }
    if (cleanedTargets.length > 25) {
      return createApiJsonResponse(
        { error: 'Batch requests are limited to 25 unique targets per request.' },
        400,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }

    try {
      const adminSession = await verifyFirebaseAdminToken(request.headers.get('authorization'));
      const batchResult = await lookupIpIntelligenceBatch(cleanedTargets, refresh, 4, {
        isVerifiedAdmin: adminSession !== null,
      });
      return createApiJsonResponse(batchResult, 200, request, requestUrl, rate, corsOrigin);
    } catch {
      return createApiJsonResponse(
        { error: 'Unable to complete batch intelligence lookup.' },
        500,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }
  }

  if (pathname === '/api/ti/cve' && request.method === 'GET') {
    const rate = lookupRateLimit(clientKey);
    if (!rate.allowed) {
      return createApiJsonResponse(
        { error: 'Too many vulnerability intelligence requests.' },
        429,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }
    const rawIds =
      requestUrl.searchParams.get('ids') ?? requestUrl.searchParams.get('id') ?? '';
    const ids = rawIds
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 12);
    if (ids.length === 0) {
      return createApiJsonResponse(
        { error: 'Provide one or more valid CVE IDs.' },
        400,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }
    try {
      const vulnerabilities = await lookupCveDetails(ids);
      return createApiJsonResponse(
        { vulnerabilities },
        200,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    } catch {
      return createApiJsonResponse(
        { error: 'Unable to retrieve CVE vulnerability metadata.' },
        500,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }
  }

  if (pathname === '/api/ti/ioc' && request.method === 'POST') {
    if (!isSameOriginMutation(request, requestUrl)) {
      return createApiJsonResponse(
        { error: 'Cross-site IOC analysis requests are not allowed.' },
        403,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }
    const rate = batchRateLimit(clientKey);
    if (!rate.allowed) {
      return createApiJsonResponse(
        { error: 'Too many IOC analysis requests. Try again shortly.' },
        429,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }
    const parsedBody = await readJsonBodyWithLimit(request, MAX_BATCH_BODY_BYTES);
    if (!parsedBody.ok) {
      return createApiJsonResponse(
        { error: parsedBody.error },
        parsedBody.status,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }
    const body = parsedBody.data as { indicator?: unknown } | undefined;
    const indicator = typeof body?.indicator === 'string' ? body.indicator.trim() : '';
    if (!indicator) {
      return createApiJsonResponse(
        { error: 'Provide a file hash (MD5/SHA1/SHA256), domain, or URL.' },
        400,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }
    try {
      const adminSession = await verifyFirebaseAdminToken(request.headers.get('authorization'));
      const report = await analyzeIocIndicator(indicator, adminSession !== null);
      return createApiJsonResponse(report, 200, request, requestUrl, rate, corsOrigin);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to analyze indicator.';
      return createApiJsonResponse(
        { error: message },
        400,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }
  }

  if (pathname === '/api/usage' && request.method === 'GET') {
    const probeParam = requestUrl.searchParams.get('probe');
    const shouldProbe = probeParam === '1' || probeParam === 'true';

    const rate = usageRateLimit(clientKey);
    if (!rate.allowed) {
      return createApiJsonResponse(
        { error: 'Too many usage requests. Please wait a moment and try again.' },
        429,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }

    try {
      const adminSession = await verifyFirebaseAdminToken(request.headers.get('authorization'));
      if (shouldProbe) {
        const probeRate = usageProbeRateLimit(clientKey);
        if (probeRate.allowed) {
          await probeLiveProviderQuotas();
        }
      }
      const snapshot = await getApiUsageSnapshot(
        getActiveCacheEntryCount(),
        adminSession !== null
      );
      return createApiJsonResponse(snapshot, 200, request, requestUrl, rate, corsOrigin);
    } catch {
      return createApiJsonResponse(
        { error: 'Unable to retrieve API usage telemetry.' },
        500,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }
  }

  if (pathname === '/api/usage/reset' && request.method === 'POST') {
    if (!isSameOriginMutation(request, requestUrl)) {
      return createApiJsonResponse(
        { error: 'Cross-site usage reset requests are not allowed.' },
        403,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }

    const rate = resetRateLimit(clientKey);
    if (!rate.allowed) {
      return createApiJsonResponse(
        { error: 'Too many reset requests. Try again shortly.' },
        429,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }

    try {
      const adminSession = await verifyFirebaseAdminToken(request.headers.get('authorization'));
      await resetUsageCounters();
      const snapshot = await getApiUsageSnapshot(
        getActiveCacheEntryCount(),
        adminSession !== null
      );
      return createApiJsonResponse(snapshot, 200, request, requestUrl, rate, corsOrigin);
    } catch {
      return createApiJsonResponse(
        { error: 'Unable to reset API usage counters.' },
        500,
        request,
        requestUrl,
        rate,
        corsOrigin
      );
    }
  }

  if (pathname === '/api/admin/status' && request.method === 'GET') {
    const authHeader = request.headers.get('authorization');
    const adminSession = await verifyFirebaseAdminToken(authHeader);
    if (!adminSession) {
      return createApiJsonResponse(
        { error: 'Verified SOC Administrator authentication required.' },
        authHeader ? 403 : 401,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }
    return createApiJsonResponse(
      getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()),
      200,
      request,
      requestUrl,
      undefined,
      corsOrigin
    );
  }

  if (pathname === '/api/admin/secrets' && request.method === 'POST') {
    if (!isSameOriginMutation(request, requestUrl)) {
      return createApiJsonResponse(
        { error: 'Cross-site admin requests are not allowed.' },
        403,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }
    const authHeader = request.headers.get('authorization');
    const adminSession = await verifyFirebaseAdminToken(authHeader);
    if (!adminSession) {
      return createApiJsonResponse(
        { error: 'Verified SOC Administrator authentication required.' },
        authHeader ? 403 : 401,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }
    const parsedBody = await readJsonBodyWithLimit(request, MAX_BATCH_BODY_BYTES);
    if (!parsedBody.ok) {
      return createApiJsonResponse(
        { error: parsedBody.error },
        parsedBody.status,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }
    try {
      const body = (parsedBody.data ?? {}) as {
        builtInKeys?: Record<string, string | null>;
        customProviderSecrets?: Record<string, string | null>;
        customFieldSecrets?: Record<string, string | null>;
      };
      const result = applyAdminSecretsMutation(body);
      return createApiJsonResponse(
        { ...result, status: getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()) },
        200,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to update secret vault.';
      return createApiJsonResponse(
        { error: msg },
        400,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }
  }

  if (pathname === '/api/admin/sync' && request.method === 'POST') {
    if (!isSameOriginMutation(request, requestUrl)) {
      return createApiJsonResponse(
        { error: 'Cross-site admin requests are not allowed.' },
        403,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }
    const authHeader = request.headers.get('authorization');
    const adminSession = await verifyFirebaseAdminToken(authHeader);
    if (!adminSession) {
      return createApiJsonResponse(
        { error: 'Verified SOC Administrator authentication required.' },
        authHeader ? 403 : 401,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }
    const parsedBody = await readJsonBodyWithLimit(request, MAX_BATCH_BODY_BYTES);
    if (!parsedBody.ok) {
      return createApiJsonResponse(
        { error: parsedBody.error },
        parsedBody.status,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }
    try {
      const body = (parsedBody.data ?? {}) as {
        policy?: Record<string, unknown>;
        iocRules?: unknown[];
        customProviders?: unknown[];
        customFields?: unknown[];
        admins?: unknown[];
      };
      await syncAdminConfigurationState(body);
      return createApiJsonResponse(
        { ok: true, status: getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()) },
        200,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    } catch {
      return createApiJsonResponse(
        { error: 'Invalid admin configuration payload.' },
        400,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }
  }

  if (pathname === '/api/admin/test-provider' && request.method === 'POST') {
    if (!isSameOriginMutation(request, requestUrl)) {
      return createApiJsonResponse(
        { error: 'Cross-site admin requests are not allowed.' },
        403,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }
    const authHeader = request.headers.get('authorization');
    const adminSession = await verifyFirebaseAdminToken(authHeader);
    if (!adminSession) {
      return createApiJsonResponse(
        { error: 'Verified SOC Administrator authentication required.' },
        authHeader ? 403 : 401,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }
    const parsedBody = await readJsonBodyWithLimit(request, MAX_BATCH_BODY_BYTES);
    if (!parsedBody.ok) {
      return createApiJsonResponse(
        { error: parsedBody.error },
        parsedBody.status,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }
    const body = (parsedBody.data ?? {}) as {
      provider?: CustomProviderRecord;
      testIp?: string;
      overrideSecret?: string;
    };
    if (!body.provider || typeof body.provider.urlTemplate !== 'string') {
      return createApiJsonResponse(
        { error: 'Provider definition is required.' },
        400,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }
    const testIp =
      typeof body.testIp === 'string' && body.testIp.trim() ? body.testIp.trim() : '1.1.1.1';
    try {
      const result = await executeSingleCustomProvider(
        body.provider,
        testIp,
        typeof body.overrideSecret === 'string' ? body.overrideSecret : undefined
      );
      return createApiJsonResponse(result, 200, request, requestUrl, undefined, corsOrigin);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Custom provider test failed.';
      return createApiJsonResponse(
        { error: msg },
        400,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }
  }

  if (pathname === '/api/admin/cache/clear' && request.method === 'POST') {
    if (!isSameOriginMutation(request, requestUrl)) {
      return createApiJsonResponse(
        { error: 'Cross-site admin requests are not allowed.' },
        403,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }
    const authHeader = request.headers.get('authorization');
    const adminSession = await verifyFirebaseAdminToken(authHeader);
    if (!adminSession) {
      return createApiJsonResponse(
        { error: 'Verified SOC Administrator authentication required.' },
        authHeader ? 403 : 401,
        request,
        requestUrl,
        undefined,
        corsOrigin
      );
    }
    const cleared = clearLookupCache();
    return createApiJsonResponse({ ok: true, cleared }, 200, request, requestUrl, undefined, corsOrigin);
  }

  const fallbackRate = apiFallbackRateLimit(clientKey);
  if (!fallbackRate.allowed) {
    return createApiJsonResponse(
      { error: 'Too many API requests.' },
      429,
      request,
      requestUrl,
      fallbackRate,
      corsOrigin
    );
  }
  return createApiJsonResponse(
    { error: 'API endpoint not found.' },
    404,
    request,
    requestUrl,
    fallbackRate,
    corsOrigin
  );
}

export default {
  async fetch(request: Request, env: WorkerEnv = {}): Promise<Response> {
    setRuntimeEnv(env);
    const requestUrl = new URL(request.url);

    try {
      if (isBlockedSensitivePath(requestUrl.pathname)) {
        const headers = new Headers({ 'Content-Type': 'text/plain; charset=utf-8' });
        applySecurityHeaders(headers, request, requestUrl, false);
        return new Response('Forbidden', { status: 403, headers });
      }

      if (
        requestUrl.pathname === '/api' ||
        requestUrl.pathname.startsWith('/api/')
      ) {
        return await handleApiRequest(request, requestUrl);
      }

      if (env.ASSETS) {
        const assetResponse = await env.ASSETS.fetch(request);
        const headers = new Headers(assetResponse.headers);
        applySecurityHeaders(headers, request, requestUrl, false);
        return new Response(assetResponse.body, {
          status: assetResponse.status,
          statusText: assetResponse.statusText,
          headers,
        });
      }

      const headers = new Headers({ 'Content-Type': 'text/plain; charset=utf-8' });
      applySecurityHeaders(headers, request, requestUrl, false);
      return new Response('Static assets binding unavailable.', { status: 404, headers });
    } catch {
      return createApiJsonResponse(
        { error: 'Internal server error.' },
        500,
        request,
        requestUrl
      );
    }
  },
};
