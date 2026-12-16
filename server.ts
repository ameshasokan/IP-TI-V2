import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  applyAdminSecretsMutation,
  deleteServerAdminUser,
  deleteServerCustomField,
  deleteServerCustomProvider,
  deleteServerIocRule,
  deleteServerSocCase,
  executeSingleCustomProvider,
  getAdminStatusSnapshot,
  getAdminWorkspaceSnapshot,
  getPublicSiteDesign,
  getServerSocCases,
  recordServerAuditLog,
  syncAdminConfigurationState,
  updatePublicSiteDesign,
  updateServerTeamPolicy,
  upsertServerAdminUser,
  upsertServerCustomField,
  upsertServerCustomProvider,
  upsertServerIocRule,
  upsertServerSocCase,
} from './server/adminState.ts';
import {
  getApiUsageSnapshot,
  probeLiveProviderQuotas,
  resetUsageCounters,
} from './server/apiUsage.ts';
import { analyzeIocIndicator, lookupCveDetails } from './server/cveAndIocIntel.ts';
import { verifyFirebaseAdminToken } from './server/firebaseAuth.ts';
import {
  authenticateLocalAdmin,
  claimFirstRunLocalAdmin,
  getLocalAuthStatus,
  getLocalSessionInfo,
  revokeLocalAdminToken,
  verifyLocalAdminToken,
} from './server/localAuth.ts';
import {
  classifyReservedIp,
  clearLookupCache,
  getActiveCacheEntryCount,
  lookupIpIntelligence,
  lookupIpIntelligenceBatch,
} from './server/ipIntelligence.ts';
import type { CustomProviderRecord } from './src/types/admin.ts';

async function verifyAdminRequestToken(authorizationHeader: string | null | undefined) {
  const local = verifyLocalAdminToken(authorizationHeader);
  if (local) return local;
  return verifyFirebaseAdminToken(authorizationHeader);
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = 3000;
const IS_PRODUCTION = process.env.NODE_ENV === 'production';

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

function applyRateHeaders(res: Response, rate: RateCheckResult): void {
  res.setHeader('RateLimit-Limit', String(rate.limit));
  res.setHeader('RateLimit-Remaining', String(rate.remaining));
  res.setHeader('RateLimit-Reset', String(rate.resetSec));
  if (!rate.allowed) {
    res.setHeader('Retry-After', String(rate.retryAfterSec));
  }
}

function getClientRateKey(req: Request): string {
  // Rely on Express trust proxy parsing (`req.ip`) instead of trusting raw X-Forwarded-For[0]
  const raw = req.ip || req.socket.remoteAddress || 'unknown';
  return raw.replace(/^::ffff:/, '') || 'unknown';
}

function getRequestHost(req: Request): string | null {
  const forwardedHost = req.headers['x-forwarded-host'];
  const raw =
    typeof forwardedHost === 'string' && forwardedHost.trim()
      ? forwardedHost.split(',')[0].trim().toLowerCase()
      : typeof req.headers.host === 'string' && req.headers.host.trim()
      ? req.headers.host.trim().toLowerCase()
      : null;
  if (!raw) return null;
  return raw.replace(/:(80|443)$/, '');
}

function isAllowedOrigin(origin: string, req: Request): boolean {
  try {
    const parsedOrigin = new URL(origin);
    if (parsedOrigin.protocol !== 'http:' && parsedOrigin.protocol !== 'https:') {
      return false;
    }
    const reqHost = getRequestHost(req);
    if (reqHost && parsedOrigin.host.toLowerCase() === reqHost) {
      return true;
    }
    const appUrl = process.env.APP_URL?.trim();
    if (appUrl) {
      try {
        const parsedApp = new URL(appUrl);
        if (parsedApp.origin === parsedOrigin.origin) {
          return true;
        }
        if (parsedApp.hostname.startsWith('ais-dev-')) {
          const previewHost = parsedApp.hostname.replace(/^ais-dev-/, 'ais-pre-');
          if (`${parsedApp.protocol}//${previewHost}` === parsedOrigin.origin) {
            return true;
          }
        } else if (parsedApp.hostname.startsWith('ais-pre-')) {
          const devHost = parsedApp.hostname.replace(/^ais-pre-/, 'ais-dev-');
          if (`${parsedApp.protocol}//${devHost}` === parsedOrigin.origin) {
            return true;
          }
        }
      } catch {
        // Ignore invalid APP_URL
      }
    }
    return false;
  } catch {
    return false;
  }
}

function isSameOriginMutation(req: Request): boolean {
  const secFetchSite = req.headers['sec-fetch-site'];
  if (
    typeof secFetchSite === 'string' &&
    !['same-origin', 'same-site', 'none'].includes(secFetchSite.toLowerCase())
  ) {
    return false;
  }

  const origin = req.headers.origin;
  if (typeof origin === 'string') {
    if (!isAllowedOrigin(origin, req)) {
      return false;
    }
  } else {
    const referer = req.headers.referer;
    if (typeof referer === 'string') {
      if (!isAllowedOrigin(referer, req)) {
        return false;
      }
    } else {
      return false;
    }
  }

  const requestedWith = req.headers['x-requested-with'];
  if (typeof requestedWith !== 'string' || !requestedWith.trim()) {
    return false;
  }

  return true;
}

const BLOCKED_PATH_PREFIXES = [
  '/@fs/',
  '/server/',
  '/.git',
  '/.aistudio',
  '/.vscode',
];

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

function isBlockedDevOrSensitivePath(rawPath: string): boolean {
  let decoded: string;
  try {
    decoded = decodeURIComponent(rawPath);
  } catch {
    return true;
  }

  const normalized = path.posix.normalize(decoded.replace(/\\/g, '/')).toLowerCase();

  if (normalized.includes('\0')) return true;
  if (BLOCKED_EXACT_PATHS.has(normalized)) return true;
  if (BLOCKED_PATH_PREFIXES.some((prefix) => normalized.startsWith(prefix))) return true;

  // Block dotfiles/dotdirs anywhere (except standard /.well-known/ and Vite's dev cache under /node_modules/.vite/)
  const segments = normalized.split('/').filter(Boolean);
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    const isAllowedViteCacheDir =
      !IS_PRODUCTION && i === 1 && segments[0] === 'node_modules' && seg === '.vite';
    if (seg.startsWith('.') && seg !== '.well-known' && !isAllowedViteCacheDir) {
      return true;
    }
  }

  if (/\.(env|pem|key|crt|log|lock|lockb)$/i.test(normalized)) {
    return true;
  }

  return false;
}

async function startServer() {
  const app = express();
  const lookupRateLimit = createRateLimiter(60, 60_000);
  const batchRateLimit = createRateLimiter(20, 60_000);
  const refreshRateLimit = createRateLimiter(15, 60_000);
  const myIpRateLimit = createRateLimiter(30, 60_000);
  const usageRateLimit = createRateLimiter(60, 60_000);
  const usageProbeRateLimit = createRateLimiter(24, 60_000);
  const resetRateLimit = createRateLimiter(10, 60_000);
  const authRateLimit = createRateLimiter(15, 60_000);
  const apiFallbackRateLimit = createRateLimiter(120, 60_000);

  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(express.json({ limit: '64kb' }));

  // Comprehensive HTTP security headers + CSP (compatible with AI Studio preview iframe & Firebase Auth popup)
  app.use((req, res, next) => {
    const scriptSrc = IS_PRODUCTION
      ? "'self' https://apis.google.com https://www.gstatic.com https://ssl.gstatic.com"
      : "'self' 'unsafe-inline' https://apis.google.com https://www.gstatic.com https://ssl.gstatic.com";
    const devWsSrc = IS_PRODUCTION ? '' : ' ws: wss:';
    const csp = [
      "default-src 'self'",
      `script-src ${scriptSrc}`,
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
      "font-src 'self' https://fonts.gstatic.com data:",
      "img-src 'self' data: blob: https://*.googleusercontent.com https://www.gstatic.com https://ssl.gstatic.com",
      "worker-src 'self' blob:",
      `connect-src 'self'${devWsSrc} https://api.ipify.org https://ipinfo.io https://ipwho.is https://dns.google https://api.ipapi.is https://internetdb.shodan.io https://otx.alienvault.com https://stat.ripe.net https://rdap.arin.net https://*.googleapis.com https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://firestore.googleapis.com https://*.firebaseio.com https://accounts.google.com https://cvedb.shodan.io https://api.first.org`,
      "frame-src 'self' https://ai-studio-applet-webapp-38869.firebaseapp.com https://accounts.google.com",
      "object-src 'none'",
      "base-uri 'self'",
      "form-action 'self'",
      "frame-ancestors 'self' https://aistudio.google.com https://*.aistudio.google.com https://*.google.com https://*.googleusercontent.com https://*.usercontent.goog https://*.run.app",
    ].join('; ');

    res.setHeader('Content-Security-Policy', csp);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader(
      'Permissions-Policy',
      'geolocation=(), camera=(), microphone=(), payment=(), usb=(), interest-cohort=()'
    );
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('Origin-Agent-Cluster', '?1');
    res.setHeader('X-DNS-Prefetch-Control', 'off');
    res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
    res.setHeader('X-Download-Options', 'noopen');

    if (req.secure || req.headers['x-forwarded-proto'] === 'https') {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }

    if (req.path.startsWith('/api')) {
      res.setHeader('Cache-Control', 'no-store, max-age=0');
    }
    next();
  });

  // Block sensitive repository files, server code, dotfiles, and cross-origin dev script inclusion
  app.use((req, res, next) => {
    const isDevFirebaseConfigImport =
      !IS_PRODUCTION &&
      req.path === '/firebase-applet-config.json' &&
      'import' in req.query;
    if (!isDevFirebaseConfigImport && isBlockedDevOrSensitivePath(req.path)) {
      return res.status(403).type('text/plain').send('Forbidden');
    }

    const secFetchSite = req.headers['sec-fetch-site'];
    const secFetchDest = req.headers['sec-fetch-dest'];
    if (typeof secFetchSite === 'string' && secFetchSite.toLowerCase() === 'cross-site') {
      if (
        (typeof secFetchDest === 'string' && secFetchDest.toLowerCase() === 'script') ||
        req.path.startsWith('/@vite') ||
        req.path.startsWith('/src/') ||
        req.path.startsWith('/node_modules/')
      ) {
        return res.status(403).type('text/plain').send('Cross-origin script access denied');
      }
    }
    next();
  });

  // Strict same-origin CORS guard for /api/* (never wildcard '*')
  app.use('/api', (req, res, next) => {
    res.setHeader('Vary', 'Origin');
    const origin = req.headers.origin;
    if (typeof origin === 'string') {
      if (!isAllowedOrigin(origin, req)) {
        return res.status(403).json({ error: 'Cross-origin API access is not allowed.' });
      }
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
      res.setHeader(
        'Access-Control-Allow-Headers',
        'Content-Type, Accept, Authorization, X-Requested-With'
      );
      res.setHeader('Access-Control-Max-Age', '600');
    }

    const secFetchSite = req.headers['sec-fetch-site'];
    if (typeof secFetchSite === 'string' && secFetchSite.toLowerCase() === 'cross-site') {
      return res.status(403).json({ error: 'Cross-site API requests are not allowed.' });
    }

    if (req.method === 'OPTIONS') {
      return res.status(204).end();
    }
    next();
  });

  // Health endpoint
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true });
  });

  // Public site branding & layout configuration (non-sensitive only)
  app.get('/api/site-design', (_req, res) => {
    res.json(getPublicSiteDesign());
  });

  // Local username/password admin authentication routes (server-side scrypt + in-memory Bearer token)
  app.get('/api/auth/local/status', (_req, res) => {
    res.json(getLocalAuthStatus());
  });

  app.post('/api/auth/local/setup', (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site setup requests are not allowed.' });
    }
    const rate = authRateLimit(getClientRateKey(req));
    applyRateHeaders(res, rate);
    if (!rate.allowed) {
      return res.status(429).json({ error: 'Too many setup attempts. Please wait a moment.' });
    }
    const body = (req.body ?? {}) as { username?: unknown; password?: unknown };
    if (typeof body.username !== 'string' || typeof body.password !== 'string') {
      return res.status(400).json({ error: 'Username and password are required.' });
    }
    try {
      const session = claimFirstRunLocalAdmin(body.username, body.password);
      recordServerAuditLog({
        actorUid: `local-${session.username.replace(/[^a-zA-Z0-9_\-]/g, '_').toLowerCase()}`,
        actorEmail: `${session.username.toLowerCase()}@local.admin`,
        action: 'LOCAL_ADMIN_CLAIM',
        targetType: 'auth',
        targetId: 'local_admin',
        summary: `Claimed first-run local admin account "${session.username}"`,
      });
      return res.json(session);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to configure admin account.';
      const status = /already configured/i.test(msg) ? 409 : 400;
      return res.status(status).json({ error: msg });
    }
  });

  app.post('/api/auth/local/login', (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site sign-in requests are not allowed.' });
    }
    const rate = authRateLimit(getClientRateKey(req));
    applyRateHeaders(res, rate);
    if (!rate.allowed) {
      return res.status(429).json({ error: 'Too many sign-in attempts. Please wait a moment.' });
    }
    const body = (req.body ?? {}) as { username?: unknown; password?: unknown };
    if (typeof body.username !== 'string' || typeof body.password !== 'string') {
      return res.status(400).json({ error: 'Username and password are required.' });
    }
    const session = authenticateLocalAdmin(body.username, body.password);
    if (!session) {
      return res.status(401).json({ error: 'Invalid username or password.' });
    }
    return res.json(session);
  });

  app.get('/api/auth/local/me', (req, res) => {
    const info = getLocalSessionInfo(req.headers.authorization);
    if (!info) {
      return res.status(401).json({ error: 'Not authenticated.' });
    }
    return res.json(info);
  });

  app.post('/api/auth/local/logout', (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site sign-out requests are not allowed.' });
    }
    revokeLocalAdminToken(req.headers.authorization);
    return res.json({ ok: true });
  });

  // Detect caller's public IP safely
  app.get('/api/my-ip', async (req, res) => {
    const rate = myIpRateLimit(getClientRateKey(req));
    applyRateHeaders(res, rate);
    if (!rate.allowed) {
      return res.status(429).json({ error: 'Too many IP detection requests. Try again shortly.' });
    }

    try {
      const candidateRaw = req.ip || req.socket.remoteAddress || '';
      const cleaned = candidateRaw.replace(/^::ffff:/, '');
      if (net.isIP(cleaned) && !classifyReservedIp(cleaned).isReserved) {
        return res.json({ ip: cleaned });
      }

      // Fallback when running behind local loopback / private proxy
      const ext = await fetch('https://ipwho.is/', {
        signal: AbortSignal.timeout(4500),
        headers: { 'User-Agent': 'MY-TI-Workbench/1.0' },
      });
      if (ext.ok) {
        const json = (await ext.json()) as { ip?: string; success?: boolean };
        if (json.ip && net.isIP(json.ip)) {
          return res.json({ ip: json.ip });
        }
      }

      return res.status(502).json({ error: 'Unable to determine public IP address.' });
    } catch {
      return res.status(502).json({ error: 'Unable to determine public IP address.' });
    }
  });

  // Main Threat Intelligence lookup route
  app.get('/api/lookup', async (req, res) => {
    const clientKey = getClientRateKey(req);
    const rate = lookupRateLimit(clientKey);
    applyRateHeaders(res, rate);
    if (!rate.allowed) {
      return res
        .status(429)
        .json({ error: 'Too many lookup requests. Please wait a moment and try again.' });
    }

    const rawTarget = typeof req.query.target === 'string' ? req.query.target : '';
    const refresh = req.query.refresh === 'true' || req.query.refresh === '1';

    if (refresh) {
      const refreshRate = refreshRateLimit(clientKey);
      if (!refreshRate.allowed) {
        applyRateHeaders(res, refreshRate);
        return res
          .status(429)
          .json({ error: 'Too many cache-bypass refresh requests. Please wait a moment.' });
      }
    }

    if (!rawTarget.trim()) {
      return res.status(400).json({ error: 'Please provide an IP address or domain hostname.' });
    }
    if (rawTarget.length > 512) {
      return res.status(400).json({ error: 'Target input exceeds maximum allowed length.' });
    }

    try {
      const adminSession = await verifyAdminRequestToken(req.headers.authorization);
      const report = await lookupIpIntelligence(rawTarget, refresh, {
        isVerifiedAdmin: adminSession !== null,
      });
      return res.json(report);
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Unable to complete IP intelligence lookup.';
      return res.status(400).json({ error: message });
    }
  });

  // Batch Threat Intelligence lookup route (simultaneous multi-IP analysis)
  app.post('/api/lookup/batch', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site batch lookup requests are not allowed.' });
    }

    const clientKey = getClientRateKey(req);
    const rate = batchRateLimit(clientKey);
    applyRateHeaders(res, rate);
    if (!rate.allowed) {
      return res
        .status(429)
        .json({ error: 'Too many batch lookup requests. Please wait a moment and try again.' });
    }

    const body = req.body as { targets?: unknown; refresh?: unknown } | undefined;
    if (!body || !Array.isArray(body.targets)) {
      return res.status(400).json({ error: 'Provide an array of IP addresses or hostnames.' });
    }

    const refresh = body.refresh === true;
    if (refresh) {
      const refreshRate = refreshRateLimit(clientKey);
      if (!refreshRate.allowed) {
        applyRateHeaders(res, refreshRate);
        return res
          .status(429)
          .json({ error: 'Too many cache-bypass refresh requests. Please wait a moment.' });
      }
    }

    const cleanedTargets: string[] = [];
    const seen = new Set<string>();
    for (const item of body.targets) {
      if (typeof item !== 'string') {
        return res.status(400).json({ error: 'All batch targets must be text strings.' });
      }
      const trimmed = item.trim();
      if (!trimmed) continue;
      if (trimmed.length > 512) {
        return res.status(400).json({ error: 'One or more targets exceed the 512-character limit.' });
      }
      const key = trimmed.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        cleanedTargets.push(trimmed);
      }
    }

    if (cleanedTargets.length === 0) {
      return res.status(400).json({ error: 'Enter at least one IP address or domain hostname.' });
    }
    if (cleanedTargets.length > 25) {
      return res
        .status(400)
        .json({ error: 'Batch requests are limited to 25 unique targets per request.' });
    }

    try {
      const adminSession = await verifyAdminRequestToken(req.headers.authorization);
      const batchResult = await lookupIpIntelligenceBatch(cleanedTargets, refresh, 4, {
        isVerifiedAdmin: adminSession !== null,
      });
      return res.json(batchResult);
    } catch {
      return res.status(500).json({ error: 'Unable to complete batch intelligence lookup.' });
    }
  });

  // Live CVE & EPSS vulnerability enrichment (Nessus/Vuln Intelligence)
  app.get('/api/ti/cve', async (req, res) => {
    const rate = lookupRateLimit(getClientRateKey(req));
    applyRateHeaders(res, rate);
    if (!rate.allowed) {
      return res.status(429).json({ error: 'Too many vulnerability intelligence requests.' });
    }
    const rawIds = typeof req.query.ids === 'string' ? req.query.ids : typeof req.query.id === 'string' ? req.query.id : '';
    const ids = rawIds
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 12);
    if (ids.length === 0) {
      return res.status(400).json({ error: 'Provide one or more valid CVE IDs.' });
    }
    try {
      const vulnerabilities = await lookupCveDetails(ids);
      return res.json({ vulnerabilities });
    } catch {
      return res.status(500).json({ error: 'Unable to retrieve CVE vulnerability metadata.' });
    }
  });

  // Multi-IOC reputation analysis (VirusTotal + OTX + DoH for File Hashes, URLs, and Domains)
  app.post('/api/ti/ioc', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site IOC analysis requests are not allowed.' });
    }
    const rate = batchRateLimit(getClientRateKey(req));
    applyRateHeaders(res, rate);
    if (!rate.allowed) {
      return res.status(429).json({ error: 'Too many IOC analysis requests. Try again shortly.' });
    }
    const body = req.body as { indicator?: unknown } | undefined;
    const indicator = typeof body?.indicator === 'string' ? body.indicator.trim() : '';
    if (!indicator) {
      return res.status(400).json({ error: 'Provide a file hash (MD5/SHA1/SHA256), domain, or URL.' });
    }
    try {
      const adminSession = await verifyAdminRequestToken(req.headers.authorization);
      const report = await analyzeIocIndicator(indicator, adminSession !== null);
      return res.json(report);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to analyze indicator.';
      return res.status(400).json({ error: message });
    }
  });

  // API Usage & live upstream quota endpoint
  app.get('/api/usage', async (req, res) => {
    const clientKey = getClientRateKey(req);
    const shouldProbe = req.query.probe === '1' || req.query.probe === 'true';

    const rate = usageRateLimit(clientKey);
    applyRateHeaders(res, rate);
    if (!rate.allowed) {
      return res
        .status(429)
        .json({ error: 'Too many usage requests. Please wait a moment and try again.' });
    }

    try {
      const adminSession = await verifyAdminRequestToken(req.headers.authorization);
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
      return res.json(snapshot);
    } catch {
      return res.status(500).json({ error: 'Unable to retrieve API usage telemetry.' });
    }
  });

  app.post('/api/usage/reset', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site usage reset requests are not allowed.' });
    }
    const rate = resetRateLimit(getClientRateKey(req));
    applyRateHeaders(res, rate);
    if (!rate.allowed) {
      return res.status(429).json({ error: 'Too many reset requests. Try again shortly.' });
    }
    try {
      const adminSession = await verifyAdminRequestToken(req.headers.authorization);
      await resetUsageCounters();
      const snapshot = await getApiUsageSnapshot(
        getActiveCacheEntryCount(),
        adminSession !== null
      );
      return res.json(snapshot);
    } catch {
      return res.status(500).json({ error: 'Unable to reset API usage counters.' });
    }
  });

  // Strictly verified Admin Console API routes (zero plaintext secrets returned)
  app.get('/api/admin/status', async (req, res) => {
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    return res.json(getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()));
  });

  app.get('/api/admin/workspace', async (req, res) => {
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    return res.json(getAdminWorkspaceSnapshot(adminSession, getActiveCacheEntryCount()));
  });

  app.post('/api/admin/site-design', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site admin requests are not allowed.' });
    }
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    try {
      const design = updatePublicSiteDesign((req.body ?? {}) as Record<string, unknown>, adminSession);
      return res.json({
        ok: true,
        design,
        status: getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()),
      });
    } catch {
      return res.status(400).json({ error: 'Invalid site design configuration payload.' });
    }
  });

  app.post('/api/admin/policy', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site admin requests are not allowed.' });
    }
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    try {
      const policy = updateServerTeamPolicy((req.body ?? {}) as Record<string, unknown>, adminSession);
      return res.json({
        ok: true,
        policy,
        status: getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()),
      });
    } catch {
      return res.status(400).json({ error: 'Invalid SOC policy payload.' });
    }
  });

  app.post('/api/admin/ioc-rules', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site admin requests are not allowed.' });
    }
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    try {
      const body = (req.body ?? {}) as { rule?: Record<string, unknown>; id?: unknown };
      const rulePayload = body.rule && typeof body.rule === 'object' ? body.rule : (body as Record<string, unknown>);
      const existingId = typeof body.id === 'string' ? body.id : undefined;
      const rule = upsertServerIocRule(rulePayload, adminSession, existingId);
      return res.json({
        ok: true,
        rule,
        status: getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Invalid IOC watchlist rule payload.';
      return res.status(400).json({ error: msg });
    }
  });

  app.delete('/api/admin/ioc-rules/:id', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site admin requests are not allowed.' });
    }
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    const id = req.params.id ?? '';
    if (!/^[a-zA-Z0-9_\-]{1,128}$/.test(id)) {
      return res.status(400).json({ error: 'Invalid IOC rule identifier.' });
    }
    deleteServerIocRule(id, adminSession);
    return res.json({
      ok: true,
      status: getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()),
    });
  });

  app.post('/api/admin/custom-providers', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site admin requests are not allowed.' });
    }
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    try {
      const body = (req.body ?? {}) as {
        provider?: Record<string, unknown>;
        id?: unknown;
        secret?: unknown;
      };
      const providerPayload =
        body.provider && typeof body.provider === 'object'
          ? body.provider
          : (body as Record<string, unknown>);
      const existingId = typeof body.id === 'string' ? body.id : undefined;
      const secret = typeof body.secret === 'string' ? body.secret : undefined;
      const provider = await upsertServerCustomProvider(providerPayload, adminSession, existingId, secret);
      return res.json({
        ok: true,
        provider,
        status: getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to save custom provider.';
      return res.status(400).json({ error: msg });
    }
  });

  app.delete('/api/admin/custom-providers/:id', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site admin requests are not allowed.' });
    }
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    const id = req.params.id ?? '';
    if (!/^[a-zA-Z0-9_\-]{1,128}$/.test(id)) {
      return res.status(400).json({ error: 'Invalid custom provider identifier.' });
    }
    deleteServerCustomProvider(id, adminSession);
    return res.json({
      ok: true,
      status: getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()),
    });
  });

  app.post('/api/admin/custom-fields', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site admin requests are not allowed.' });
    }
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    try {
      const body = (req.body ?? {}) as {
        field?: Record<string, unknown>;
        id?: unknown;
        secret?: unknown;
      };
      const fieldPayload =
        body.field && typeof body.field === 'object' ? body.field : (body as Record<string, unknown>);
      const existingId = typeof body.id === 'string' ? body.id : undefined;
      const secret = typeof body.secret === 'string' ? body.secret : undefined;
      const field = upsertServerCustomField(fieldPayload, adminSession, existingId, secret);
      return res.json({
        ok: true,
        field,
        status: getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to save custom field.';
      return res.status(400).json({ error: msg });
    }
  });

  app.delete('/api/admin/custom-fields/:id', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site admin requests are not allowed.' });
    }
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    const id = req.params.id ?? '';
    if (!/^[a-zA-Z0-9_\-]{1,128}$/.test(id)) {
      return res.status(400).json({ error: 'Invalid custom field identifier.' });
    }
    deleteServerCustomField(id, adminSession);
    return res.json({
      ok: true,
      status: getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()),
    });
  });

  app.post('/api/admin/admins', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site admin requests are not allowed.' });
    }
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    try {
      const admin = upsertServerAdminUser((req.body ?? {}) as Record<string, unknown>, adminSession);
      return res.json({
        ok: true,
        admin,
        status: getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to save admin user.';
      return res.status(400).json({ error: msg });
    }
  });

  app.delete('/api/admin/admins/:uid', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site admin requests are not allowed.' });
    }
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    const uid = req.params.uid ?? '';
    if (!/^[a-zA-Z0-9_\-]{1,128}$/.test(uid)) {
      return res.status(400).json({ error: 'Invalid admin UID.' });
    }
    try {
      deleteServerAdminUser(uid, adminSession);
      return res.json({
        ok: true,
        status: getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to revoke admin user.';
      return res.status(400).json({ error: msg });
    }
  });

  app.get('/api/admin/cases', async (req, res) => {
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    return res.json({ cases: getServerSocCases() });
  });

  app.post('/api/admin/cases', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site admin requests are not allowed.' });
    }
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    try {
      const body = (req.body ?? {}) as { socCase?: Record<string, unknown>; id?: unknown };
      const casePayload =
        body.socCase && typeof body.socCase === 'object' ? body.socCase : (body as Record<string, unknown>);
      const existingId = typeof body.id === 'string' ? body.id : undefined;
      const socCase = upsertServerSocCase(casePayload, adminSession, existingId);
      return res.json({
        ok: true,
        socCase,
        status: getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to save incident case.';
      return res.status(400).json({ error: msg });
    }
  });

  app.delete('/api/admin/cases/:id', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site admin requests are not allowed.' });
    }
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    const id = req.params.id ?? '';
    if (!/^[a-zA-Z0-9_\-]{1,128}$/.test(id)) {
      return res.status(400).json({ error: 'Invalid case identifier.' });
    }
    deleteServerSocCase(id, adminSession);
    return res.json({
      ok: true,
      status: getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()),
    });
  });

  app.post('/api/admin/secrets', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site admin requests are not allowed.' });
    }
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    try {
      const body = (req.body ?? {}) as {
        builtInKeys?: Record<string, string | null>;
        customProviderSecrets?: Record<string, string | null>;
        customFieldSecrets?: Record<string, string | null>;
      };
      const result = applyAdminSecretsMutation(body);
      if (body.builtInKeys && typeof body.builtInKeys === 'object') {
        for (const [envVar, val] of Object.entries(body.builtInKeys)) {
          const cleared = val === null || val === '';
          recordServerAuditLog({
            actorUid: adminSession.uid,
            actorEmail: adminSession.email,
            action: cleared ? 'CLEAR_API_KEY' : 'SET_API_KEY',
            targetType: 'secret',
            targetId: envVar,
            summary: `${cleared ? 'Cleared runtime override' : 'Updated runtime secret'} for ${envVar}`,
          });
        }
      }
      return res.json({
        ...result,
        status: getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to update secret vault.';
      return res.status(400).json({ error: msg });
    }
  });

  app.post('/api/admin/sync', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site admin requests are not allowed.' });
    }
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    try {
      const body = (req.body ?? {}) as {
        policy?: Record<string, unknown>;
        iocRules?: unknown[];
        customProviders?: unknown[];
        customFields?: unknown[];
        admins?: unknown[];
      };
      await syncAdminConfigurationState(body);
      return res.json({
        ok: true,
        status: getAdminStatusSnapshot(adminSession, getActiveCacheEntryCount()),
      });
    } catch {
      return res.status(400).json({ error: 'Invalid admin configuration payload.' });
    }
  });

  app.post('/api/admin/test-provider', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site admin requests are not allowed.' });
    }
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    const body = (req.body ?? {}) as {
      provider?: CustomProviderRecord;
      testIp?: string;
      overrideSecret?: string;
    };
    if (!body.provider || typeof body.provider.urlTemplate !== 'string') {
      return res.status(400).json({ error: 'Provider definition is required.' });
    }
    const testIp =
      typeof body.testIp === 'string' && body.testIp.trim() ? body.testIp.trim() : '1.1.1.1';
    try {
      const result = await executeSingleCustomProvider(
        body.provider,
        testIp,
        typeof body.overrideSecret === 'string' ? body.overrideSecret : undefined
      );
      return res.json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Custom provider test failed.';
      return res.status(400).json({ error: msg });
    }
  });

  app.post('/api/admin/cache/clear', async (req, res) => {
    if (!isSameOriginMutation(req)) {
      return res.status(403).json({ error: 'Cross-site admin requests are not allowed.' });
    }
    const adminSession = await verifyAdminRequestToken(req.headers.authorization);
    if (!adminSession) {
      return res.status(req.headers.authorization ? 403 : 401).json({
        error: 'Verified SOC Administrator authentication required.',
      });
    }
    const cleared = clearLookupCache();
    recordServerAuditLog({
      actorUid: adminSession.uid,
      actorEmail: adminSession.email,
      action: 'FLUSH_CACHE',
      targetType: 'cache',
      targetId: 'lookup_cache',
      summary: `Flushed ${cleared} cached IP lookup entries`,
    });
    return res.json({ ok: true, cleared });
  });

  // Never let unmatched /api/* routes fall through to SPA HTML
  app.use('/api', (req, res) => {
    const rate = apiFallbackRateLimit(getClientRateKey(req));
    applyRateHeaders(res, rate);
    if (!rate.allowed) {
      return res.status(429).json({ error: 'Too many API requests.' });
    }
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Mount Vite middleware in development or static dist in production
  if (!IS_PRODUCTION) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir, { dotfiles: 'deny' }));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  // Prevent Express default error handler from leaking stack traces or filesystem paths
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof SyntaxError && 'status' in err) {
      return res.status(400).json({ error: 'Invalid JSON request payload.' });
    }
    return res.status(500).json({ error: 'Internal server error.' });
  });

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`MY - TI server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
