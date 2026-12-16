import type {
  ApiUsageSnapshot,
  LookupUsageEvent,
  ProviderQuotaInfo,
  ProviderUsageEntry,
} from '../src/types/threatIntel.ts';
import {
  getAllRegisteredSecretValues,
  getCustomProvidersForUsageSnapshot,
} from './adminState.ts';
import { encodeBase64Utf8, getRuntimeEnv } from './runtimeEnv.ts';

const USER_AGENT = 'MY-TI-Workbench/1.0';
const PROBE_TIMEOUT_MS = 4500;
const PROBE_COOLDOWN_MS = 15_000;
const isCloudflareWorker =
  typeof navigator !== 'undefined' && navigator.userAgent === 'Cloudflare-Workers';
const isNodeRuntime =
  !isCloudflareWorker && typeof process !== 'undefined' && Boolean(process.versions?.node);

const SECRET_ENV_VARS = [
  'ABUSEIPDB_API_KEY',
  'CENSYS_API_ID',
  'CENSYS_API_SECRET',
  'CRIMINALIP_API_KEY',
  'GREYNOISE_API_KEY',
  'IPQS_API_KEY',
  'OTX_API_KEY',
  'SHODAN_API_KEY',
  'VIRUSTOTAL_API_KEY',
  'GEMINI_API_KEY',
];

function redactSecrets(input: string): string {
  let sanitized = input.replace(
    /([?&](?:key|api_?key|token|secret|password|apikey)=)[^&\s]+/gi,
    '$1[REDACTED]'
  );
  for (const varName of SECRET_ENV_VARS) {
    const val = getRuntimeEnv(varName);
    if (val && val.length >= 6 && sanitized.includes(val)) {
      sanitized = sanitized.split(val).join('[REDACTED]');
    }
  }
  for (const extraSecret of getAllRegisteredSecretValues()) {
    if (extraSecret.length >= 6 && sanitized.includes(extraSecret)) {
      sanitized = sanitized.split(extraSecret).join('[REDACTED]');
    }
  }
  return sanitized;
}

interface ProviderDefinition {
  id: string;
  name: string;
  category: 'threat_intel' | 'geo_privacy' | 'network';
  tier: 'keyed' | 'public';
  keyEnvVar: string | null;
  dashboardUrl: string;
  defaultNote: string;
}

const PROVIDER_CATALOG: ProviderDefinition[] = [
  {
    id: 'abuseipdb',
    name: 'AbuseIPDB',
    category: 'threat_intel',
    tier: 'keyed',
    keyEnvVar: 'ABUSEIPDB_API_KEY',
    dashboardUrl: 'https://www.abuseipdb.com/account/api',
    defaultNote: 'Reads X-RateLimit headers on each check (Free: 1,000/day)',
  },
  {
    id: 'virustotal',
    name: 'VirusTotal',
    category: 'threat_intel',
    tier: 'keyed',
    keyEnvVar: 'VIRUSTOTAL_API_KEY',
    dashboardUrl: 'https://www.virustotal.com/gui/my-apikey',
    defaultNote: 'Free API tier: 4 req/min · 500 req/day',
  },
  {
    id: 'criminalip',
    name: 'Criminal IP',
    category: 'threat_intel',
    tier: 'keyed',
    keyEnvVar: 'CRIMINALIP_API_KEY',
    dashboardUrl: 'https://www.criminalip.io/mypage/information',
    defaultNote: 'Live credit balance via /v1/user/me',
  },
  {
    id: 'ipqs',
    name: 'IPQualityScore',
    category: 'threat_intel',
    tier: 'keyed',
    keyEnvVar: 'IPQS_API_KEY',
    dashboardUrl: 'https://www.ipqualityscore.com/user/settings',
    defaultNote: 'Tracks outbound calls (Free tier: 1,000–5,000/mo)',
  },
  {
    id: 'shodan_api',
    name: 'Shodan API',
    category: 'threat_intel',
    tier: 'keyed',
    keyEnvVar: 'SHODAN_API_KEY',
    dashboardUrl: 'https://account.shodan.io/',
    defaultNote: 'Live query credits via /api-info',
  },
  {
    id: 'censys',
    name: 'Censys',
    category: 'threat_intel',
    tier: 'keyed',
    keyEnvVar: 'CENSYS_API_SECRET',
    dashboardUrl: 'https://accounts.censys.io/settings/api',
    defaultNote: 'Platform API v3 (PAT) or Search API v2 host telemetry',
  },
  {
    id: 'greynoise',
    name: 'GreyNoise Community',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: 'GREYNOISE_API_KEY',
    dashboardUrl: 'https://viz.greynoise.io/account/api-key',
    defaultNote: 'Community API (50/wk unauthenticated, higher with key)',
  },
  {
    id: 'pulsedive',
    name: 'Pulsedive',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://pulsedive.com/account/',
    defaultNote: 'Public API (30 req/min unauthenticated)',
  },
  {
    id: 'otx',
    name: 'AlienVault OTX',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: 'OTX_API_KEY',
    dashboardUrl: 'https://otx.alienvault.com/api',
    defaultNote: 'Free public API (optional API key for higher limits)',
  },
  {
    id: 'shodan_idb',
    name: 'Shodan InternetDB',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://internetdb.shodan.io/',
    defaultNote: 'Free unauthenticated open ports, CPE & CVE lookups',
  },
  {
    id: 'cins_army',
    name: 'CINS Score (CI Army)',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://cinsscore.com/',
    defaultNote: 'Synced every 6 hours from ci-badguys.txt threat feed',
  },
  {
    id: 'feodo_tracker',
    name: 'Feodo Tracker (abuse.ch)',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://feodotracker.abuse.ch/',
    defaultNote: 'Synced every 6 hours from abuse.ch botnet C2 blocklist',
  },
  {
    id: 'dnsbl',
    name: 'DNSBL Blocklist Audit',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://www.spamcop.net/',
    defaultNote: 'Queries 6 real-time DNS blocklists (SpamCop, Barracuda, DroneBL, CBL, Tor, PSBL)',
  },
  {
    id: 'talos',
    name: 'Cisco Talos Intelligence',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://www.talosintelligence.com/reputation_center',
    defaultNote: 'Direct reputation center portal link per IP (no public REST API)',
  },
  {
    id: 'ipinfo',
    name: 'IPinfo',
    category: 'geo_privacy',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://ipinfo.io/account/home',
    defaultNote: 'Free geolocation & ASN API (50,000/mo)',
  },
  {
    id: 'proxycheck',
    name: 'proxycheck.io',
    category: 'geo_privacy',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://proxycheck.io/dashboard/',
    defaultNote: 'Free VPN/Proxy & risk scoring (100/day without key)',
  },
  {
    id: 'ipapi',
    name: 'ip-api.com',
    category: 'geo_privacy',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://ip-api.com/docs',
    defaultNote: 'Live X-Rl header tracking (45 req/min free)',
  },
  {
    id: 'ipwhois',
    name: 'ipwho.is',
    category: 'geo_privacy',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://ipwhois.io/',
    defaultNote: 'Free geolocation & timezone API (10,000/mo)',
  },
  {
    id: 'ripestat',
    name: 'RIPEstat',
    category: 'network',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://stat.ripe.net/',
    defaultNote: 'Free BGP prefix & abuse contact lookup',
  },
  {
    id: 'rdap',
    name: 'ARIN RDAP',
    category: 'network',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://www.arin.net/resources/registry/whois/rdap/',
    defaultNote: 'Free public WHOIS / RDAP registration registry',
  },
  {
    id: 'whois_com',
    name: 'Whois.com',
    category: 'network',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://www.whois.com/whois/',
    defaultNote: 'Public IP & domain WHOIS registry records',
  },
  {
    id: 'doh_dns',
    name: 'Google DoH & PTR',
    category: 'network',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://dns.google/',
    defaultNote: 'DNS over HTTPS for hostname resolution & reverse PTR lookup',
  },
];

interface StoredProviderState {
  totalCalls: number;
  successCalls: number;
  errorCalls: number;
  rateLimitedCalls: number;
  totalLatencyMs: number;
  latencySamples: number;
  lastStatus: number | null;
  lastCalledAt: string | null;
  lastError: string | null;
  quota: ProviderQuotaInfo;
}

interface PersistedUsageState {
  trackingStartedAt: string;
  probedAt: string | null;
  totalLookups: number;
  liveLookups: number;
  cacheHits: number;
  providers: Record<string, StoredProviderState>;
  recentLookups: LookupUsageEvent[];
}

function createEmptyQuota(): ProviderQuotaInfo {
  return {
    used: null,
    remaining: null,
    limit: null,
    period: null,
    resetsAt: null,
    plan: null,
    note: null,
    source: 'tracked',
    updatedAt: null,
  };
}

function createEmptyProviderState(): StoredProviderState {
  return {
    totalCalls: 0,
    successCalls: 0,
    errorCalls: 0,
    rateLimitedCalls: 0,
    totalLatencyMs: 0,
    latencySamples: 0,
    lastStatus: null,
    lastCalledAt: null,
    lastError: null,
    quota: createEmptyQuota(),
  };
}

function createInitialState(): PersistedUsageState {
  const providers: Record<string, StoredProviderState> = {};
  for (const def of PROVIDER_CATALOG) {
    providers[def.id] = createEmptyProviderState();
  }
  return {
    trackingStartedAt: new Date().toISOString(),
    probedAt: null,
    totalLookups: 0,
    liveLookups: 0,
    cacheHits: 0,
    providers,
    recentLookups: [],
  };
}

let state: PersistedUsageState = createInitialState();
let persistTimer: ReturnType<typeof setTimeout> | null = null;
let diskInitDone = !isNodeRuntime;
let diskInitPromise: Promise<void> | null = null;

async function ensureDiskStateLoaded(): Promise<void> {
  if (diskInitDone) return;
  if (diskInitPromise) return diskInitPromise;
  diskInitPromise = (async () => {
    try {
      const [{ default: fs }, { default: os }, { default: path }] = await Promise.all([
        import('node:fs/promises'),
        import('node:os'),
        import('node:path'),
      ]);
      const usagePath = path.join(os.tmpdir(), 'myti-api-usage-v1.json');
      const raw = await fs.readFile(usagePath, 'utf8');
      const parsed = JSON.parse(raw) as Partial<PersistedUsageState>;
      if (parsed && typeof parsed === 'object') {
        const merged = createInitialState();
        if (typeof parsed.trackingStartedAt === 'string') {
          merged.trackingStartedAt = parsed.trackingStartedAt;
        }
        if (typeof parsed.probedAt === 'string' || parsed.probedAt === null) {
          merged.probedAt = parsed.probedAt ?? null;
        }
        if (typeof parsed.totalLookups === 'number') merged.totalLookups = parsed.totalLookups;
        if (typeof parsed.liveLookups === 'number') merged.liveLookups = parsed.liveLookups;
        if (typeof parsed.cacheHits === 'number') merged.cacheHits = parsed.cacheHits;
        if (Array.isArray(parsed.recentLookups)) {
          merged.recentLookups = parsed.recentLookups.slice(0, 20);
        }
        if (parsed.providers && typeof parsed.providers === 'object') {
          for (const def of PROVIDER_CATALOG) {
            const saved = parsed.providers[def.id];
            if (saved && typeof saved === 'object') {
              merged.providers[def.id] = {
                ...createEmptyProviderState(),
                ...saved,
                quota: {
                  ...createEmptyQuota(),
                  ...(saved.quota ?? {}),
                },
              };
            }
          }
        }
        // Only apply disk state if no fresh lookups ran before initial read finished
        if (state.totalLookups === 0 && Object.values(state.providers).every((p) => p.totalCalls === 0)) {
          state = merged;
        }
      }
    } catch {
      // First run or unreadable cache file — start fresh
    } finally {
      diskInitDone = true;
    }
  })();
  return diskInitPromise;
}

if (isNodeRuntime) {
  void ensureDiskStateLoaded();
}

function schedulePersist(): void {
  if (!isNodeRuntime || persistTimer) return;
  persistTimer = setTimeout(async () => {
    persistTimer = null;
    try {
      const [{ default: fs }, { default: os }, { default: path }] = await Promise.all([
        import('node:fs/promises'),
        import('node:os'),
        import('node:path'),
      ]);
      const usagePath = path.join(os.tmpdir(), 'myti-api-usage-v1.json');
      await fs.writeFile(usagePath, JSON.stringify(state), {
        encoding: 'utf8',
        mode: 0o600,
      });
    } catch {
      // Ignore temp disk write issues
    }
  }, 500);
}

interface CooldownEntry {
  until: number;
  reason: string;
  status: number;
}

const providerCooldowns = new Map<string, CooldownEntry>();

export function getProviderCooldown(providerId: string): CooldownEntry | null {
  const entry = providerCooldowns.get(providerId);
  if (!entry) return null;
  if (entry.until <= Date.now()) {
    providerCooldowns.delete(providerId);
    return null;
  }
  return entry;
}

export function setProviderCooldown(
  providerId: string,
  ttlMs: number,
  reason: string,
  status: number
): void {
  if (ttlMs <= 0) return;
  providerCooldowns.set(providerId, {
    until: Date.now() + ttlMs,
    reason,
    status,
  });
}

function isProviderConfigured(def: ProviderDefinition): boolean {
  if (def.id === 'censys') {
    const id = getRuntimeEnv('CENSYS_API_ID');
    const secret = getRuntimeEnv('CENSYS_API_SECRET');
    return Boolean((id && secret) || secret.startsWith('censys_'));
  }
  if (def.tier === 'keyed' && def.keyEnvVar) {
    return Boolean(getRuntimeEnv(def.keyEnvVar));
  }
  return true;
}

function parseHeaderNumber(headers: Headers | undefined, names: string[]): number | null {
  if (!headers) return null;
  for (const name of names) {
    const val = headers.get(name);
    if (val !== null && val.trim() !== '') {
      const n = Number(val);
      if (Number.isFinite(n)) return n;
    }
  }
  return null;
}

function parseResetHeader(headers: Headers | undefined): string | null {
  if (!headers) return null;
  const resetRaw =
    headers.get('x-ratelimit-reset') ??
    headers.get('ratelimit-reset') ??
    headers.get('x-rate-limit-reset');
  if (resetRaw) {
    const num = Number(resetRaw);
    if (Number.isFinite(num)) {
      // Epoch seconds vs delta seconds
      if (num > 1_000_000_000) {
        return new Date(num * 1000).toISOString();
      }
      if (num >= 0 && num < 86400 * 32) {
        return new Date(Date.now() + num * 1000).toISOString();
      }
    }
    const parsedDate = Date.parse(resetRaw);
    if (Number.isFinite(parsedDate)) {
      return new Date(parsedDate).toISOString();
    }
  }

  // ip-api.com X-Ttl is seconds until minute window resets
  const xTtl = headers.get('x-ttl');
  if (xTtl) {
    const secs = Number(xTtl);
    if (Number.isFinite(secs) && secs >= 0) {
      return new Date(Date.now() + secs * 1000).toISOString();
    }
  }

  const retryAfter = headers.get('retry-after');
  if (retryAfter) {
    const secs = Number(retryAfter);
    if (Number.isFinite(secs) && secs >= 0) {
      return new Date(Date.now() + secs * 1000).toISOString();
    }
  }

  return null;
}

export function recordProviderCall(params: {
  providerId: string;
  ok: boolean;
  status: number;
  latencyMs: number;
  headers?: Headers;
  errorMessage?: string | null;
  quotaOverride?: Partial<ProviderQuotaInfo>;
}): void {
  const entry = state.providers[params.providerId] ?? createEmptyProviderState();
  state.providers[params.providerId] = entry;

  const nowIso = new Date().toISOString();
  entry.totalCalls += 1;
  if (params.ok) {
    entry.successCalls += 1;
    entry.lastError = null;
  } else {
    entry.errorCalls += 1;
    if (params.errorMessage) {
      entry.lastError = redactSecrets(params.errorMessage).slice(0, 140);
    } else if (params.status === 429) {
      entry.lastError = 'Rate limit exceeded (HTTP 429)';
    } else if (params.status > 0) {
      entry.lastError = `HTTP ${params.status}`;
    } else {
      entry.lastError = 'Network timeout or unreachable';
    }
  }

  if (params.status === 429) {
    entry.rateLimitedCalls += 1;
  }

  if (Number.isFinite(params.latencyMs) && params.latencyMs >= 0) {
    entry.totalLatencyMs += params.latencyMs;
    entry.latencySamples += 1;
  }
  entry.lastStatus = params.status;
  entry.lastCalledAt = nowIso;

  // Extract live upstream rate-limit headers automatically
  const limit = parseHeaderNumber(params.headers, [
    'x-ratelimit-limit',
    'ratelimit-limit',
    'x-rate-limit-limit',
  ]);
  const remaining = parseHeaderNumber(params.headers, [
    'x-ratelimit-remaining',
    'ratelimit-remaining',
    'x-rate-limit-remaining',
    'x-rl',
  ]);
  const resetsAt = parseResetHeader(params.headers);

  if (limit !== null || remaining !== null) {
    const resolvedLimit =
      limit ?? (params.providerId === 'ipapi' ? 45 : entry.quota.limit);
    const resolvedUsed =
      resolvedLimit !== null && remaining !== null
        ? Math.max(0, resolvedLimit - remaining)
        : entry.quota.used;

    entry.quota = {
      ...entry.quota,
      limit: resolvedLimit,
      remaining: remaining ?? entry.quota.remaining,
      used: resolvedUsed,
      period:
        params.providerId === 'abuseipdb'
          ? 'Daily'
          : params.providerId === 'ipapi'
          ? 'Per minute'
          : entry.quota.period ?? 'Window',
      resetsAt: resetsAt ?? entry.quota.resetsAt,
      source: 'response_header',
      updatedAt: nowIso,
    };
  }

  if (params.quotaOverride) {
    entry.quota = {
      ...entry.quota,
      ...params.quotaOverride,
      updatedAt: nowIso,
    };
  }

  schedulePersist();
}

export function recordLookupEvent(params: {
  ip: string;
  cached: boolean;
  upstreamCalls: number;
  durationMs: number;
}): void {
  state.totalLookups += 1;
  if (params.cached) {
    state.cacheHits += 1;
  } else {
    state.liveLookups += 1;
  }

  state.recentLookups = [
    {
      ip: params.ip,
      cached: params.cached,
      upstreamCalls: params.upstreamCalls,
      durationMs: Math.round(params.durationMs),
      timestamp: new Date().toISOString(),
    },
    ...state.recentLookups,
  ].slice(0, 20);

  schedulePersist();
}

async function probeCriminalIpQuota(): Promise<void> {
  const apiKey = getRuntimeEnv('CRIMINALIP_API_KEY');
  if (!apiKey) return;
  try {
    const res = await fetch('https://api.criminalip.io/v1/user/me', {
      method: 'POST',
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      headers: {
        'User-Agent': USER_AGENT,
        'x-api-key': apiKey,
        Accept: 'application/json',
      },
    });
    if (!res.ok) return;
    const json = (await res.json()) as {
      status?: number;
      data?: Record<string, unknown>;
    };
    if (json.status === 200 && json.data && typeof json.data === 'object') {
      const d = json.data;
      const toNum = (v: unknown): number | null => {
        if (typeof v === 'number' && Number.isFinite(v)) return v;
        if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v))) {
          return Number(v);
        }
        return null;
      };
      const remaining =
        toNum(d.credit) ??
        toNum(d.remain_credit) ??
        toNum(d.api_credit) ??
        toNum(d.search_credit) ??
        null;
      const limit =
        toNum(d.max_credit) ??
        toNum(d.total_credit) ??
        toNum(d.credit_limit) ??
        null;
      const used =
        toNum(d.used_credit) ??
        (remaining !== null && limit !== null ? Math.max(0, limit - remaining) : null);
      const plan =
        (typeof d.plan_name === 'string' && d.plan_name) ||
        (typeof d.plan === 'string' && d.plan) ||
        (typeof d.account_type === 'string' && d.account_type) ||
        (typeof d.membership === 'string' && d.membership) ||
        null;

      const subNotes: string[] = [];
      const searchCredit = toNum(d.search_credit);
      const scanCredit = toNum(d.scan_credit);
      if (searchCredit !== null && searchCredit !== remaining) {
        subNotes.push(`Search credits: ${searchCredit.toLocaleString()}`);
      }
      if (scanCredit !== null) {
        subNotes.push(`Scan credits: ${scanCredit.toLocaleString()}`);
      }

      const entry = state.providers.criminalip ?? createEmptyProviderState();
      state.providers.criminalip = entry;
      const preserveExhausted = remaining === null && entry.quota.remaining === 0;
      entry.quota = {
        used: preserveExhausted ? entry.quota.used : used,
        remaining: preserveExhausted ? entry.quota.remaining : remaining,
        limit: preserveExhausted ? entry.quota.limit : limit,
        period: 'Credits',
        resetsAt: null,
        plan,
        note: preserveExhausted
          ? entry.quota.note
          : subNotes.length > 0
          ? subNotes.join(' · ')
          : remaining !== null
          ? `${remaining.toLocaleString()} credits remaining`
          : 'Connected via /v1/user/me',
        source: 'live_api',
        updatedAt: new Date().toISOString(),
      };
    }
  } catch {
    // Non-fatal probe error
  }
}

async function probeVirusTotalQuota(): Promise<void> {
  const apiKey = getRuntimeEnv('VIRUSTOTAL_API_KEY');
  if (!apiKey) return;
  try {
    const res = await fetch(
      `https://www.virustotal.com/api/v3/users/${encodeURIComponent(apiKey)}/overall_quotas`,
      {
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
        headers: {
          'User-Agent': USER_AGENT,
          'x-apikey': apiKey,
          Accept: 'application/json',
        },
      }
    );
    if (!res.ok) return;
    const json = (await res.json()) as {
      data?: {
        api_requests_daily?: { user?: { used?: number; allowed?: number } };
        api_requests_monthly?: { user?: { used?: number; allowed?: number } };
        api_requests_hourly?: { user?: { used?: number; allowed?: number } };
      };
    };
    const daily = json.data?.api_requests_daily?.user;
    const monthly = json.data?.api_requests_monthly?.user;
    const hourly = json.data?.api_requests_hourly?.user;

    if (daily && typeof daily.allowed === 'number') {
      const used = typeof daily.used === 'number' ? daily.used : 0;
      const remaining = Math.max(0, daily.allowed - used);
      const notes: string[] = [];
      if (hourly && typeof hourly.allowed === 'number') {
        notes.push(`Hourly: ${hourly.used ?? 0}/${hourly.allowed}`);
      }
      if (monthly && typeof monthly.allowed === 'number') {
        notes.push(`Monthly: ${(monthly.used ?? 0).toLocaleString()}/${monthly.allowed.toLocaleString()}`);
      }
      const entry = state.providers.virustotal ?? createEmptyProviderState();
      state.providers.virustotal = entry;
      entry.quota = {
        used,
        remaining,
        limit: daily.allowed,
        period: 'Daily',
        resetsAt: null,
        plan: daily.allowed <= 500 ? 'Public API' : 'Premium API',
        note: notes.length > 0 ? notes.join(' · ') : null,
        source: 'live_api',
        updatedAt: new Date().toISOString(),
      };
    }
  } catch {
    // Non-fatal probe error
  }
}

async function probeShodanQuota(): Promise<void> {
  const apiKey = getRuntimeEnv('SHODAN_API_KEY');
  if (!apiKey) return;
  try {
    const res = await fetch(
      `https://api.shodan.io/api-info?key=${encodeURIComponent(apiKey)}`,
      {
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
        headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
      }
    );
    if (!res.ok) return;
    const json = (await res.json()) as {
      query_credits?: number;
      scan_credits?: number;
      plan?: string;
      usage_limits?: { query_credits?: number };
    };
    const remaining = typeof json.query_credits === 'number' ? json.query_credits : null;
    const limit =
      typeof json.usage_limits?.query_credits === 'number'
        ? json.usage_limits.query_credits
        : null;
    const used =
      remaining !== null && limit !== null ? Math.max(0, limit - remaining) : null;
    const entry = state.providers.shodan_api ?? createEmptyProviderState();
    state.providers.shodan_api = entry;
    entry.quota = {
      used,
      remaining,
      limit,
      period: 'Query Credits',
      resetsAt: null,
      plan: json.plan ?? null,
      note:
        json.plan === 'oss' && remaining === 0
          ? 'OSS free tier (0 query credits; InternetDB handles port/CVE lookups)'
          : typeof json.scan_credits === 'number'
          ? `Scan credits: ${json.scan_credits.toLocaleString()}`
          : null,
      source: 'live_api',
      updatedAt: new Date().toISOString(),
    };
  } catch {
    // Non-fatal probe error
  }
}

async function probeCensysQuota(): Promise<void> {
  const id = getRuntimeEnv('CENSYS_API_ID');
  const secret = getRuntimeEnv('CENSYS_API_SECRET');
  if (!secret) return;

  if (secret.startsWith('censys_') || !id) {
    if (!secret.startsWith('censys_') && !id) return;
    const entry = state.providers.censys ?? createEmptyProviderState();
    state.providers.censys = entry;
    entry.quota = {
      ...createEmptyQuota(),
      period: 'Platform API v3',
      plan: 'Platform PAT',
      note: 'Connected via Censys Platform v3 Bearer PAT',
      source: 'live_api',
      updatedAt: new Date().toISOString(),
    };
    return;
  }

  try {
    const res = await fetch('https://search.censys.io/api/v1/account', {
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'application/json',
        Authorization: `Basic ${encodeBase64Utf8(`${id}:${secret}`)}`,
      },
    });
    if (!res.ok) return;
    const json = (await res.json()) as {
      quota?: { used?: number; allowance?: number; resets_at?: string };
    };
    if (json.quota && typeof json.quota.allowance === 'number') {
      const used = typeof json.quota.used === 'number' ? json.quota.used : 0;
      const limit = json.quota.allowance;
      const remaining = Math.max(0, limit - used);
      const entry = state.providers.censys ?? createEmptyProviderState();
      state.providers.censys = entry;
      entry.quota = {
        used,
        remaining,
        limit,
        period: 'Monthly',
        resetsAt: json.quota.resets_at ?? null,
        plan: 'Legacy v2',
        note: null,
        source: 'live_api',
        updatedAt: new Date().toISOString(),
      };
    }
  } catch {
    // Non-fatal probe error
  }
}

let lastProbeRunAt = 0;
let probeInFlight: Promise<void> | null = null;

export async function probeLiveProviderQuotas(): Promise<void> {
  const now = Date.now();
  if (now - lastProbeRunAt < PROBE_COOLDOWN_MS && state.probedAt) {
    return;
  }
  if (probeInFlight) {
    return probeInFlight;
  }

  probeInFlight = (async () => {
    try {
      await Promise.allSettled([
        probeCriminalIpQuota(),
        probeVirusTotalQuota(),
        probeShodanQuota(),
        probeCensysQuota(),
      ]);
      lastProbeRunAt = Date.now();
      state.probedAt = new Date().toISOString();
      schedulePersist();
    } finally {
      probeInFlight = null;
    }
  })();

  return probeInFlight;
}

export async function resetUsageCounters(): Promise<void> {
  await ensureDiskStateLoaded();
  providerCooldowns.clear();
  const next = createInitialState();
  // Preserve already-known upstream quota snapshots while resetting local call counters
  for (const def of PROVIDER_CATALOG) {
    const existing = state.providers[def.id];
    if (existing && existing.quota.source !== 'tracked') {
      next.providers[def.id].quota = { ...existing.quota };
    }
  }
  next.probedAt = state.probedAt;
  state = next;
  schedulePersist();
}

export async function getApiUsageSnapshot(
  activeCacheEntries: number,
  includeCustomAdminProviders = false
): Promise<ApiUsageSnapshot> {
  await ensureDiskStateLoaded();

  const providers: ProviderUsageEntry[] = PROVIDER_CATALOG.map((def) => {
    const stored = state.providers[def.id] ?? createEmptyProviderState();
    const configured = isProviderConfigured(def);
    const avgLatencyMs =
      stored.latencySamples > 0
        ? Math.round(stored.totalLatencyMs / stored.latencySamples)
        : null;

    return {
      id: def.id,
      name: def.name,
      category: def.category,
      tier: def.tier,
      configured,
      keyEnvVar: def.keyEnvVar,
      dashboardUrl: def.dashboardUrl,
      totalCalls: stored.totalCalls,
      successCalls: stored.successCalls,
      errorCalls: stored.errorCalls,
      rateLimitedCalls: stored.rateLimitedCalls,
      avgLatencyMs,
      lastStatus: stored.lastStatus,
      lastCalledAt: stored.lastCalledAt,
      lastError: stored.lastError,
      quota: {
        ...stored.quota,
        note: stored.quota.note ?? def.defaultNote,
      },
    };
  });

  if (includeCustomAdminProviders) {
    for (const cp of getCustomProvidersForUsageSnapshot()) {
      let safeOriginUrl = 'https://custom-endpoint';
      try {
        safeOriginUrl = new URL(cp.urlTemplate.replace(/\{ip\}/gi, '1.1.1.1')).origin;
      } catch {
        safeOriginUrl = 'https://custom-endpoint';
      }
      providers.push({
        id: cp.id,
        name: cp.name,
        category: 'threat_intel',
        tier: 'keyed',
        configured: cp.configured,
        keyEnvVar: 'CUSTOM_SECRET',
        dashboardUrl: safeOriginUrl,
        totalCalls: cp.totalCalls,
        successCalls: cp.successCalls,
        errorCalls: cp.errorCalls,
        rateLimitedCalls: 0,
        avgLatencyMs: cp.avgLatencyMs,
        lastStatus: cp.lastStatus,
        lastCalledAt: cp.lastCalledAt,
        lastError: cp.lastError,
        quota: {
          used: cp.totalCalls,
          remaining: null,
          limit: null,
          period: 'Custom Endpoint',
          resetsAt: null,
          plan: 'Admin Defined',
          note: cp.configured
            ? 'Custom Threat Intel API configured in Admin Console'
            : 'Auth secret required in Admin Console',
          source: 'tracked',
          updatedAt: cp.lastCalledAt,
        },
      });
    }
  }

  const keyedProviders = providers.filter((p) => p.tier === 'keyed');
  const configuredKeyedCount = keyedProviders.filter((p) => p.configured).length;
  const totalOutboundCalls = providers.reduce((acc, p) => acc + p.totalCalls, 0);
  const totalSuccessCalls = providers.reduce((acc, p) => acc + p.successCalls, 0);
  const totalErrorCalls = providers.reduce((acc, p) => acc + p.errorCalls, 0);
  const totalRateLimitedCalls = providers.reduce((acc, p) => acc + p.rateLimitedCalls, 0);

  // Average upstream calls per live lookup (default ~12 when no live lookups yet)
  const avgCallsPerLiveLookup =
    state.liveLookups > 0
      ? Math.max(1, Math.round(totalOutboundCalls / state.liveLookups))
      : configuredKeyedCount + 8;

  return {
    generatedAt: new Date().toISOString(),
    trackingStartedAt: state.trackingStartedAt,
    probedAt: state.probedAt,
    summary: {
      totalLookups: state.totalLookups,
      liveLookups: state.liveLookups,
      cacheHits: state.cacheHits,
      estimatedCallsSaved: state.cacheHits * avgCallsPerLiveLookup,
      activeCacheEntries,
      totalOutboundCalls,
      totalSuccessCalls,
      totalErrorCalls,
      totalRateLimitedCalls,
      configuredKeyedCount,
      totalKeyedCount: keyedProviders.length,
    },
    providers,
    recentLookups: state.recentLookups,
  };
}
