import type {
  ApiUsageSnapshot,
  LookupUsageEvent,
  ProviderUsageEntry,
} from '../types/threatIntel';

const STORAGE_KEY = 'myti_client_usage_v1';

interface ClientProviderDef {
  id: string;
  name: string;
  category: 'threat_intel' | 'geo_privacy' | 'network';
  tier: 'keyed' | 'public';
  keyEnvVar: string | null;
  dashboardUrl: string;
  defaultNote: string;
}

const CLIENT_PROVIDER_CATALOG: ClientProviderDef[] = [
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
    id: 'ipapi_is',
    name: 'ipapi.is',
    category: 'geo_privacy',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://ipapi.is/',
    defaultNote: 'Browser geolocation & company metadata API',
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
    id: 'shodan_idb',
    name: 'Shodan InternetDB',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://internetdb.shodan.io/',
    defaultNote: 'Free unauthenticated open ports, CPE & CVE lookups',
  },
  {
    id: 'otx',
    name: 'AlienVault OTX',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: 'OTX_API_KEY',
    dashboardUrl: 'https://otx.alienvault.com/api',
    defaultNote: 'Free public API for threat pulses & validations',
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
    id: 'doh_dns',
    name: 'Google DoH & DNSBL',
    category: 'network',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://dns.google/',
    defaultNote: 'DNS over HTTPS for hostname resolution, PTR & DNSBL audit',
  },
  {
    id: 'ipify',
    name: 'ipify',
    category: 'geo_privacy',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://www.ipify.org/',
    defaultNote: 'Direct browser public IP detection service',
  },
];

interface StoredClientProvider {
  totalCalls: number;
  successCalls: number;
  errorCalls: number;
  rateLimitedCalls: number;
  totalLatencyMs: number;
  latencySamples: number;
  lastStatus: number | null;
  lastCalledAt: string | null;
  lastError: string | null;
}

interface StoredClientUsageState {
  trackingStartedAt: string;
  totalLookups: number;
  liveLookups: number;
  cacheHits: number;
  providers: Record<string, StoredClientProvider>;
  recentLookups: LookupUsageEvent[];
}

function createEmptyProvider(): StoredClientProvider {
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
  };
}

function createEmptyState(): StoredClientUsageState {
  const providers: Record<string, StoredClientProvider> = {};
  for (const def of CLIENT_PROVIDER_CATALOG) {
    providers[def.id] = createEmptyProvider();
  }
  return {
    trackingStartedAt: new Date().toISOString(),
    totalLookups: 0,
    liveLookups: 0,
    cacheHits: 0,
    providers,
    recentLookups: [],
  };
}

function loadState(): StoredClientUsageState {
  const base = createEmptyState();
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return base;
    const parsed = JSON.parse(raw) as Partial<StoredClientUsageState>;
    if (!parsed || typeof parsed !== 'object') return base;
    if (typeof parsed.trackingStartedAt === 'string') {
      base.trackingStartedAt = parsed.trackingStartedAt;
    }
    if (typeof parsed.totalLookups === 'number') base.totalLookups = parsed.totalLookups;
    if (typeof parsed.liveLookups === 'number') base.liveLookups = parsed.liveLookups;
    if (typeof parsed.cacheHits === 'number') base.cacheHits = parsed.cacheHits;
    if (Array.isArray(parsed.recentLookups)) {
      base.recentLookups = parsed.recentLookups.slice(0, 20);
    }
    if (parsed.providers && typeof parsed.providers === 'object') {
      for (const def of CLIENT_PROVIDER_CATALOG) {
        const saved = parsed.providers[def.id];
        if (saved && typeof saved === 'object') {
          base.providers[def.id] = { ...createEmptyProvider(), ...saved };
        }
      }
    }
  } catch {
    // Ignore storage read issues
  }
  return base;
}

let clientState: StoredClientUsageState = loadState();

function persistState(): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(clientState));
  } catch {
    // Ignore storage quota issues
  }
}

export function recordClientProviderCall(params: {
  providerId: string;
  ok: boolean;
  status: number;
  latencyMs: number;
}): void {
  const entry = clientState.providers[params.providerId] ?? createEmptyProvider();
  clientState.providers[params.providerId] = entry;

  entry.totalCalls += 1;
  if (params.ok) {
    entry.successCalls += 1;
    entry.lastError = null;
  } else {
    entry.errorCalls += 1;
    entry.lastError =
      params.status === 429
        ? 'Rate limit exceeded (HTTP 429)'
        : params.status > 0
        ? `HTTP ${params.status}`
        : 'Network error or timeout';
  }
  if (params.status === 429) entry.rateLimitedCalls += 1;
  if (Number.isFinite(params.latencyMs) && params.latencyMs >= 0) {
    entry.totalLatencyMs += params.latencyMs;
    entry.latencySamples += 1;
  }
  entry.lastStatus = params.status;
  entry.lastCalledAt = new Date().toISOString();
  persistState();
}

export function recordClientLookupEvent(params: {
  ip: string;
  cached: boolean;
  upstreamCalls: number;
  durationMs: number;
}): void {
  clientState.totalLookups += 1;
  if (params.cached) {
    clientState.cacheHits += 1;
  } else {
    clientState.liveLookups += 1;
  }
  clientState.recentLookups = [
    {
      ip: params.ip,
      cached: params.cached,
      upstreamCalls: params.upstreamCalls,
      durationMs: Math.round(params.durationMs),
      timestamp: new Date().toISOString(),
    },
    ...clientState.recentLookups,
  ].slice(0, 20);
  persistState();
}

export function resetClientUsageCounters(): ApiUsageSnapshot {
  clientState = createEmptyState();
  persistState();
  return getClientUsageSnapshot();
}

export function getClientUsageSnapshot(): ApiUsageSnapshot {
  const providers: ProviderUsageEntry[] = CLIENT_PROVIDER_CATALOG.map((def) => {
    const stored = clientState.providers[def.id] ?? createEmptyProvider();
    const avgLatencyMs =
      stored.latencySamples > 0
        ? Math.round(stored.totalLatencyMs / stored.latencySamples)
        : null;

    return {
      id: def.id,
      name: def.name,
      category: def.category,
      tier: def.tier,
      configured: true,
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
        used: null,
        remaining: null,
        limit: null,
        period: null,
        resetsAt: null,
        plan: 'Browser Direct',
        note: def.defaultNote,
        source: 'tracked',
        updatedAt: stored.lastCalledAt,
      },
    };
  });

  const totalOutboundCalls = providers.reduce((sum, p) => sum + p.totalCalls, 0);
  const totalSuccessCalls = providers.reduce((sum, p) => sum + p.successCalls, 0);
  const totalErrorCalls = providers.reduce((sum, p) => sum + p.errorCalls, 0);
  const totalRateLimitedCalls = providers.reduce((sum, p) => sum + p.rateLimitedCalls, 0);

  return {
    generatedAt: new Date().toISOString(),
    trackingStartedAt: clientState.trackingStartedAt,
    probedAt: null,
    summary: {
      totalLookups: clientState.totalLookups,
      liveLookups: clientState.liveLookups,
      cacheHits: clientState.cacheHits,
      estimatedCallsSaved: 0,
      activeCacheEntries: 0,
      totalOutboundCalls,
      totalSuccessCalls,
      totalErrorCalls,
      totalRateLimitedCalls,
      configuredKeyedCount: 0,
      totalKeyedCount: 6,
    },
    providers,
    recentLookups: clientState.recentLookups,
  };
}
