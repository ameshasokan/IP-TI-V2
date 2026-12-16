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
  browserSupported: boolean;
}

const CLIENT_PROVIDER_CATALOG: ClientProviderDef[] = [
  {
    id: 'abuseipdb',
    name: 'AbuseIPDB',
    category: 'threat_intel',
    tier: 'keyed',
    keyEnvVar: 'ABUSEIPDB_API_KEY',
    dashboardUrl: 'https://www.abuseipdb.com/account/api',
    defaultNote: 'Requires backend API server (reads X-RateLimit headers; 1,000/day)',
    browserSupported: false,
  },
  {
    id: 'virustotal',
    name: 'VirusTotal',
    category: 'threat_intel',
    tier: 'keyed',
    keyEnvVar: 'VIRUSTOTAL_API_KEY',
    dashboardUrl: 'https://www.virustotal.com/gui/my-apikey',
    defaultNote: 'Requires backend API server (500 req/day public API key)',
    browserSupported: false,
  },
  {
    id: 'criminalip',
    name: 'Criminal IP',
    category: 'threat_intel',
    tier: 'keyed',
    keyEnvVar: 'CRIMINALIP_API_KEY',
    dashboardUrl: 'https://www.criminalip.io/mypage/information',
    defaultNote: 'Requires backend API server (/v1/user/me credits)',
    browserSupported: false,
  },
  {
    id: 'ipqs',
    name: 'IPQualityScore',
    category: 'threat_intel',
    tier: 'keyed',
    keyEnvVar: 'IPQS_API_KEY',
    dashboardUrl: 'https://www.ipqualityscore.com/user/settings',
    defaultNote: 'Requires backend API server (proxy/fraud scoring)',
    browserSupported: false,
  },
  {
    id: 'shodan_api',
    name: 'Shodan API',
    category: 'threat_intel',
    tier: 'keyed',
    keyEnvVar: 'SHODAN_API_KEY',
    dashboardUrl: 'https://account.shodan.io/',
    defaultNote: 'Requires backend API server (/api-info query credits)',
    browserSupported: false,
  },
  {
    id: 'censys',
    name: 'Censys',
    category: 'threat_intel',
    tier: 'keyed',
    keyEnvVar: 'CENSYS_API_SECRET',
    dashboardUrl: 'https://accounts.censys.io/settings/api',
    defaultNote: 'Requires backend API server (Platform v3 PAT / host telemetry)',
    browserSupported: false,
  },
  {
    id: 'greynoise',
    name: 'GreyNoise Community',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: 'GREYNOISE_API_KEY',
    dashboardUrl: 'https://viz.greynoise.io/account/api-key',
    defaultNote: 'Requires backend server (Community API; direct Visualizer link in reports)',
    browserSupported: false,
  },
  {
    id: 'pulsedive',
    name: 'Pulsedive',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://pulsedive.com/account/',
    defaultNote: 'Requires backend server (CORS-protected public API)',
    browserSupported: false,
  },
  {
    id: 'otx',
    name: 'AlienVault OTX',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: 'OTX_API_KEY',
    dashboardUrl: 'https://otx.alienvault.com/api',
    defaultNote: 'Free public API for threat pulses & validations',
    browserSupported: true,
  },
  {
    id: 'shodan_idb',
    name: 'Shodan InternetDB',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://internetdb.shodan.io/',
    defaultNote: 'Free unauthenticated open ports, CPE & CVE lookups',
    browserSupported: true,
  },
  {
    id: 'cins_army',
    name: 'CINS Score (CI Army)',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://cinsscore.com/',
    defaultNote: 'Synced by backend server every 6 hours (ci-badguys.txt)',
    browserSupported: false,
  },
  {
    id: 'feodo_tracker',
    name: 'Feodo Tracker (abuse.ch)',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://feodotracker.abuse.ch/',
    defaultNote: 'Synced by backend server every 6 hours (botnet C2 list)',
    browserSupported: false,
  },
  {
    id: 'dnsbl',
    name: 'DNSBL Blocklist Audit',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://www.spamcop.net/',
    defaultNote: 'Queries 6 real-time DNS blocklists via DNS over HTTPS',
    browserSupported: true,
  },
  {
    id: 'talos',
    name: 'Cisco Talos Intelligence',
    category: 'threat_intel',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://www.talosintelligence.com/reputation_center',
    defaultNote: 'Direct reputation center portal link per IP (no public REST API)',
    browserSupported: true,
  },
  {
    id: 'ipinfo',
    name: 'IPinfo',
    category: 'geo_privacy',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://ipinfo.io/account/home',
    defaultNote: 'Free geolocation & ASN API (50,000/mo)',
    browserSupported: true,
  },
  {
    id: 'ipapi_is',
    name: 'ipapi.is',
    category: 'geo_privacy',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://ipapi.is/',
    defaultNote: 'Browser geolocation & company metadata API',
    browserSupported: true,
  },
  {
    id: 'proxycheck',
    name: 'proxycheck.io',
    category: 'geo_privacy',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://proxycheck.io/dashboard/',
    defaultNote: 'Requires backend server (VPN/Proxy & risk scoring)',
    browserSupported: false,
  },
  {
    id: 'ipapi',
    name: 'ip-api.com',
    category: 'geo_privacy',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://ip-api.com/docs',
    defaultNote: 'Requires backend server (HTTP-only free tier)',
    browserSupported: false,
  },
  {
    id: 'ipwhois',
    name: 'ipwho.is',
    category: 'geo_privacy',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://ipwhois.io/',
    defaultNote: 'Free geolocation & timezone API (10,000/mo)',
    browserSupported: true,
  },
  {
    id: 'ipify',
    name: 'ipify',
    category: 'geo_privacy',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://www.ipify.org/',
    defaultNote: 'Direct browser public IP detection service',
    browserSupported: true,
  },
  {
    id: 'ripestat',
    name: 'RIPEstat',
    category: 'network',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://stat.ripe.net/',
    defaultNote: 'Free BGP prefix & abuse contact lookup',
    browserSupported: true,
  },
  {
    id: 'rdap',
    name: 'ARIN RDAP',
    category: 'network',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://www.arin.net/resources/registry/whois/rdap/',
    defaultNote: 'Free public WHOIS / RDAP registration registry',
    browserSupported: true,
  },
  {
    id: 'whois_com',
    name: 'Whois.com',
    category: 'network',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://www.whois.com/whois/',
    defaultNote: 'Public IP & domain WHOIS registry records',
    browserSupported: true,
  },
  {
    id: 'doh_dns',
    name: 'Google DoH & PTR',
    category: 'network',
    tier: 'public',
    keyEnvVar: null,
    dashboardUrl: 'https://dns.google/',
    defaultNote: 'DNS over HTTPS for hostname resolution & reverse PTR lookup',
    browserSupported: true,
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
      configured: def.browserSupported,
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
        plan: def.browserSupported ? 'Browser Direct' : 'Backend Only',
        note: def.defaultNote,
        source: 'tracked',
        updatedAt: stored.lastCalledAt,
      },
    };
  });

  const totalKeyedCount = providers.filter((p) => p.tier === 'keyed').length;
  const totalOutboundCalls = providers.reduce((sum, p) => sum + p.totalCalls, 0);
  const totalSuccessCalls = providers.reduce((sum, p) => sum + p.successCalls, 0);
  const totalErrorCalls = providers.reduce((sum, p) => sum + p.errorCalls, 0);
  const totalRateLimitedCalls = providers.reduce((sum, p) => sum + p.rateLimitedCalls, 0);

  const avgCallsPerLiveLookup =
    clientState.liveLookups > 0
      ? Math.max(1, Math.round(totalOutboundCalls / clientState.liveLookups))
      : 8;

  return {
    generatedAt: new Date().toISOString(),
    trackingStartedAt: clientState.trackingStartedAt,
    probedAt: null,
    summary: {
      totalLookups: clientState.totalLookups,
      liveLookups: clientState.liveLookups,
      cacheHits: clientState.cacheHits,
      estimatedCallsSaved: clientState.cacheHits * avgCallsPerLiveLookup,
      activeCacheEntries: 0,
      totalOutboundCalls,
      totalSuccessCalls,
      totalErrorCalls,
      totalRateLimitedCalls,
      configuredKeyedCount: 0,
      totalKeyedCount,
    },
    providers,
    recentLookups: clientState.recentLookups,
  };
}
