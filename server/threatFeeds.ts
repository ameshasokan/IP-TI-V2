import { recordProviderCall } from './apiUsage.ts';

const FEED_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours
const FETCH_TIMEOUT_MS = 5200;
const USER_AGENT = 'MY-TI-Workbench/1.0';
const IPV4_REGEX =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

interface FeodoEntry {
  ip_address: string;
  port?: number;
  status?: string;
  malware?: string;
  first_seen?: string;
  last_online?: string;
}

interface FeedCacheState {
  loadedAt: number;
  cinsBadGuys: Set<string>;
  feodoMap: Map<string, FeodoEntry>;
}

let feedCache: FeedCacheState | null = null;
let inflightLoad: Promise<FeedCacheState> | null = null;

function parseCinsList(text: string): Set<string> {
  const set = new Set<string>();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line && IPV4_REGEX.test(line)) {
      set.add(line);
    }
  }
  return set;
}

interface FeedFetchResult {
  text: string | null;
  ok: boolean;
  status: number;
  latencyMs: number;
  errorMessage: string | null;
}

async function fetchFeedText(url: string): Promise<FeedFetchResult> {
  const startedAt = Date.now();
  try {
    const res = await fetch(url, {
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      headers: { 'User-Agent': USER_AGENT },
    });
    const latencyMs = Date.now() - startedAt;
    if (!res.ok) {
      return {
        text: null,
        ok: false,
        status: res.status,
        latencyMs,
        errorMessage: `HTTP ${res.status}`,
      };
    }
    return {
      text: await res.text(),
      ok: true,
      status: res.status,
      latencyMs,
      errorMessage: null,
    };
  } catch {
    return {
      text: null,
      ok: false,
      status: 0,
      latencyMs: Date.now() - startedAt,
      errorMessage: 'Feed fetch timed out or unreachable',
    };
  }
}

async function loadFeeds(): Promise<FeedCacheState> {
  const [cinsRes, feodoRes] = await Promise.all([
    fetchFeedText('https://cinsscore.com/list/ci-badguys.txt'),
    fetchFeedText('https://feodotracker.abuse.ch/downloads/ipblocklist.json'),
  ]);

  const cinsBadGuys = cinsRes.text ? parseCinsList(cinsRes.text) : feedCache?.cinsBadGuys ?? new Set();
  const feodoMap = new Map<string, FeodoEntry>();

  if (feodoRes.text) {
    try {
      const parsed = JSON.parse(feodoRes.text);
      if (Array.isArray(parsed)) {
        for (const item of parsed as FeodoEntry[]) {
          if (item && typeof item.ip_address === 'string') {
            feodoMap.set(item.ip_address, item);
          }
        }
      }
    } catch {
      // Ignore malformed JSON
    }
  } else if (feedCache) {
    for (const [k, v] of feedCache.feodoMap) feodoMap.set(k, v);
  }

  recordProviderCall({
    providerId: 'cins_army',
    ok: cinsRes.ok,
    status: cinsRes.status,
    latencyMs: cinsRes.latencyMs,
    errorMessage: cinsRes.errorMessage,
    quotaOverride:
      cinsBadGuys.size > 0
        ? { note: `${cinsBadGuys.size.toLocaleString()} malicious IPs loaded (6h cache)` }
        : undefined,
  });

  recordProviderCall({
    providerId: 'feodo_tracker',
    ok: feodoRes.ok,
    status: feodoRes.status,
    latencyMs: feodoRes.latencyMs,
    errorMessage: feodoRes.errorMessage,
    quotaOverride:
      feodoMap.size > 0
        ? { note: `${feodoMap.size.toLocaleString()} botnet C2 IPs loaded (6h cache)` }
        : undefined,
  });

  feedCache = {
    loadedAt: Date.now(),
    cinsBadGuys,
    feodoMap,
  };
  return feedCache;
}

export async function getThreatFeeds(): Promise<{ feeds: FeedCacheState; fetchedCount: number }> {
  if (feedCache && Date.now() - feedCache.loadedAt < FEED_TTL_MS) {
    return { feeds: feedCache, fetchedCount: 0 };
  }
  const shouldCount = !inflightLoad;
  if (!inflightLoad) {
    inflightLoad = loadFeeds().finally(() => {
      inflightLoad = null;
    });
  }
  const feeds = await inflightLoad;
  return { feeds, fetchedCount: shouldCount ? 2 : 0 };
}

export async function checkLocalThreatFeeds(ip: string, ipVersion: 4 | 6): Promise<{
  cinsArmy: { listed: boolean; feedLoaded: boolean };
  feodoTracker: { listed: boolean; malware: string | null; status: string | null; feedLoaded: boolean };
  feedsFetchedCount: number;
}> {
  const { feeds, fetchedCount } = await getThreatFeeds();
  if (ipVersion !== 4) {
    return {
      cinsArmy: { listed: false, feedLoaded: feeds.cinsBadGuys.size > 0 },
      feodoTracker: { listed: false, malware: null, status: null, feedLoaded: feeds.feodoMap.size > 0 },
      feedsFetchedCount: fetchedCount,
    };
  }

  const feodoHit = feeds.feodoMap.get(ip) ?? null;

  return {
    cinsArmy: {
      listed: feeds.cinsBadGuys.has(ip),
      feedLoaded: feeds.cinsBadGuys.size > 0,
    },
    feodoTracker: {
      listed: feodoHit !== null,
      malware: feodoHit?.malware ?? null,
      status: feodoHit?.status ?? null,
      feedLoaded: feeds.feodoMap.size > 0,
    },
    feedsFetchedCount: fetchedCount,
  };
}
