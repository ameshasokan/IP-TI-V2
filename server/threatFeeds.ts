import net from 'node:net';

const FEED_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours
const FETCH_TIMEOUT_MS = 8000;
const USER_AGENT = 'MY-TI-Workbench/1.0';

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
    if (line && net.isIPv4(line)) {
      set.add(line);
    }
  }
  return set;
}

async function fetchText(url: string): Promise<string | null> {
  try {
    const res = await fetch(url, {
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      headers: { 'User-Agent': USER_AGENT },
    });
    if (!res.ok) return null;
    return await res.text();
  } catch {
    return null;
  }
}

async function loadFeeds(): Promise<FeedCacheState> {
  const [cinsTxt, feodoTxt] = await Promise.all([
    fetchText('https://cinsscore.com/list/ci-badguys.txt'),
    fetchText('https://feodotracker.abuse.ch/downloads/ipblocklist.json'),
  ]);

  const cinsBadGuys = cinsTxt ? parseCinsList(cinsTxt) : feedCache?.cinsBadGuys ?? new Set();
  const feodoMap = new Map<string, FeodoEntry>();

  if (feodoTxt) {
    try {
      const parsed = JSON.parse(feodoTxt);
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

  feedCache = {
    loadedAt: Date.now(),
    cinsBadGuys,
    feodoMap,
  };
  return feedCache;
}

export async function getThreatFeeds(): Promise<FeedCacheState> {
  if (feedCache && Date.now() - feedCache.loadedAt < FEED_TTL_MS) {
    return feedCache;
  }
  if (!inflightLoad) {
    inflightLoad = loadFeeds().finally(() => {
      inflightLoad = null;
    });
  }
  return inflightLoad;
}

export async function checkLocalThreatFeeds(ip: string, ipVersion: 4 | 6): Promise<{
  cinsArmy: { listed: boolean; feedLoaded: boolean };
  feodoTracker: { listed: boolean; malware: string | null; status: string | null; feedLoaded: boolean };
}> {
  const feeds = await getThreatFeeds();
  if (ipVersion !== 4) {
    return {
      cinsArmy: { listed: false, feedLoaded: feeds.cinsBadGuys.size > 0 },
      feodoTracker: { listed: false, malware: null, status: null, feedLoaded: feeds.feodoMap.size > 0 },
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
  };
}
