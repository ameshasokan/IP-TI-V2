import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  KeyRound,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
} from 'lucide-react';
import type { ApiUsageSnapshot, ProviderUsageEntry } from '../types/threatIntel';
import {
  getClientUsageSnapshot,
  resetClientUsageCounters,
} from '../services/clientUsageTracker';
import { formatDateTimeUtc, isSafeExternalUrl } from '../utils/formatters';
import { getAuthBearerHeaders } from '../services/adminApi';

interface ApiUsagePanelProps {
  onInspectIp: (ip: string) => void;
}

type ProviderFilter = 'all' | 'threat_intel' | 'active' | 'keyed';

function formatCategoryLabel(category: ProviderUsageEntry['category']): string {
  switch (category) {
    case 'threat_intel':
      return 'Threat Intel';
    case 'geo_privacy':
      return 'Geo & Privacy';
    case 'network':
      return 'Network & WHOIS';
  }
}

function getAccessLabel(entry: ProviderUsageEntry, clientFallbackMode: boolean): string {
  if (entry.tier === 'keyed') {
    if (entry.configured) return 'API Key Active';
    return clientFallbackMode ? 'Server Key Only' : 'Not Configured';
  }
  if (entry.id === 'talos') return 'Portal Lookup';
  if (clientFallbackMode && !entry.configured) return 'Server Feed Only';
  return 'Public API';
}

function formatRelativeReset(iso: string | null): string {
  if (!iso) return '—';
  const target = Date.parse(iso);
  if (!Number.isFinite(target)) return '—';
  const diffSec = Math.round((target - Date.now()) / 1000);
  if (diffSec <= 0) return 'Resetting now';
  if (diffSec < 90) return `in ${diffSec}s`;
  const diffMin = Math.round(diffSec / 60);
  if (diffMin < 90) return `in ${diffMin}m`;
  const diffHours = Math.round(diffMin / 60);
  if (diffHours < 48) return `in ${diffHours}h`;
  return formatDateTimeUtc(iso);
}

function getQuotaUsagePercent(entry: ProviderUsageEntry): number | null {
  const { used, remaining, limit } = entry.quota;
  if (limit === null || limit <= 0) return null;
  if (used !== null) return Math.min(100, Math.max(0, Math.round((used / limit) * 100)));
  if (remaining !== null) {
    return Math.min(100, Math.max(0, Math.round(((limit - remaining) / limit) * 100)));
  }
  return null;
}

export function ApiUsagePanel({ onInspectIp }: ApiUsagePanelProps) {
  const [snapshot, setSnapshot] = useState<ApiUsageSnapshot | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [probing, setProbing] = useState<boolean>(false);
  const [resetting, setResetting] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<ProviderFilter>('all');

  const [clientFallbackMode, setClientFallbackMode] = useState<boolean>(false);

  const fetchUsage = useCallback(async (probe = false, signal?: AbortSignal) => {
    setError(null);
    if (probe) {
      setProbing(true);
    } else {
      setLoading(true);
    }

    const requestEndpoint = async (
      endpoint: string
    ): Promise<{
      snapshot?: ApiUsageSnapshot;
      apiError?: string;
      transient?: boolean;
      nonJson?: boolean;
    }> => {
      try {
        const authHeaders = await getAuthBearerHeaders();
        const res = await fetch(endpoint, {
          headers: { Accept: 'application/json', ...authHeaders },
          cache: 'no-store',
          signal,
        });
        const contentType = res.headers.get('content-type') ?? '';
        if (!contentType.includes('application/json')) {
          return {
            transient: res.status === 502 || res.status === 503 || res.status === 504,
            nonJson: true,
          };
        }
        const payload = (await res.json()) as ApiUsageSnapshot & { error?: string };
        if (!res.ok) {
          return {
            apiError: payload?.error || `HTTP ${res.status}`,
            transient: res.status === 429 || res.status >= 500,
          };
        }
        return { snapshot: payload };
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          throw err;
        }
        return { transient: true, nonJson: true };
      }
    };

    const sleep = (ms: number) =>
      new Promise<void>((resolve) => {
        window.setTimeout(resolve, ms);
      });

    try {
      // Phase 1: Always confirm server snapshot fast via /api/usage (with cold-start backoff retries)
      let baseAttempt = await requestEndpoint('/api/usage');
      const retryDelays = [700, 1400, 2200];
      for (const delay of retryDelays) {
        if (baseAttempt.snapshot || !baseAttempt.transient || signal?.aborted) break;
        await sleep(delay);
        if (signal?.aborted) return;
        baseAttempt = await requestEndpoint('/api/usage');
      }

      if (baseAttempt.snapshot) {
        setClientFallbackMode(false);
        setSnapshot(baseAttempt.snapshot);
        setLoading(false);

        // Phase 2: Run live upstream quota probe without risking fallback to client-only mode
        if (probe && !signal?.aborted) {
          const probeAttempt = await requestEndpoint('/api/usage?probe=1');
          if (probeAttempt.snapshot && !signal?.aborted) {
            setSnapshot(probeAttempt.snapshot);
          }
        }
        return;
      }

      if (baseAttempt.apiError) {
        throw new Error(baseAttempt.apiError);
      }

      if (baseAttempt.nonJson) {
        setClientFallbackMode(true);
        setSnapshot(getClientUsageSnapshot());
        return;
      }

      throw new Error('Unable to load API usage metrics from server.');
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      setClientFallbackMode(true);
      setSnapshot(getClientUsageSnapshot());
      setError(err instanceof Error ? err.message : 'Failed to load API usage.');
    } finally {
      if (!signal?.aborted) {
        setLoading(false);
        setProbing(false);
      }
    }
  }, []);

  // Load cached server snapshot immediately, then probe live upstream quotas
  useEffect(() => {
    const controller = new AbortController();
    void fetchUsage(true, controller.signal);
    return () => controller.abort();
  }, [fetchUsage]);

  const handleReset = async () => {
    setResetting(true);
    setError(null);
    if (clientFallbackMode) {
      setSnapshot(resetClientUsageCounters());
      setResetting(false);
      return;
    }
    try {
      const res = await fetch('/api/usage/reset', {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'X-Requested-With': 'MY-TI-Client',
        },
      });
      const contentType = res.headers.get('content-type') ?? '';
      if (!contentType.includes('application/json')) {
        setClientFallbackMode(true);
        setSnapshot(resetClientUsageCounters());
        return;
      }
      const data = (await res.json()) as ApiUsageSnapshot & { error?: string };
      if (!res.ok) throw new Error(data?.error || 'Unable to reset API usage counters.');
      setSnapshot(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reset counters.');
    } finally {
      setResetting(false);
    }
  };

  const filteredProviders = useMemo(() => {
    if (!snapshot) return [];
    if (filter === 'threat_intel') {
      return snapshot.providers.filter((p) => p.category === 'threat_intel');
    }
    if (filter === 'keyed') {
      return snapshot.providers.filter((p) => p.tier === 'keyed');
    }
    if (filter === 'active') {
      return snapshot.providers.filter((p) => p.configured || p.totalCalls > 0);
    }
    return snapshot.providers;
  }, [snapshot, filter]);

  const threatIntelCount = useMemo(
    () => (snapshot ? snapshot.providers.filter((p) => p.category === 'threat_intel').length : 0),
    [snapshot]
  );

  const activeCount = useMemo(
    () => (snapshot ? snapshot.providers.filter((p) => p.configured || p.totalCalls > 0).length : 0),
    [snapshot]
  );

  const keyedCount = useMemo(
    () => (snapshot ? snapshot.providers.filter((p) => p.tier === 'keyed').length : 0),
    [snapshot]
  );

  const successRate =
    snapshot && snapshot.summary.totalOutboundCalls > 0
      ? Math.round(
          (snapshot.summary.totalSuccessCalls / snapshot.summary.totalOutboundCalls) * 100
        )
      : null;

  return (
    <section aria-labelledby="section-api-usage" className="space-y-5 pb-8">
      {/* Header & Controls */}
      <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
        <div className="px-4 py-3.5 sm:px-5 sm:py-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-0.5 min-w-0">
            <h1
              id="section-api-usage"
              className="text-lg sm:text-xl font-bold tracking-tight text-slate-900 dark:text-zinc-100"
            >
              API Usage &amp; Live Provider Quotas
            </h1>
            <p className="text-xs text-slate-500 dark:text-zinc-400">
              {clientFallbackMode
                ? 'Browser session telemetry for direct public API lookups (server quota metrics unavailable in static host mode)'
                : 'Real-time request counters, cache savings, response-header rate limits, and live upstream credit balances'}
              {snapshot?.probedAt && !clientFallbackMode
                ? ` · Quotas checked ${formatDateTimeUtc(snapshot.probedAt)}`
                : ''}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void fetchUsage(true)}
              disabled={probing || loading}
              className="inline-flex items-center justify-center gap-1.5 h-10 sm:h-9 px-3 text-xs font-medium rounded-lg bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 dark:hover:bg-sky-500 text-white disabled:opacity-60 transition-colors whitespace-nowrap cursor-pointer"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${probing ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>{probing ? 'Checking Quotas...' : 'Check Live Quotas'}</span>
            </button>

            <button
              type="button"
              onClick={handleReset}
              disabled={resetting || loading}
              className="inline-flex items-center justify-center gap-1.5 h-10 sm:h-9 px-3 text-xs font-medium rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050506] text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 disabled:opacity-60 transition-colors whitespace-nowrap cursor-pointer"
              title="Reset local call counters while keeping live provider quota snapshots"
            >
              <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{resetting ? 'Resetting...' : 'Reset Counters'}</span>
            </button>
          </div>
        </div>

        {/* 4-Column Usage KPI Strip */}
        {snapshot && (
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-px border-t border-slate-200 dark:border-zinc-800/80 bg-slate-200 dark:bg-zinc-800/80">
            <div className="px-4 py-3 bg-slate-50 dark:bg-[#060608]">
              <p className="text-[11px] font-medium text-slate-500 dark:text-zinc-400">
                Total IP Lookups
              </p>
              <p className="mt-0.5 text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-zinc-100">
                {snapshot.summary.totalLookups.toLocaleString()}
              </p>
              <p className="text-[11px] text-slate-500 dark:text-zinc-400 font-mono tabular-nums">
                {snapshot.summary.liveLookups} live · {snapshot.summary.cacheHits} cached
              </p>
            </div>

            <div className="px-4 py-3 bg-slate-50 dark:bg-[#060608]">
              <p className="text-[11px] font-medium text-slate-500 dark:text-zinc-400">
                Outbound API Calls
              </p>
              <p className="mt-0.5 text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-zinc-100">
                {snapshot.summary.totalOutboundCalls.toLocaleString()}
              </p>
              <p className="text-[11px] text-slate-500 dark:text-zinc-400 font-mono tabular-nums">
                {successRate !== null ? `${successRate}% ok` : 'No calls yet'}
                {snapshot.summary.totalErrorCalls > 0
                  ? ` · ${snapshot.summary.totalErrorCalls} errors`
                  : ''}
                {snapshot.summary.totalRateLimitedCalls > 0
                  ? ` · ${snapshot.summary.totalRateLimitedCalls} rate-limited`
                  : ''}
              </p>
            </div>

            <div className="px-4 py-3 bg-slate-50 dark:bg-[#060608]">
              <p className="text-[11px] font-medium text-slate-500 dark:text-zinc-400">
                Cache API Savings
              </p>
              <p className="mt-0.5 text-lg font-semibold font-mono tabular-nums text-emerald-700 dark:text-emerald-400">
                {snapshot.summary.estimatedCallsSaved.toLocaleString()}{' '}
                <span className="text-xs font-sans font-normal text-slate-500 dark:text-zinc-400">
                  calls saved
                </span>
              </p>
              <p className="text-[11px] text-slate-500 dark:text-zinc-400 font-mono tabular-nums">
                {snapshot.summary.activeCacheEntries} active IP
                {snapshot.summary.activeCacheEntries === 1 ? '' : 's'} in 5m cache
              </p>
            </div>

            <div className="px-4 py-3 bg-slate-50 dark:bg-[#060608]">
              <p className="text-[11px] font-medium text-slate-500 dark:text-zinc-400">
                Keyed Engines Active
              </p>
              <p className="mt-0.5 text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-zinc-100">
                {snapshot.summary.configuredKeyedCount} / {snapshot.summary.totalKeyedCount}
              </p>
              <p className="text-[11px] text-slate-500 dark:text-zinc-400 truncate">
                Tracking since {formatDateTimeUtc(snapshot.trackingStartedAt)}
              </p>
            </div>
          </div>
        )}
      </div>

      {/* Static Host Mode Notice */}
      {clientFallbackMode && !error && (
        <div
          role="status"
          className="flex items-start gap-3 p-3.5 rounded-lg border border-amber-200 dark:border-amber-900/50 bg-amber-50/70 dark:bg-amber-950/20 text-xs text-amber-900 dark:text-amber-300"
        >
          <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
          <div className="min-w-0 space-y-0.5">
            <p className="font-semibold">Static-only host detected — backend Threat Intel APIs inactive</p>
            <p className="opacity-90 leading-relaxed">
              This deployment is serving static frontend assets without a live backend API server. Keyed engines (AbuseIPDB, VirusTotal, Criminal IP, IPQualityScore, Shodan API, Censys) and CORS-restricted feeds (GreyNoise, Pulsedive, CINS Score, Feodo Tracker, proxycheck.io, ip-api.com) require running the Node/Express server; direct browser-CORS feeds remain active.
            </p>
          </div>
        </div>
      )}

      {/* Inline Error */}
      {error && (
        <div
          role="alert"
          className="flex items-start gap-3 p-3.5 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 text-sm text-red-800 dark:text-red-300"
        >
          <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
          <div className="min-w-0">
            <p className="font-medium">API usage check issue</p>
            <p className="text-xs mt-0.5 opacity-90">{error}</p>
          </div>
        </div>
      )}

      {/* Loading Skeleton */}
      {loading && !snapshot && (
        <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] p-4 space-y-2.5">
          {[1, 2, 3, 4, 5, 6].map((idx) => (
            <div key={idx} className="h-9 w-full rounded bg-slate-100 dark:bg-zinc-900/70 animate-pulse" />
          ))}
        </div>
      )}

      {/* Provider Quotas & Request Telemetry Table */}
      {snapshot && (
        <div className="space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
              <h2 className="text-base font-semibold tracking-tight text-slate-900 dark:text-zinc-100">
                Provider Usage &amp; Quota Breakdown
              </h2>
              <p className="text-xs text-slate-500 dark:text-zinc-400">
                Includes all keyed TI engines, community feeds, DNSBL zones, Geo/Privacy, and Network registries
              </p>
            </div>

            <div
              className="inline-flex items-center p-0.5 rounded-lg bg-slate-100 dark:bg-[#060608] border border-slate-200 dark:border-zinc-800/80 self-start sm:self-auto overflow-x-auto no-scrollbar max-w-full"
              role="tablist"
              aria-label="Filter API providers"
            >
              {(
                [
                  ['all', `All (${snapshot.providers.length})`],
                  ['threat_intel', `Threat Intel (${threatIntelCount})`],
                  ['active', `Active (${activeCount})`],
                  ['keyed', `Keyed APIs (${keyedCount})`],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  role="tab"
                  aria-selected={filter === key}
                  onClick={() => setFilter(key)}
                  className={`px-2.5 py-1.5 sm:py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    filter === key
                      ? 'bg-white dark:bg-[#18181B] text-slate-900 dark:text-zinc-100 shadow-xs'
                      : 'text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
            {/* Desktop / Tablet Table */}
            <div className="hidden md:block overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] text-xs font-medium text-slate-500 dark:text-zinc-400">
                    <th className="py-2 pl-4 pr-3 w-48">Provider</th>
                    <th className="py-2 px-3 w-36">Access</th>
                    <th className="py-2 px-3 text-right w-32">Calls (OK / Err)</th>
                    <th className="py-2 px-3 min-w-[260px]">Quota / Remaining</th>
                    <th className="py-2 px-3 w-28 text-right">Avg Latency</th>
                    <th className="py-2 px-3 w-32">Last Status</th>
                    <th className="py-2 pl-3 pr-4 text-right w-24">Console</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs">
                  {filteredProviders.map((entry) => {
                    const pct = getQuotaUsagePercent(entry);
                    const hasNumericQuota =
                      entry.quota.remaining !== null || entry.quota.limit !== null;
                    const barColor =
                      pct === null
                        ? 'bg-sky-500'
                        : pct >= 90
                        ? 'bg-red-500'
                        : pct >= 70
                        ? 'bg-amber-500'
                        : 'bg-emerald-500';
                    const accessLabel = getAccessLabel(entry, clientFallbackMode);
                    const categoryLabel = formatCategoryLabel(entry.category);

                    return (
                      <tr
                        key={entry.id}
                        className="hover:bg-slate-50/80 dark:hover:bg-zinc-900/70 transition-colors"
                      >
                        <td className="py-2.5 pl-4 pr-3 whitespace-nowrap">
                          <div className="font-medium text-slate-900 dark:text-zinc-100">
                            {entry.name}
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-zinc-400">
                            {categoryLabel}
                            {entry.quota.plan ? ` · ${entry.quota.plan}` : ''}
                          </div>
                        </td>

                        <td className="py-2.5 px-3 whitespace-nowrap">
                          {entry.tier === 'keyed' ? (
                            entry.configured ? (
                              <span className="inline-flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-400">
                                <KeyRound className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                                {accessLabel}
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1.5 text-slate-500 dark:text-zinc-400">
                                <KeyRound className="w-3.5 h-3.5 shrink-0 opacity-60" aria-hidden="true" />
                                {accessLabel}
                              </span>
                            )
                          ) : (
                            <span
                              className={`inline-flex items-center gap-1.5 ${
                                entry.configured
                                  ? 'text-slate-600 dark:text-zinc-300'
                                  : 'text-slate-500 dark:text-zinc-400'
                              }`}
                            >
                              <ShieldCheck
                                className={`w-3.5 h-3.5 shrink-0 ${
                                  entry.configured
                                    ? 'text-sky-600 dark:text-sky-400'
                                    : 'text-slate-400 dark:text-zinc-500'
                                }`}
                                aria-hidden="true"
                              />
                              {accessLabel}
                            </span>
                          )}
                        </td>

                        <td className="py-2.5 px-3 text-right font-mono tabular-nums whitespace-nowrap">
                          <span className="font-semibold text-slate-900 dark:text-zinc-100">
                            {entry.totalCalls}
                          </span>
                          {entry.totalCalls > 0 && (
                            <span className="ml-1.5 text-[11px] text-slate-500 dark:text-zinc-400">
                              ({entry.successCalls}
                              {entry.errorCalls > 0 ? (
                                <span className="text-red-600 dark:text-red-400">
                                  /{entry.errorCalls}
                                </span>
                              ) : (
                                '/0'
                              )}
                              )
                            </span>
                          )}
                        </td>

                        <td className="py-2.5 px-3">
                          {hasNumericQuota ? (
                            <div className="space-y-1 max-w-sm">
                              <div className="flex items-center justify-between gap-2 font-mono tabular-nums">
                                <span className="font-medium text-slate-900 dark:text-zinc-100">
                                  {entry.quota.remaining !== null && entry.quota.limit !== null
                                    ? `${entry.quota.remaining.toLocaleString()} / ${entry.quota.limit.toLocaleString()} left`
                                    : entry.quota.remaining !== null
                                    ? `${entry.quota.remaining.toLocaleString()} remaining`
                                    : entry.quota.used !== null && entry.quota.limit !== null
                                    ? `${entry.quota.used.toLocaleString()} / ${entry.quota.limit.toLocaleString()} used`
                                    : `${entry.quota.limit?.toLocaleString()} limit`}
                                </span>
                                <span className="text-[11px] text-slate-500 dark:text-zinc-400">
                                  {entry.quota.period ?? 'Quota'}
                                  {entry.quota.resetsAt
                                    ? ` · resets ${formatRelativeReset(entry.quota.resetsAt)}`
                                    : ''}
                                </span>
                              </div>
                              {pct !== null && (
                                <div className="h-1.5 w-full rounded-full bg-slate-200 dark:bg-zinc-900 overflow-hidden">
                                  <div
                                    className={`h-full rounded-full transition-all duration-300 ${barColor}`}
                                    style={{ width: `${pct}%` }}
                                  />
                                </div>
                              )}
                              {entry.quota.note && (
                                <p className="text-[11px] text-slate-500 dark:text-zinc-400 truncate">
                                  {entry.quota.note}
                                </p>
                              )}
                            </div>
                          ) : (
                            <p className="text-slate-500 dark:text-zinc-400 leading-snug">
                              {entry.quota.note ?? 'Tracked locally per session'}
                            </p>
                          )}
                        </td>

                        <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-zinc-300 whitespace-nowrap">
                          {entry.avgLatencyMs !== null ? `${entry.avgLatencyMs} ms` : '—'}
                        </td>

                        <td className="py-2.5 px-3 whitespace-nowrap">
                          {entry.lastError ? (
                            <span
                              className={`inline-flex items-center gap-1 font-medium truncate max-w-[180px] ${
                                /429|rate.?limit|quota|membership|oss/i.test(entry.lastError)
                                  ? 'text-amber-700 dark:text-amber-400'
                                  : 'text-red-700 dark:text-red-400'
                              }`}
                              title={entry.lastError}
                            >
                              <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                              <span className="truncate">{entry.lastError}</span>
                            </span>
                          ) : entry.lastStatus !== null ? (
                            <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400 font-mono tabular-nums">
                              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                              <span>HTTP {entry.lastStatus}</span>
                            </span>
                          ) : (
                            <span className="text-slate-400 dark:text-zinc-500">Idle</span>
                          )}
                        </td>

                        <td className="py-2.5 pl-3 pr-4 text-right whitespace-nowrap">
                          {isSafeExternalUrl(entry.dashboardUrl) && (
                            <a
                              href={entry.dashboardUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 font-medium text-sky-700 dark:text-sky-400 hover:underline"
                            >
                              <span>Account</span>
                              <ExternalLink className="w-3 h-3" aria-hidden="true" />
                            </a>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Mobile Stacked Cards */}
            <div className="md:hidden divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs">
              {filteredProviders.map((entry) => {
                const pct = getQuotaUsagePercent(entry);
                const hasNumericQuota =
                  entry.quota.remaining !== null || entry.quota.limit !== null;
                const barColor =
                  pct === null
                    ? 'bg-sky-500'
                    : pct >= 90
                    ? 'bg-red-500'
                    : pct >= 70
                    ? 'bg-amber-500'
                    : 'bg-emerald-500';

                return (
                  <div key={entry.id} className="p-3.5 space-y-2">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="font-semibold text-slate-900 dark:text-zinc-100">
                          {entry.name}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-zinc-400">
                          {formatCategoryLabel(entry.category)} · {getAccessLabel(entry, clientFallbackMode)}
                          {entry.quota.plan ? ` · ${entry.quota.plan}` : ''}
                        </div>
                      </div>

                      {isSafeExternalUrl(entry.dashboardUrl) && (
                        <a
                          href={entry.dashboardUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 font-medium text-sky-700 dark:text-sky-400 hover:underline shrink-0"
                        >
                          <span>Account</span>
                          <ExternalLink className="w-3 h-3" aria-hidden="true" />
                        </a>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 font-mono tabular-nums text-[11px] text-slate-600 dark:text-zinc-400">
                      <span>
                        Calls: <strong className="text-slate-900 dark:text-zinc-100">{entry.totalCalls}</strong>
                        {entry.totalCalls > 0
                          ? ` (${entry.successCalls} ok / ${entry.errorCalls} err)`
                          : ''}
                      </span>
                      <span>
                        {entry.avgLatencyMs !== null ? `${entry.avgLatencyMs} ms` : 'Idle'}
                      </span>
                    </div>

                    {hasNumericQuota ? (
                      <div className="space-y-1">
                        <div className="flex items-center justify-between gap-2 font-mono tabular-nums text-[11px]">
                          <span className="font-medium text-slate-900 dark:text-zinc-100">
                            {entry.quota.remaining !== null && entry.quota.limit !== null
                              ? `${entry.quota.remaining.toLocaleString()} / ${entry.quota.limit.toLocaleString()} left`
                              : entry.quota.remaining !== null
                              ? `${entry.quota.remaining.toLocaleString()} remaining`
                              : entry.quota.used !== null && entry.quota.limit !== null
                              ? `${entry.quota.used.toLocaleString()} / ${entry.quota.limit.toLocaleString()} used`
                              : `${entry.quota.limit?.toLocaleString()} limit`}
                          </span>
                          <span className="text-slate-500 dark:text-zinc-400">
                            {entry.quota.period ?? 'Quota'}
                            {entry.quota.resetsAt
                              ? ` · resets ${formatRelativeReset(entry.quota.resetsAt)}`
                              : ''}
                          </span>
                        </div>
                        {pct !== null && (
                          <div className="h-1.5 w-full rounded-full bg-slate-200 dark:bg-zinc-900 overflow-hidden">
                            <div
                              className={`h-full rounded-full transition-all duration-300 ${barColor}`}
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                        )}
                      </div>
                    ) : (
                      entry.quota.note && (
                        <p className="text-[11px] text-slate-500 dark:text-zinc-400 leading-snug">
                          {entry.quota.note}
                        </p>
                      )
                    )}

                    {entry.lastError && (
                      <p
                        className={`inline-flex items-center gap-1 text-[11px] font-medium ${
                          /429|rate.?limit|quota|membership|oss/i.test(entry.lastError)
                            ? 'text-amber-700 dark:text-amber-400'
                            : 'text-red-700 dark:text-red-400'
                        }`}
                      >
                        <AlertTriangle className="w-3 h-3 shrink-0" aria-hidden="true" />
                        <span>{entry.lastError}</span>
                      </p>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* Recent Server Lookup Log */}
      {snapshot && (
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
              Recent Lookup Activity
            </h2>
            <p className="text-xs text-slate-500 dark:text-zinc-400">
              Latest IP investigations processed by the server and how many upstream API calls each consumed
            </p>
          </div>

          <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
            {snapshot.recentLookups.length === 0 ? (
              <div className="px-6 py-7 text-center text-xs text-slate-500 dark:text-zinc-400">
                No lookups recorded since counter reset. Search any IP address to see live request telemetry here.
              </div>
            ) : (
              <>
                <div className="hidden md:block overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] text-xs font-medium text-slate-500 dark:text-zinc-400">
                        <th className="py-2 pl-4 pr-3">Target IP</th>
                        <th className="py-2 px-3">Resolution</th>
                        <th className="py-2 px-3 text-right">Upstream API Calls</th>
                        <th className="py-2 px-3 text-right">Response Time</th>
                        <th className="py-2 pl-3 pr-4 text-right">Timestamp (UTC)</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs">
                      {snapshot.recentLookups.map((item, idx) => (
                        <tr
                          key={`${item.ip}-${item.timestamp}-${idx}`}
                          className="hover:bg-slate-50/80 dark:hover:bg-zinc-900/70 transition-colors"
                        >
                          <td className="py-2 pl-4 pr-3 font-mono font-medium">
                            <button
                              type="button"
                              onClick={() => onInspectIp(item.ip)}
                              className="text-sky-700 dark:text-sky-400 hover:underline cursor-pointer"
                            >
                              {item.ip}
                            </button>
                          </td>
                          <td className="py-2 px-3 whitespace-nowrap">
                            {item.cached ? (
                              <span className="font-medium text-emerald-700 dark:text-emerald-400">
                                Cache Hit (0 credits used)
                              </span>
                            ) : (
                              <span className="text-slate-700 dark:text-zinc-300">Live Lookup</span>
                            )}
                          </td>
                          <td className="py-2 px-3 text-right font-mono tabular-nums text-slate-900 dark:text-zinc-100">
                            {item.upstreamCalls}
                          </td>
                          <td className="py-2 px-3 text-right font-mono tabular-nums text-slate-600 dark:text-zinc-400">
                            {item.durationMs.toLocaleString()} ms
                          </td>
                          <td className="py-2 pl-3 pr-4 text-right font-mono tabular-nums text-slate-500 dark:text-zinc-400 whitespace-nowrap">
                            {formatDateTimeUtc(item.timestamp)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="md:hidden divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs">
                  {snapshot.recentLookups.map((item, idx) => (
                    <div key={`${item.ip}-${item.timestamp}-${idx}`} className="p-3.5 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <button
                          type="button"
                          onClick={() => onInspectIp(item.ip)}
                          className="font-mono font-semibold text-sky-700 dark:text-sky-400 hover:underline cursor-pointer break-all text-left"
                        >
                          {item.ip}
                        </button>
                        <span
                          className={`text-[11px] font-medium shrink-0 ${
                            item.cached
                              ? 'text-emerald-700 dark:text-emerald-400'
                              : 'text-slate-700 dark:text-zinc-300'
                          }`}
                        >
                          {item.cached ? 'Cache Hit' : 'Live'}
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-zinc-400">
                        <span>
                          {item.upstreamCalls} calls · {item.durationMs.toLocaleString()} ms
                        </span>
                        <span>{formatDateTimeUtc(item.timestamp)}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
