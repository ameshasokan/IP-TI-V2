import { Fragment, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowUpRight,
  Braces,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  ClipboardCheck,
  Copy,
  FileSpreadsheet,
  Filter,
  HelpCircle,
  Info,
  Layers,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Square,
  Trash2,
} from 'lucide-react';
import type {
  BatchLookupItemResult,
  BatchLookupResponse,
  IpIntelligenceReport,
  ThreatVerdictLevel,
} from '../types/threatIntel';
import {
  buildBatchCsv,
  buildBatchMarkdown,
  downloadFile,
} from '../utils/formatters';
import { CountryFlag } from './CountryFlag';
import { getAuthBearerHeaders } from '../services/adminApi';

export const MAX_BATCH_TARGETS = 50;
const CHUNK_SIZE = 10;

const SAMPLE_BATCH_LIST = [
  '185.220.101.1',
  '193.32.126.66',
  '185.159.157.1',
  '45.33.32.156',
  '1.1.1.1',
  '8.8.8.8',
  '192.168.1.1',
].join('\n');

interface BatchLookupPanelProps {
  rawInput: string;
  onRawInputChange: (value: string) => void;
  results: BatchLookupItemResult[];
  onResultsChange: (
    next:
      | BatchLookupItemResult[]
      | ((prev: BatchLookupItemResult[]) => BatchLookupItemResult[])
  ) => void;
  durationMs: number | null;
  onDurationMsChange: (value: number | null) => void;
  refreshMode: boolean;
  onRefreshModeChange: (value: boolean) => void;
  onInspectReport: (report: IpIntelligenceReport) => void;
  onRecordHistory?: (report: IpIntelligenceReport) => void;
}

type BatchFilter = 'all' | 'flagged' | 'anonymizer' | 'clean' | 'errors';
type BatchSort = 'input' | 'risk_desc' | 'ports_desc' | 'pulses_desc';

export function parseBatchTargets(raw: string): string[] {
  const seen = new Set<string>();
  const targets: string[] = [];

  for (const line of raw.split(/\r?\n/)) {
    const withoutComment = line.replace(/#.*$/, '').trim();
    if (!withoutComment) continue;

    for (const part of withoutComment.split(/[\s,;]+/)) {
      const cleaned = part.trim().replace(/^["'`(<[]+|["'`>)\]]+$/g, '');
      if (!cleaned) continue;
      const key = cleaned.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      targets.push(cleaned);
    }
  }

  return targets;
}

function extractIpsFromText(raw: string): string[] {
  const ipv4Matches =
    raw.match(
      /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g
    ) ?? [];
  const ipv6Matches =
    raw.match(
      /\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{0,4}\b/g
    ) ?? [];

  const seen = new Set<string>();
  const ordered: string[] = [];
  for (const token of [...ipv4Matches, ...ipv6Matches]) {
    const lower = token.toLowerCase();
    if (!seen.has(lower)) {
      seen.add(lower);
      ordered.push(token);
    }
  }
  return ordered;
}

function getVerdictVisual(level: ThreatVerdictLevel) {
  switch (level) {
    case 'high_risk':
      return {
        textClass: 'text-red-700 dark:text-red-400',
        Icon: ShieldAlert,
      };
    case 'anonymizer':
    case 'elevated':
      return {
        textClass: 'text-amber-700 dark:text-amber-400',
        Icon: AlertTriangle,
      };
    case 'benign_service':
      return {
        textClass: 'text-emerald-700 dark:text-emerald-400',
        Icon: ShieldCheck,
      };
    case 'clean':
      return {
        textClass: 'text-emerald-700 dark:text-emerald-400',
        Icon: CheckCircle2,
      };
    case 'reserved':
    default:
      return {
        textClass: 'text-slate-600 dark:text-zinc-400',
        Icon: Info,
      };
  }
}

function getPrivacySummary(report: IpIntelligenceReport): string {
  const flags: string[] = [];
  if (report.privacy.isTor) flags.push('Tor');
  if (report.privacy.isVpn) {
    flags.push(
      report.privacy.vpnOperator?.name
        ? `VPN (${report.privacy.vpnOperator.name})`
        : 'VPN'
    );
  }
  if (report.privacy.isProxy) flags.push('Proxy');
  if (report.privacy.isRelay) flags.push('Relay');
  if (report.privacy.isHosting) flags.push('Hosting');
  if (report.privacy.isMobile) flags.push('Mobile');
  if (flags.length === 0) {
    return report.isPrivateOrReserved ? 'Reserved' : 'Direct';
  }
  return flags.join(' · ');
}

function getRiskTextClass(score: number | null): string {
  if (score === null) return 'text-slate-500 dark:text-zinc-400';
  if (score >= 70) return 'text-red-700 dark:text-red-400 font-semibold';
  if (score >= 30) return 'text-amber-700 dark:text-amber-400 font-semibold';
  return 'text-emerald-700 dark:text-emerald-400 font-medium';
}

export function BatchLookupPanel({
  rawInput,
  onRawInputChange,
  results,
  onResultsChange,
  durationMs,
  onDurationMsChange,
  refreshMode,
  onRefreshModeChange,
  onInspectReport,
  onRecordHistory,
}: BatchLookupPanelProps) {
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number }>({
    done: 0,
    total: 0,
  });
  const [batchError, setBatchError] = useState<string | null>(null);
  const [filter, setFilter] = useState<BatchFilter>('all');
  const [sortBy, setSortBy] = useState<BatchSort>('input');
  const [searchQuery, setSearchQuery] = useState('');
  const [copiedSummary, setCopiedSummary] = useState(false);
  const [expandedTarget, setExpandedTarget] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);

  const parsedTargets = useMemo(() => parseBatchTargets(rawInput), [rawInput]);
  const truncatedCount = Math.max(0, parsedTargets.length - MAX_BATCH_TARGETS);
  const activeBatchTargets = useMemo(
    () => parsedTargets.slice(0, MAX_BATCH_TARGETS),
    [parsedTargets]
  );

  const runBatchChunk = async (
    chunk: string[],
    refresh: boolean,
    signal: AbortSignal
  ): Promise<BatchLookupResponse> => {
    try {
      const authHeaders = await getAuthBearerHeaders();
      const res = await fetch('/api/lookup/batch', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'X-Requested-With': 'MY-TI-Client',
          ...authHeaders,
        },
        body: JSON.stringify({ targets: chunk, refresh }),
        signal,
      });

      const contentType = res.headers.get('content-type') ?? '';
      if (contentType.includes('application/json')) {
        const payload = await res.json();
        if (!res.ok) {
          throw new Error(
            (payload as { error?: string })?.error ||
              `Batch request failed with HTTP ${res.status}.`
          );
        }
        return payload as BatchLookupResponse;
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        throw err;
      }
      if (
        err instanceof Error &&
        /failed with HTTP|Provide a non-empty|too many|rate limit/i.test(err.message)
      ) {
        throw err;
      }
      // Non-JSON proxy response or network fallback runs directly in browser
    }

    const { lookupIpIntelligenceBatchClient } = await import('../services/clientIpIntelligence');
    return lookupIpIntelligenceBatchClient(chunk, 6);
  };

  const handleAnalyzeBatch = async () => {
    if (running) return;
    if (activeBatchTargets.length === 0) {
      setBatchError('Paste at least one IPv4 address, IPv6 address, or domain hostname.');
      return;
    }

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    const startedAt = performance.now();
    setRunning(true);
    setBatchError(null);
    onResultsChange([]);
    onDurationMsChange(null);
    setProgress({ done: 0, total: activeBatchTargets.length });

    try {
      const accumulated: BatchLookupItemResult[] = [];
      for (let i = 0; i < activeBatchTargets.length; i += CHUNK_SIZE) {
        if (controller.signal.aborted) break;
        const chunk = activeBatchTargets.slice(i, i + CHUNK_SIZE);
        const chunkResp = await runBatchChunk(chunk, refreshMode, controller.signal);

        accumulated.push(...chunkResp.results);
        onResultsChange([...accumulated]);
        setProgress({ done: accumulated.length, total: activeBatchTargets.length });

        if (onRecordHistory) {
          for (const item of chunkResp.results) {
            if (item.ok && item.report) {
              onRecordHistory(item.report);
            }
          }
        }
      }
      onDurationMsChange(Math.round(performance.now() - startedAt));
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        onDurationMsChange(Math.round(performance.now() - startedAt));
        return;
      }
      setBatchError(
        err instanceof Error ? err.message : 'Unable to complete batch lookup.'
      );
    } finally {
      setRunning(false);
    }
  };

  const handleCancelBatch = () => {
    abortRef.current?.abort();
    setRunning(false);
  };

  const handleExtractIps = () => {
    const extracted = extractIpsFromText(rawInput);
    if (extracted.length === 0) {
      setBatchError('No valid IPv4 or IPv6 addresses found in the pasted text.');
      return;
    }
    setBatchError(null);
    onRawInputChange(extracted.join('\n'));
  };

  const handleLoadSamples = () => {
    setBatchError(null);
    onRawInputChange(SAMPLE_BATCH_LIST);
  };

  const handleClearAll = () => {
    abortRef.current?.abort();
    setRunning(false);
    setBatchError(null);
    onRawInputChange('');
    onResultsChange([]);
    onDurationMsChange(null);
    setProgress({ done: 0, total: 0 });
    setFilter('all');
    setSearchQuery('');
  };

  const handleTextareaKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      void handleAnalyzeBatch();
    }
  };

  const stats = useMemo(() => {
    let okCount = 0;
    let errCount = 0;
    let flaggedCount = 0;
    let anonymizerCount = 0;
    let cleanCount = 0;
    let totalOpenPorts = 0;
    let totalCves = 0;

    for (const item of results) {
      if (!item.ok || !item.report) {
        errCount += 1;
        continue;
      }
      okCount += 1;
      const r = item.report;
      totalOpenPorts += r.openPorts.length;
      totalCves += r.vulnerabilities.length;

      if (r.verdict.level === 'high_risk' || r.verdict.level === 'elevated') {
        flaggedCount += 1;
      } else if (r.verdict.level === 'clean' || r.verdict.level === 'benign_service') {
        cleanCount += 1;
      }

      if (r.privacy.isVpn || r.privacy.isProxy || r.privacy.isTor || r.privacy.isRelay) {
        anonymizerCount += 1;
      }
    }

    return {
      okCount,
      errCount,
      flaggedCount,
      anonymizerCount,
      cleanCount,
      totalOpenPorts,
      totalCves,
    };
  }, [results]);

  const filteredAndSortedResults = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const indexed = results.map((item, idx) => ({ item, idx }));

    const filtered = indexed.filter(({ item }) => {
      if (filter === 'errors') {
        if (item.ok) return false;
      } else if (filter === 'flagged') {
        if (
          !item.ok ||
          !item.report ||
          (item.report.verdict.level !== 'high_risk' &&
            item.report.verdict.level !== 'elevated')
        ) {
          return false;
        }
      } else if (filter === 'anonymizer') {
        if (
          !item.ok ||
          !item.report ||
          !(
            item.report.privacy.isVpn ||
            item.report.privacy.isProxy ||
            item.report.privacy.isTor ||
            item.report.privacy.isRelay
          )
        ) {
          return false;
        }
      } else if (filter === 'clean') {
        if (
          !item.ok ||
          !item.report ||
          (item.report.verdict.level !== 'clean' &&
            item.report.verdict.level !== 'benign_service')
        ) {
          return false;
        }
      }

      if (!q) return true;
      const r = item.report;
      const haystack = [
        item.input,
        item.error ?? '',
        r?.ip ?? '',
        r?.verdict.label ?? '',
        r?.geolocation.country ?? '',
        r?.geolocation.city ?? '',
        r?.network.asn ?? '',
        r?.network.org ?? '',
        r?.network.isp ?? '',
        r?.privacy.vpnOperator?.name ?? '',
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });

    filtered.sort((a, b) => {
      if (sortBy === 'input') return a.idx - b.idx;
      const ra = a.item.report;
      const rb = b.item.report;
      if (!ra && !rb) return a.idx - b.idx;
      if (!ra) return 1;
      if (!rb) return -1;

      if (sortBy === 'risk_desc') {
        const sa = ra.reputation.riskScore ?? -1;
        const sb = rb.reputation.riskScore ?? -1;
        return sb - sa || a.idx - b.idx;
      }
      if (sortBy === 'ports_desc') {
        return rb.openPorts.length - ra.openPorts.length || a.idx - b.idx;
      }
      if (sortBy === 'pulses_desc') {
        return (
          rb.threatReports.otx.pulseCount - ra.threatReports.otx.pulseCount ||
          a.idx - b.idx
        );
      }
      return a.idx - b.idx;
    });

    return filtered.map((entry) => entry.item);
  }, [results, filter, searchQuery, sortBy]);

  const handleExportBatchCsv = () => {
    if (results.length === 0) return;
    downloadFile(
      buildBatchCsv(results),
      `my-ti-batch-${new Date().toISOString().slice(0, 10)}.csv`,
      'text/csv;charset=utf-8'
    );
  };

  const handleExportBatchJson = () => {
    if (results.length === 0) return;
    downloadFile(
      JSON.stringify(
        {
          exportedAt: new Date().toISOString(),
          total: results.length,
          succeeded: stats.okCount,
          failed: stats.errCount,
          durationMs,
          results,
        },
        null,
        2
      ),
      `my-ti-batch-${new Date().toISOString().slice(0, 10)}.json`,
      'application/json'
    );
  };

  const handleCopyBatchMarkdown = async () => {
    if (results.length === 0) return;
    try {
      await navigator.clipboard.writeText(buildBatchMarkdown(results));
      setCopiedSummary(true);
      window.setTimeout(() => setCopiedSummary(false), 2000);
    } catch {
      // Ignore clipboard failure
    }
  };

  const progressPct =
    progress.total > 0 ? Math.round((progress.done / progress.total) * 100) : 0;

  return (
    <section aria-labelledby="section-batch-lookup" className="space-y-5 pb-10">
      {/* Input Workspace Card */}
      <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
        <div className="px-4 py-3.5 sm:px-5 sm:py-4 border-b border-slate-200/90 dark:border-zinc-800/80 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-0.5 min-w-0">
            <div className="flex items-center gap-2">
              <Layers className="w-4 h-4 text-sky-600 dark:text-sky-400 shrink-0" aria-hidden="true" />
              <h1
                id="section-batch-lookup"
                className="text-lg sm:text-xl font-bold tracking-tight text-slate-900 dark:text-zinc-100"
              >
                Batch IP Threat Analysis
              </h1>
            </div>
            <p className="text-xs text-slate-500 dark:text-zinc-400">
              Paste up to {MAX_BATCH_TARGETS} IPv4/IPv6 addresses or domains separated by new lines, commas, or spaces for concurrent multi-engine inspection
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleLoadSamples}
              disabled={running}
              className="inline-flex items-center justify-center gap-1.5 h-10 sm:h-9 px-3 text-xs font-medium rounded-lg border border-slate-200/90 dark:border-zinc-800 bg-white dark:bg-[#050506] text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 disabled:opacity-50 transition-colors whitespace-nowrap cursor-pointer"
            >
              <Sparkles className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400" aria-hidden="true" />
              <span>Load Samples</span>
            </button>

            <button
              type="button"
              onClick={handleExtractIps}
              disabled={running || !rawInput.trim()}
              title="Extract IPv4 and IPv6 addresses from noisy firewall logs or incident notes"
              className="inline-flex items-center justify-center gap-1.5 h-10 sm:h-9 px-3 text-xs font-medium rounded-lg border border-slate-200/90 dark:border-zinc-800 bg-white dark:bg-[#050506] text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 disabled:opacity-50 transition-colors whitespace-nowrap cursor-pointer"
            >
              <Filter className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Extract IPs</span>
            </button>

            {(rawInput.trim() || results.length > 0) && (
              <button
                type="button"
                onClick={handleClearAll}
                className="inline-flex items-center justify-center gap-1.5 h-10 sm:h-9 px-3 text-xs font-medium rounded-lg border border-slate-200/90 dark:border-zinc-800 bg-white dark:bg-[#050506] text-slate-600 dark:text-zinc-300 hover:text-red-600 dark:hover:text-red-400 hover:bg-slate-100 dark:hover:bg-zinc-900 transition-colors whitespace-nowrap cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Clear</span>
              </button>
            )}
          </div>
        </div>

        <div className="p-4 sm:p-5 space-y-3">
          <div className="space-y-1.5">
            <label htmlFor="batch-targets-input" className="sr-only">
              IP addresses or hostnames for batch lookup
            </label>
            <textarea
              id="batch-targets-input"
              rows={5}
              value={rawInput}
              onChange={(e) => onRawInputChange(e.target.value)}
              onKeyDown={handleTextareaKeyDown}
              placeholder={
                'Paste IP addresses or hostnames (one per line or comma-separated):\n185.220.101.1\n193.32.126.66\n45.33.32.156, 1.1.1.1'
              }
              spellCheck={false}
              className="w-full rounded-lg border border-slate-200/90 dark:border-zinc-800 bg-slate-50/70 dark:bg-[#050506] px-3.5 py-2.5 text-xs sm:text-sm font-mono text-slate-900 dark:text-zinc-100 placeholder:font-sans placeholder:text-slate-400 dark:placeholder:text-zinc-500 focus:outline-none focus:ring-2 focus:ring-sky-500/35 focus:border-sky-600 dark:focus:border-sky-500 resize-y min-h-[120px]"
            />
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-slate-600 dark:text-zinc-400">
              <span className="font-mono tabular-nums">
                <strong className="text-slate-900 dark:text-zinc-100 font-semibold">
                  {activeBatchTargets.length}
                </strong>{' '}
                unique target{activeBatchTargets.length === 1 ? '' : 's'} queued
                {truncatedCount > 0 && (
                  <span className="text-amber-700 dark:text-amber-400 ml-1">
                    ({truncatedCount} over {MAX_BATCH_TARGETS}-target limit skipped)
                  </span>
                )}
              </span>

              <label className="inline-flex items-center gap-2 cursor-pointer select-none min-h-[36px]">
                <input
                  type="checkbox"
                  checked={refreshMode}
                  onChange={(e) => onRefreshModeChange(e.target.checked)}
                  disabled={running}
                  className="h-4 w-4 rounded border-slate-300 dark:border-zinc-700 text-sky-600 focus:ring-sky-500/40 bg-white dark:bg-[#050506]"
                />
                <span>Bypass 5m cache (fresh upstream query)</span>
              </label>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {running ? (
                <button
                  type="button"
                  onClick={handleCancelBatch}
                  className="inline-flex items-center justify-center gap-2 h-10 sm:h-9 px-4 text-xs sm:text-[13px] font-medium rounded-lg border border-red-300 dark:border-red-500/40 bg-red-50 dark:bg-red-500/10 text-red-700 dark:text-red-300 hover:bg-red-100 dark:hover:bg-red-500/20 transition-colors cursor-pointer w-full sm:w-auto"
                >
                  <Square className="w-3.5 h-3.5 fill-current" aria-hidden="true" />
                  <span>
                    Stop ({progress.done}/{progress.total})
                  </span>
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => void handleAnalyzeBatch()}
                  disabled={activeBatchTargets.length === 0}
                  className="inline-flex items-center justify-center gap-2 h-10 sm:h-9 px-4 text-xs sm:text-[13px] font-medium rounded-lg bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 dark:hover:bg-sky-500 text-white disabled:opacity-50 transition-colors cursor-pointer w-full sm:w-auto"
                >
                  <Play className="w-3.5 h-3.5 fill-current" aria-hidden="true" />
                  <span>
                    Analyze {activeBatchTargets.length > 0 ? activeBatchTargets.length : 'Batch'}
                  </span>
                </button>
              )}
            </div>
          </div>

          {running && (
            <div className="space-y-1.5 pt-1" aria-live="polite">
              <div className="flex items-center justify-between text-xs text-slate-600 dark:text-zinc-400">
                <span className="inline-flex items-center gap-1.5">
                  <RefreshCw className="w-3.5 h-3.5 animate-spin text-sky-600 dark:text-sky-400" aria-hidden="true" />
                  <span>Running concurrent multi-engine threat lookups...</span>
                </span>
                <span className="font-mono tabular-nums">
                  {progress.done} / {progress.total} ({progressPct}%)
                </span>
              </div>
              <div className="h-1.5 w-full rounded-full bg-slate-200 dark:bg-zinc-900 overflow-hidden">
                <div
                  className="h-full bg-sky-600 dark:bg-sky-500 transition-all duration-300"
                  style={{ width: `${progressPct}%` }}
                />
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Inline Validation / Execution Error */}
      {batchError && (
        <div
          role="alert"
          className="flex items-start gap-3 p-3.5 rounded-xl border border-red-200 dark:border-red-900/60 bg-red-50/90 dark:bg-red-950/30 text-sm text-red-800 dark:text-red-300"
        >
          <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
          <div className="min-w-0">
            <p className="font-medium">Batch lookup issue</p>
            <p className="text-xs mt-0.5 opacity-90">{batchError}</p>
          </div>
        </div>
      )}

      {/* Results Dashboard */}
      {results.length > 0 && (
        <div className="space-y-4">
          {/* 4-Column Summary KPI Strip */}
          <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-px bg-slate-200 dark:bg-zinc-800/80">
              <div className="px-4 py-3 bg-slate-50 dark:bg-[#060608]">
                <p className="text-[11px] font-medium text-slate-500 dark:text-zinc-400">
                  Targets Analyzed
                </p>
                <p className="mt-0.5 text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-zinc-100">
                  {results.length}
                </p>
                <p className="text-[11px] text-slate-500 dark:text-zinc-400 font-mono tabular-nums">
                  {stats.okCount} ok{stats.errCount > 0 ? ` · ${stats.errCount} failed` : ''}
                  {durationMs !== null ? ` · ${(durationMs / 1000).toFixed(1)}s` : ''}
                </p>
              </div>

              <div className="px-4 py-3 bg-slate-50 dark:bg-[#060608]">
                <p className="text-[11px] font-medium text-slate-500 dark:text-zinc-400">
                  High Risk / Elevated
                </p>
                <p
                  className={`mt-0.5 text-lg font-semibold font-mono tabular-nums ${
                    stats.flaggedCount > 0
                      ? 'text-red-700 dark:text-red-400'
                      : 'text-emerald-700 dark:text-emerald-400'
                  }`}
                >
                  {stats.flaggedCount}
                </p>
                <p className="text-[11px] text-slate-500 dark:text-zinc-400 font-mono tabular-nums">
                  {stats.cleanCount} verified clean
                </p>
              </div>

              <div className="px-4 py-3 bg-slate-50 dark:bg-[#060608]">
                <p className="text-[11px] font-medium text-slate-500 dark:text-zinc-400">
                  VPN / Proxy / Tor
                </p>
                <p
                  className={`mt-0.5 text-lg font-semibold font-mono tabular-nums ${
                    stats.anonymizerCount > 0
                      ? 'text-amber-700 dark:text-amber-400'
                      : 'text-slate-900 dark:text-zinc-100'
                  }`}
                >
                  {stats.anonymizerCount}
                </p>
                <p className="text-[11px] text-slate-500 dark:text-zinc-400">
                  Anonymizer endpoints detected
                </p>
              </div>

              <div className="px-4 py-3 bg-slate-50 dark:bg-[#060608]">
                <p className="text-[11px] font-medium text-slate-500 dark:text-zinc-400">
                  Exposed Surface
                </p>
                <p className="mt-0.5 text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-zinc-100">
                  {stats.totalOpenPorts}{' '}
                  <span className="text-xs font-sans font-normal text-slate-500 dark:text-zinc-400">
                    ports
                  </span>{' '}
                  · {stats.totalCves}{' '}
                  <span className="text-xs font-sans font-normal text-slate-500 dark:text-zinc-400">
                    CVEs
                  </span>
                </p>
                <p className="text-[11px] text-slate-500 dark:text-zinc-400">
                  Combined Shodan exposure
                </p>
              </div>
            </div>
          </div>

          {/* Filter, Sort & Export Toolbar */}
          <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <div
                className="inline-flex items-center p-0.5 rounded-lg bg-slate-100 dark:bg-[#060608] border border-slate-200 dark:border-zinc-800/80 overflow-x-auto no-scrollbar max-w-full"
                role="tablist"
                aria-label="Filter batch lookup results"
              >
                {(
                  [
                    ['all', `All (${results.length})`],
                    ['flagged', `Flagged (${stats.flaggedCount})`],
                    ['anonymizer', `VPN/Tor (${stats.anonymizerCount})`],
                    ['clean', `Clean (${stats.cleanCount})`],
                    ...(stats.errCount > 0
                      ? ([['errors', `Errors (${stats.errCount})`]] as const)
                      : []),
                  ] as ReadonlyArray<readonly [BatchFilter, string]>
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

              <div className="relative flex-1 sm:flex-initial min-w-[160px]">
                <Search
                  className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter IP, ASN, country..."
                  aria-label="Filter batch results"
                  className="w-full sm:w-48 h-9 sm:h-8 pl-8 pr-3 text-xs rounded-lg border border-slate-200/90 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-900 dark:text-zinc-100 placeholder:text-slate-400 dark:placeholder:text-zinc-500 focus:outline-none focus:ring-2 focus:ring-sky-500/35"
                />
              </div>

              <select
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value as BatchSort)}
                aria-label="Sort batch results"
                className="h-9 sm:h-8 px-2.5 text-xs rounded-lg border border-slate-200/90 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-800 dark:text-zinc-200 focus:outline-none focus:ring-2 focus:ring-sky-500/35"
              >
                <option value="input">Sort: Input Order</option>
                <option value="risk_desc">Sort: Highest Risk</option>
                <option value="ports_desc">Sort: Most Open Ports</option>
                <option value="pulses_desc">Sort: Most OTX Pulses</option>
              </select>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleCopyBatchMarkdown}
                className="inline-flex items-center gap-1.5 h-9 sm:h-8 px-3 text-xs font-medium rounded-lg border border-slate-200/90 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 transition-colors whitespace-nowrap cursor-pointer"
              >
                {copiedSummary ? (
                  <ClipboardCheck
                    className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400"
                    aria-hidden="true"
                  />
                ) : (
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                )}
                <span>{copiedSummary ? 'Copied' : 'Copy Summary'}</span>
              </button>

              <button
                type="button"
                onClick={handleExportBatchCsv}
                className="inline-flex items-center gap-1.5 h-9 sm:h-8 px-3 text-xs font-medium rounded-lg border border-slate-200/90 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 transition-colors whitespace-nowrap cursor-pointer"
              >
                <FileSpreadsheet className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Export CSV</span>
              </button>

              <button
                type="button"
                onClick={handleExportBatchJson}
                className="inline-flex items-center gap-1.5 h-9 sm:h-8 px-3 text-xs font-medium rounded-lg border border-slate-200/90 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 transition-colors whitespace-nowrap cursor-pointer"
              >
                <Braces className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Export JSON</span>
              </button>
            </div>
          </div>

          {/* Results Surface: Desktop Table + Mobile Card Stack */}
          <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
            {filteredAndSortedResults.length === 0 ? (
              <div className="px-6 py-8 text-center text-xs text-slate-500 dark:text-zinc-400">
                No batch results match your current filter criteria.
              </div>
            ) : (
              <>
                {/* Desktop / Tablet Data Table */}
                <div className="hidden md:block overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] text-xs font-medium text-slate-500 dark:text-zinc-400">
                        <th className="py-2.5 pl-4 pr-3">Target</th>
                        <th className="py-2.5 px-3">Verdict</th>
                        <th className="py-2 px-3 text-right">Risk</th>
                        <th className="py-2.5 px-3">Privacy &amp; Network</th>
                        <th className="py-2.5 px-3">Location</th>
                        <th className="py-2.5 px-3 text-right">Ports / CVEs / OTX</th>
                        <th className="py-2.5 pl-3 pr-4 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs">
                      {filteredAndSortedResults.map((item) => {
                        if (!item.ok || !item.report) {
                          return (
                            <tr
                              key={item.input}
                              className="bg-red-50/30 dark:bg-red-950/10 hover:bg-red-50/60 dark:hover:bg-red-950/20 transition-colors"
                            >
                              <td className="py-2.5 pl-4 pr-3 font-mono font-semibold text-slate-900 dark:text-zinc-100 whitespace-nowrap">
                                {item.input}
                              </td>
                              <td className="py-2.5 px-3 whitespace-nowrap">
                                <span className="inline-flex items-center gap-1.5 font-medium text-red-700 dark:text-red-400">
                                  <HelpCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                                  Lookup Failed
                                </span>
                              </td>
                              <td className="py-2.5 px-3 text-right font-mono text-slate-400 dark:text-zinc-500">
                                —
                              </td>
                              <td colSpan={3} className="py-2.5 px-3 text-red-700 dark:text-red-300">
                                {item.error ?? 'Unable to resolve or inspect target.'}
                              </td>
                              <td className="py-2.5 pl-3 pr-4 text-right text-slate-400 dark:text-zinc-500">
                                —
                              </td>
                            </tr>
                          );
                        }

                        const r = item.report;
                        const vis = getVerdictVisual(r.verdict.level);
                        const VerdictIcon = vis.Icon;
                        const isExpanded = expandedTarget === item.input;
                        const listedZones = r.threatReports.dnsbl.checks
                          .filter((c) => c.status === 'listed')
                          .map((c) => c.provider);

                        return (
                          <Fragment key={item.input}>
                            <tr
                              className="hover:bg-slate-50/80 dark:hover:bg-zinc-900/70 transition-colors"
                            >
                              <td className="py-2.5 pl-4 pr-3 whitespace-nowrap">
                                <div className="flex items-center gap-1.5">
                                  <button
                                    type="button"
                                    onClick={() =>
                                      setExpandedTarget((prev) =>
                                        prev === item.input ? null : item.input
                                      )
                                    }
                                    aria-expanded={isExpanded}
                                    aria-label={isExpanded ? `Collapse ${r.ip} summary` : `Expand ${r.ip} summary`}
                                    className="p-0.5 rounded text-slate-400 hover:text-slate-700 dark:hover:text-zinc-200 cursor-pointer"
                                  >
                                    {isExpanded ? (
                                      <ChevronUp className="w-3.5 h-3.5" aria-hidden="true" />
                                    ) : (
                                      <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                                    )}
                                  </button>
                                  <div>
                                    <button
                                      type="button"
                                      onClick={() => onInspectReport(r)}
                                      className="font-mono font-semibold text-sky-700 dark:text-sky-400 hover:underline text-left cursor-pointer"
                                    >
                                      {r.ip}
                                    </button>
                                    {r.resolvedFromHostname && (
                                      <div className="text-[11px] font-mono text-slate-500 dark:text-zinc-400 truncate max-w-[180px]">
                                        {r.resolvedFromHostname}
                                      </div>
                                    )}
                                  </div>
                                </div>
                              </td>

                              <td className="py-2.5 px-3 whitespace-nowrap">
                                <span className={`inline-flex items-center gap-1.5 font-semibold ${vis.textClass}`}>
                                  <VerdictIcon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                                  <span>{r.verdict.label}</span>
                                </span>
                              </td>

                              <td
                                className={`py-2.5 px-3 text-right font-mono tabular-nums whitespace-nowrap ${getRiskTextClass(
                                  r.reputation.riskScore
                                )}`}
                              >
                                {r.reputation.riskScore !== null
                                  ? `${r.reputation.riskScore}/100`
                                  : '—'}
                              </td>

                              <td className="py-2.5 px-3 min-w-[200px] max-w-[280px]">
                                <div className="font-medium text-slate-800 dark:text-zinc-200 truncate">
                                  {getPrivacySummary(r)}
                                </div>
                                <div className="text-[11px] text-slate-500 dark:text-zinc-400 truncate">
                                  {[r.network.asn, r.network.org ?? r.network.isp]
                                    .filter(Boolean)
                                    .join(' · ') || 'No ASN metadata'}
                                </div>
                              </td>

                              <td className="py-2.5 px-3 whitespace-nowrap">
                                <div className="inline-flex items-center gap-1.5 text-slate-700 dark:text-zinc-300">
                                  {r.geolocation.countryCode && (
                                    <CountryFlag
                                      countryCode={r.geolocation.countryCode}
                                      countryName={r.geolocation.country}
                                      className="w-3.5 h-[10px]"
                                    />
                                  )}
                                  <span className="truncate max-w-[160px]">
                                    {[r.geolocation.city, r.geolocation.countryCode]
                                      .filter(Boolean)
                                      .join(', ') ||
                                      (r.isPrivateOrReserved ? 'Local Range' : '—')}
                                  </span>
                                </div>
                              </td>

                              <td className="py-2.5 px-3 text-right font-mono tabular-nums whitespace-nowrap text-slate-700 dark:text-zinc-300">
                                <span>{r.openPorts.length}p</span>
                                <span className="text-slate-400 dark:text-zinc-600 mx-1">·</span>
                                <span>{r.vulnerabilities.length}c</span>
                                <span className="text-slate-400 dark:text-zinc-600 mx-1">·</span>
                                <span>{r.threatReports.otx.pulseCount}o</span>
                              </td>

                              <td className="py-2.5 pl-3 pr-4 text-right whitespace-nowrap">
                                <button
                                  type="button"
                                  onClick={() => onInspectReport(r)}
                                  className="inline-flex items-center gap-1 font-medium text-sky-700 dark:text-sky-400 hover:underline cursor-pointer"
                                >
                                  <span>Inspect</span>
                                  <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                                </button>
                              </td>
                            </tr>
                            {isExpanded && (
                              <tr className="bg-slate-50/70 dark:bg-[#060608]">
                                <td colSpan={7} className="px-4 py-3">
                                  <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 text-[11px]">
                                    <div className="lg:col-span-2 space-y-1">
                                      <p className="font-semibold text-slate-800 dark:text-zinc-200">
                                        {r.verdict.summary}
                                      </p>
                                      {r.verdict.reasons.length > 0 && (
                                        <ul className="space-y-0.5 text-slate-600 dark:text-zinc-400">
                                          {r.verdict.reasons.slice(0, 4).map((reason) => (
                                            <li key={reason}>· {reason}</li>
                                          ))}
                                        </ul>
                                      )}
                                    </div>
                                    <div className="space-y-1 font-mono text-slate-600 dark:text-zinc-400">
                                      <div>
                                        <span className="font-sans font-medium text-slate-700 dark:text-zinc-300">
                                          Ports:{' '}
                                        </span>
                                        {r.openPorts.length > 0
                                          ? r.openPorts.slice(0, 8).map((p) => `${p.port}/${p.service}`).join(', ')
                                          : 'None indexed'}
                                      </div>
                                      <div>
                                        <span className="font-sans font-medium text-slate-700 dark:text-zinc-300">
                                          DNSBL:{' '}
                                        </span>
                                        {listedZones.length > 0 ? listedZones.join(', ') : 'Clean'}
                                      </div>
                                      <div>
                                        <span className="font-sans font-medium text-slate-700 dark:text-zinc-300">
                                          PTR:{' '}
                                        </span>
                                        {r.network.ptrRecords[0] ?? 'None'}
                                      </div>
                                    </div>
                                  </div>
                                </td>
                              </tr>
                            )}
                          </Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>

                {/* Mobile Responsive Stacked Cards */}
                <div className="md:hidden divide-y divide-slate-200 dark:divide-zinc-800/80">
                  {filteredAndSortedResults.map((item) => {
                    if (!item.ok || !item.report) {
                      return (
                        <div
                          key={item.input}
                          className="p-3.5 bg-red-50/30 dark:bg-red-950/10 space-y-1.5"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-sm font-semibold text-slate-900 dark:text-zinc-100 break-all">
                              {item.input}
                            </span>
                            <span className="inline-flex items-center gap-1 text-xs font-medium text-red-700 dark:text-red-400 shrink-0">
                              <HelpCircle className="w-3.5 h-3.5" aria-hidden="true" />
                              Failed
                            </span>
                          </div>
                          <p className="text-xs text-red-700 dark:text-red-300">
                            {item.error ?? 'Unable to resolve or inspect target.'}
                          </p>
                        </div>
                      );
                    }

                    const r = item.report;
                    const vis = getVerdictVisual(r.verdict.level);
                    const VerdictIcon = vis.Icon;
                    const isExpanded = expandedTarget === item.input;

                    return (
                      <div key={item.input} className="p-3.5 space-y-2.5">
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0">
                            <button
                              type="button"
                              onClick={() => onInspectReport(r)}
                              className="font-mono text-sm font-semibold text-sky-700 dark:text-sky-400 hover:underline text-left break-all cursor-pointer"
                            >
                              {r.ip}
                            </button>
                            {r.resolvedFromHostname && (
                              <p className="text-[11px] font-mono text-slate-500 dark:text-zinc-400 truncate">
                                {r.resolvedFromHostname}
                              </p>
                            )}
                          </div>

                          <div className="flex items-center gap-1.5 shrink-0">
                            <button
                              type="button"
                              onClick={() =>
                                setExpandedTarget((prev) =>
                                  prev === item.input ? null : item.input
                                )
                              }
                              aria-expanded={isExpanded}
                              className="inline-flex items-center justify-center h-9 w-9 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050506] text-slate-500 dark:text-zinc-400 cursor-pointer"
                              title={isExpanded ? 'Hide triage details' : 'Show triage details'}
                            >
                              {isExpanded ? (
                                <ChevronUp className="w-4 h-4" aria-hidden="true" />
                              ) : (
                                <ChevronDown className="w-4 h-4" aria-hidden="true" />
                              )}
                            </button>
                            <button
                              type="button"
                              onClick={() => onInspectReport(r)}
                              className="inline-flex items-center gap-1 h-9 px-3 text-xs font-medium rounded-lg border border-slate-200 dark:border-zinc-800 bg-slate-50 dark:bg-[#050506] text-sky-700 dark:text-sky-400 shrink-0 cursor-pointer"
                            >
                              <span>Inspect</span>
                              <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                            </button>
                          </div>
                        </div>

                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <span className={`inline-flex items-center gap-1.5 font-semibold ${vis.textClass}`}>
                            <VerdictIcon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                            <span>{r.verdict.label}</span>
                          </span>
                          <span className={`font-mono tabular-nums ${getRiskTextClass(r.reputation.riskScore)}`}>
                            Risk:{' '}
                            {r.reputation.riskScore !== null
                              ? `${r.reputation.riskScore}/100`
                              : 'N/A'}
                          </span>
                        </div>

                        <div className="grid grid-cols-2 gap-x-3 gap-y-1 text-[11px] text-slate-600 dark:text-zinc-400">
                          <div className="truncate">
                            <span className="text-slate-400 dark:text-zinc-500">Privacy: </span>
                            <span className="text-slate-800 dark:text-zinc-200 font-medium">
                              {getPrivacySummary(r)}
                            </span>
                          </div>
                          <div className="inline-flex items-center gap-1 truncate">
                            {r.geolocation.countryCode && (
                              <CountryFlag
                                countryCode={r.geolocation.countryCode}
                                className="w-3.5 h-[10px]"
                              />
                            )}
                            <span className="truncate">
                              {[r.geolocation.city, r.geolocation.countryCode]
                                .filter(Boolean)
                                .join(', ') ||
                                (r.isPrivateOrReserved ? 'Local Range' : 'Unknown')}
                            </span>
                          </div>
                          <div className="truncate col-span-2">
                            <span className="text-slate-400 dark:text-zinc-500">Network: </span>
                            <span>
                              {[r.network.asn, r.network.org ?? r.network.isp]
                                .filter(Boolean)
                                .join(' · ') || 'Unavailable'}
                            </span>
                          </div>
                          <div className="font-mono tabular-nums col-span-2 text-slate-700 dark:text-zinc-300">
                            {r.openPorts.length} ports · {r.vulnerabilities.length} CVEs ·{' '}
                            {r.threatReports.dnsbl.listedCount} DNSBL ·{' '}
                            {r.threatReports.otx.pulseCount} OTX
                          </div>
                        </div>

                        {isExpanded && (
                          <div className="pt-2 border-t border-slate-200/80 dark:border-zinc-800/80 space-y-1 text-[11px] text-slate-600 dark:text-zinc-400">
                            <p className="font-medium text-slate-800 dark:text-zinc-200">
                              {r.verdict.summary}
                            </p>
                            {r.verdict.reasons.slice(0, 3).map((reason) => (
                              <p key={reason}>· {reason}</p>
                            ))}
                            {r.openPorts.length > 0 && (
                              <p className="font-mono text-slate-700 dark:text-zinc-300">
                                Ports: {r.openPorts.slice(0, 6).map((p) => `${p.port}/${p.service}`).join(', ')}
                              </p>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
