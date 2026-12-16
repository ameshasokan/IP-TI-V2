import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  HelpCircle,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { ProviderEngineResult } from '../types/threatIntel';
import { isSafeExternalUrl } from '../utils/formatters';

interface ProviderMatrixPanelProps {
  providers: ProviderEngineResult[];
  isPrivateOrReserved: boolean;
}

type ProviderFilter = 'all' | 'flagged';

export function ProviderMatrixPanel({
  providers,
  isPrivateOrReserved,
}: ProviderMatrixPanelProps) {
  const [filter, setFilter] = useState<ProviderFilter>('all');

  const liveProviders = useMemo(
    () => providers.filter((p) => p.status === 'live'),
    [providers]
  );

  const flaggedCount = useMemo(
    () =>
      liveProviders.filter(
        (p) => p.verdict === 'malicious' || p.verdict === 'suspicious'
      ).length,
    [liveProviders]
  );

  const filtered = useMemo(() => {
    if (filter === 'flagged') {
      return liveProviders.filter(
        (p) => p.verdict === 'malicious' || p.verdict === 'suspicious'
      );
    }
    return liveProviders;
  }, [liveProviders, filter]);

  if (isPrivateOrReserved || liveProviders.length === 0) {
    return null;
  }

  return (
    <section aria-labelledby="section-provider-matrix" className="space-y-3">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
        <div>
          <h2
            id="section-provider-matrix"
            className="text-base font-semibold tracking-tight text-slate-900 dark:text-zinc-100"
          >
            Active Threat Intelligence Engines
          </h2>
          <p className="text-xs text-slate-500 dark:text-zinc-400 mt-0.5">
            Live verdicts from {liveProviders.length} active intelligence engine
            {liveProviders.length === 1 ? '' : 's'} · {flaggedCount} flagged
          </p>
        </div>

        {flaggedCount > 0 && (
          <div
            className="inline-flex items-center p-0.5 rounded-lg bg-slate-100 dark:bg-[#060608] border border-slate-200 dark:border-zinc-800/80 self-start sm:self-auto overflow-x-auto no-scrollbar max-w-full"
            role="tablist"
            aria-label="Filter active intelligence engines"
          >
            {(
              [
                ['all', `All (${liveProviders.length})`],
                ['flagged', `Flagged (${flaggedCount})`],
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
        )}
      </div>

      <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
        {/* Desktop / Tablet Table */}
        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] text-xs font-medium text-slate-500 dark:text-zinc-400">
                <th className="py-2 pl-4 pr-3 w-44">Provider</th>
                <th className="py-2 px-3 w-36">Verdict</th>
                <th className="py-2 px-3 w-44">Score / Telemetry</th>
                <th className="py-2 px-3">Intelligence Summary</th>
                <th className="py-2 pl-3 pr-4 text-right w-24">Report</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-sm">
              {filtered.map((engine) => (
                <tr
                  key={engine.id}
                  className="hover:bg-slate-50/80 dark:hover:bg-zinc-900/70 transition-colors"
                >
                  <td className="py-2 pl-4 pr-3 whitespace-nowrap font-medium text-slate-900 dark:text-zinc-100 text-xs">
                    {engine.name}
                  </td>

                  <td className="py-2 px-3 whitespace-nowrap">
                    {engine.verdict === 'malicious' ? (
                      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-700 dark:text-red-400">
                        <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        Malicious / High
                      </span>
                    ) : engine.verdict === 'suspicious' ? (
                      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-700 dark:text-amber-400">
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        Suspicious
                      </span>
                    ) : engine.verdict === 'benign' ? (
                      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                        <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        Benign / Indexed
                      </span>
                    ) : engine.verdict === 'clean' ? (
                      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        Clean
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-zinc-400">
                        <HelpCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        Not Observed
                      </span>
                    )}
                  </td>

                  <td className="py-2 px-3 font-mono text-xs text-slate-800 dark:text-zinc-200 whitespace-nowrap tabular-nums">
                    {engine.score ?? '—'}
                  </td>

                  <td className="py-2 px-3">
                    <p className="text-xs text-slate-700 dark:text-zinc-300 leading-snug">
                      {engine.summary}
                    </p>
                    {engine.highlights.length > 0 && (
                      <p className="text-[11px] text-slate-500 dark:text-zinc-400 mt-0.5 truncate max-w-3xl">
                        {engine.highlights.join(' · ')}
                      </p>
                    )}
                  </td>

                  <td className="py-2 pl-3 pr-4 text-right whitespace-nowrap">
                    {isSafeExternalUrl(engine.lookupUrl) && (
                      <a
                        href={engine.lookupUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline"
                      >
                        <span>Inspect</span>
                        <ExternalLink className="w-3 h-3" aria-hidden="true" />
                      </a>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Mobile Card Stack */}
        <div className="md:hidden divide-y divide-slate-200 dark:divide-zinc-800/80">
          {filtered.map((engine) => (
            <div key={engine.id} className="p-3.5 space-y-1.5">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <p className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                    {engine.name}
                  </p>
                  <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
                    {engine.verdict === 'malicious' ? (
                      <span className="inline-flex items-center gap-1 font-semibold text-red-700 dark:text-red-400">
                        <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        Malicious / High
                      </span>
                    ) : engine.verdict === 'suspicious' ? (
                      <span className="inline-flex items-center gap-1 font-semibold text-amber-700 dark:text-amber-400">
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        Suspicious
                      </span>
                    ) : engine.verdict === 'benign' ? (
                      <span className="inline-flex items-center gap-1 font-medium text-emerald-700 dark:text-emerald-400">
                        <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        Benign / Indexed
                      </span>
                    ) : engine.verdict === 'clean' ? (
                      <span className="inline-flex items-center gap-1 font-medium text-emerald-700 dark:text-emerald-400">
                        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        Clean
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 font-medium text-slate-500 dark:text-zinc-400">
                        <HelpCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        Not Observed
                      </span>
                    )}
                    {engine.score && (
                      <>
                        <span className="text-slate-300 dark:text-zinc-700" aria-hidden="true">·</span>
                        <span className="font-mono tabular-nums text-slate-800 dark:text-zinc-200">
                          {engine.score}
                        </span>
                      </>
                    )}
                  </div>
                </div>

                {isSafeExternalUrl(engine.lookupUrl) && (
                  <a
                    href={engine.lookupUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 h-8 px-2.5 text-xs font-medium rounded-md border border-slate-200 dark:border-zinc-800 bg-slate-50 dark:bg-[#050506] text-sky-700 dark:text-sky-400 shrink-0"
                  >
                    <span>Inspect</span>
                    <ExternalLink className="w-3 h-3" aria-hidden="true" />
                  </a>
                )}
              </div>

              <p className="text-xs text-slate-700 dark:text-zinc-300 leading-relaxed">
                {engine.summary}
              </p>
              {engine.highlights.length > 0 && (
                <p className="text-[11px] text-slate-500 dark:text-zinc-400 leading-snug break-words">
                  {engine.highlights.join(' · ')}
                </p>
              )}
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
