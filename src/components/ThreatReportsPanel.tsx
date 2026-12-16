import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  HelpCircle,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { ThreatIntelReports } from '../types/threatIntel';
import { formatDateShort, isSafeExternalUrl } from '../utils/formatters';
import { ProviderMatrixPanel } from './ProviderMatrixPanel';

interface ThreatReportsPanelProps {
  threatReports: ThreatIntelReports;
  isPrivateOrReserved: boolean;
  hideMatrix?: boolean;
}

export function ThreatReportsPanel({
  threatReports,
  isPrivateOrReserved,
  hideMatrix = false,
}: ThreatReportsPanelProps) {
  const [pulseQuery, setPulseQuery] = useState('');
  const [tlpFilter, setTlpFilter] = useState<string>('ALL');
  const [showAllPulses, setShowAllPulses] = useState(false);

  const { providers, pulsedive, communityFeeds, greynoise, dnsbl, otx } = threatReports;

  const tlpOptions = useMemo(() => {
    const set = new Set<string>();
    for (const p of otx.pulses) {
      if (p.tlp) set.add(p.tlp);
    }
    return ['ALL', ...Array.from(set).sort()];
  }, [otx.pulses]);

  const filteredPulses = useMemo(() => {
    const q = pulseQuery.trim().toLowerCase();
    return otx.pulses.filter((p) => {
      if (tlpFilter !== 'ALL' && p.tlp !== tlpFilter) return false;
      if (!q) return true;
      const hay = [
        p.name,
        p.description,
        p.author,
        p.adversary ?? '',
        ...p.tags,
        ...p.malwareFamilies,
        ...p.attackIds,
      ]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [otx.pulses, pulseQuery, tlpFilter]);

  const visiblePulses = showAllPulses ? filteredPulses : filteredPulses.slice(0, 12);

  return (
    <section aria-labelledby="section-threat-reports" className="space-y-5">
      {!hideMatrix && (
        <ProviderMatrixPanel
          providers={providers}
          isPrivateOrReserved={isPrivateOrReserved}
        />
      )}

      <div>
        <h2
          id="section-threat-reports"
          className="text-base font-semibold tracking-tight text-slate-900 dark:text-zinc-100"
        >
          Threat Intelligence Reports &amp; Blocklist Evidence
        </h2>
        <p className="text-xs text-slate-500 dark:text-zinc-400 mt-0.5">
          Detailed telemetry from Pulsedive, GreyNoise, active C2 feeds, DNSBLs, and AlienVault OTX
        </p>
      </div>

      {/* Pulsedive + Community Threat Feeds Split */}
      {(pulsedive.available || communityFeeds.length > 0) && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
          {/* Pulsedive Intelligence — only shown when live */}
          {pulsedive.available && (
            <div
              className={`${
                communityFeeds.length > 0 ? 'lg:col-span-6' : 'lg:col-span-12'
              } border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden`}
            >
              <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                  Pulsedive Threat Profile
                </h3>
                {isSafeExternalUrl(pulsedive.url) && !isPrivateOrReserved && (
                  <a
                    href={pulsedive.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
                  >
                    <span>Open Pulsedive</span>
                    <ExternalLink className="w-3 h-3" aria-hidden="true" />
                  </a>
                )}
              </div>

              <div className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs">
                <div className="flex items-center justify-between gap-4 px-4 py-2">
                  <span className="text-slate-500 dark:text-zinc-400">Risk Classification</span>
                  <span
                    className={`font-mono font-semibold uppercase ${
                      pulsedive.risk === 'critical' || pulsedive.risk === 'high'
                        ? 'text-red-700 dark:text-red-400'
                        : pulsedive.risk === 'medium'
                        ? 'text-amber-700 dark:text-amber-400'
                        : 'text-emerald-700 dark:text-emerald-400'
                    }`}
                  >
                    {pulsedive.risk ?? 'None'}
                  </span>
                </div>

                {pulsedive.lastSeen && (
                  <div className="flex items-center justify-between gap-4 px-4 py-2">
                    <span className="text-slate-500 dark:text-zinc-400">Last Observed</span>
                    <span className="font-mono text-slate-800 dark:text-zinc-200 tabular-nums">
                      {formatDateShort(pulsedive.lastSeen)}
                    </span>
                  </div>
                )}

                <div className="px-4 py-2.5 space-y-0.5">
                  <p className="font-medium text-slate-700 dark:text-zinc-300">Linked Threats</p>
                  {pulsedive.threats.length > 0 ? (
                    <p className="text-slate-600 dark:text-zinc-400 leading-relaxed">
                      {pulsedive.threats.map((t) => `${t.name} (${t.risk})`).join(' · ')}
                    </p>
                  ) : (
                    <p className="text-slate-500 dark:text-zinc-400">No linked threat actors or families</p>
                  )}
                </div>

                <div className="px-4 py-2.5 space-y-0.5">
                  <p className="font-medium text-slate-700 dark:text-zinc-300">Active Threat Feeds</p>
                  {pulsedive.feeds.length > 0 ? (
                    <p className="text-slate-600 dark:text-zinc-400 leading-relaxed">
                      {pulsedive.feeds.map((f) => `${f.name} (${f.organization})`).join(' · ')}
                    </p>
                  ) : (
                    <p className="text-slate-500 dark:text-zinc-400">Not listed on Pulsedive community feeds</p>
                  )}
                </div>

                {pulsedive.riskFactors.length > 0 && (
                  <div className="px-4 py-2.5 space-y-0.5">
                    <p className="font-medium text-slate-700 dark:text-zinc-300">Risk Factors</p>
                    <p className="text-slate-600 dark:text-zinc-400 leading-relaxed">
                      {pulsedive.riskFactors.map((rf) => `${rf.description} [${rf.risk}]`).join(' · ')}
                    </p>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Active C2/Bad-IP Feeds */}
          {communityFeeds.length > 0 && (
            <div
              className={`${
                pulsedive.available ? 'lg:col-span-6' : 'lg:col-span-12'
              } border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden`}
            >
              <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                  Active Threat Blocklists
                </h3>
              </div>

              <dl className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs">
                {communityFeeds.map((feed) => (
                  <div
                    key={feed.feed}
                    className="flex items-center justify-between gap-4 px-4 py-2 hover:bg-slate-50/70 dark:hover:bg-zinc-900/60 transition-colors"
                  >
                    <div>
                      <dt className="font-medium text-slate-900 dark:text-zinc-100">{feed.feed}</dt>
                      <p className="text-slate-500 dark:text-zinc-400">{feed.detail}</p>
                    </div>
                    <dd className="shrink-0">
                      {feed.listed ? (
                        <span className="inline-flex items-center gap-1 font-semibold text-red-700 dark:text-red-400">
                          <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                          Listed
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 font-medium text-emerald-700 dark:text-emerald-400">
                          <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                          Clean
                        </span>
                      )}
                    </dd>
                  </div>
                ))}
              </dl>
            </div>
          )}
        </div>
      )}

      {/* GreyNoise + DNSBL 2-Column Split */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        {greynoise.available && (
          <div className="lg:col-span-5 border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
            <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
              <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                GreyNoise Community
              </h3>
              {isSafeExternalUrl(greynoise.link) && (
                <a
                  href={greynoise.link!}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
                >
                  <span>Visualizer</span>
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </a>
              )}
            </div>

            <dl className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs">
              <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
                <dt className="text-slate-500 dark:text-zinc-400">Classification</dt>
                <dd className="font-medium">
                  {greynoise.classification === 'malicious' ? (
                    <span className="inline-flex items-center gap-1.5 text-red-700 dark:text-red-400">
                      <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                      Malicious
                    </span>
                  ) : greynoise.classification === 'benign' ? (
                    <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400">
                      <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                      Benign
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-zinc-400">
                      <HelpCircle className="w-3.5 h-3.5" aria-hidden="true" />
                      Not Observed
                    </span>
                  )}
                </dd>
              </div>
              <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
                <dt className="text-slate-500 dark:text-zinc-400">Internet Scanner (Noise)</dt>
                <dd className="font-mono text-slate-900 dark:text-zinc-100">
                  {greynoise.noise ? 'Yes — Active Scanner' : 'No'}
                </dd>
              </div>
              <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
                <dt className="text-slate-500 dark:text-zinc-400">RIOT Benign Service</dt>
                <dd className="font-mono text-slate-900 dark:text-zinc-100">
                  {greynoise.riot ? 'Yes — Verified Service' : 'No'}
                </dd>
              </div>
              <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
                <dt className="text-slate-500 dark:text-zinc-400">Actor / Service Name</dt>
                <dd className="text-slate-900 dark:text-zinc-100 font-medium text-left sm:text-right break-words">
                  {greynoise.name ?? '—'}
                </dd>
              </div>
              <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
                <dt className="text-slate-500 dark:text-zinc-400">Last Observed</dt>
                <dd className="font-mono text-slate-700 dark:text-zinc-300 tabular-nums">
                  {greynoise.lastSeen ? formatDateShort(greynoise.lastSeen) : '—'}
                </dd>
              </div>
              {greynoise.message && greynoise.message.toLowerCase() !== 'success' && (
                <div className="px-4 py-2.5 text-slate-600 dark:text-zinc-400 bg-slate-50/50 dark:bg-[#060608]">
                  {greynoise.message}
                </div>
              )}
            </dl>
          </div>
        )}

        <div
          className={`${
            greynoise.available ? 'lg:col-span-7' : 'lg:col-span-12'
          } border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden`}
        >
          <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
              Live DNSBL Reputation Audit
            </h3>
            <span className="text-xs font-mono text-slate-500 dark:text-zinc-400 tabular-nums">
              {dnsbl.listedCount} listed · {dnsbl.checks.filter((c) => c.status !== 'unavailable').length} zones verified
            </span>
          </div>

          {dnsbl.checks.filter((c) => c.status !== 'unavailable').length === 0 ? (
            <div className="px-4 py-7 text-center text-sm text-slate-500 dark:text-zinc-400">
              {isPrivateOrReserved
                ? 'DNSBL lookups are skipped for private or reserved ranges.'
                : 'DNSBL checks were not executed for this address.'}
            </div>
          ) : (
            <>
              <div className="hidden md:block overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50/50 dark:bg-[#060608] text-xs font-medium text-slate-500 dark:text-zinc-400">
                      <th className="py-2 pl-4 pr-3">Blocklist Provider</th>
                      <th className="py-2 px-3">Category</th>
                      <th className="py-2 px-3">Status</th>
                      <th className="py-2 pl-3 pr-4 text-right">Return Code</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs">
                    {dnsbl.checks
                      .filter((bl) => bl.status !== 'unavailable')
                      .map((bl) => (
                        <tr
                          key={bl.zone}
                          className="hover:bg-slate-50/80 dark:hover:bg-zinc-900/70 transition-colors"
                        >
                          <td className="py-2 pl-4 pr-3">
                            <div className="font-medium text-slate-900 dark:text-zinc-100">
                              {bl.provider}
                            </div>
                            <div className="font-mono text-[11px] text-slate-400 dark:text-zinc-500">
                              {bl.zone}
                            </div>
                          </td>
                          <td className="py-2 px-3 text-slate-600 dark:text-zinc-400">
                            {bl.category}
                          </td>
                          <td className="py-2 px-3 whitespace-nowrap">
                            {bl.status === 'listed' ? (
                              <span className="inline-flex items-center gap-1.5 font-medium text-red-700 dark:text-red-400">
                                <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                                Listed
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-400">
                                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                                Not Listed
                              </span>
                            )}
                          </td>
                          <td className="py-2 pl-3 pr-4 text-right font-mono text-slate-600 dark:text-zinc-400 tabular-nums">
                            {bl.responseCodes.length > 0 ? bl.responseCodes.join(', ') : '—'}
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>

              {/* Mobile DNSBL Card Stack */}
              <div className="md:hidden divide-y divide-slate-200 dark:divide-zinc-800/80">
                {dnsbl.checks
                  .filter((bl) => bl.status !== 'unavailable')
                  .map((bl) => (
                    <div key={bl.zone} className="p-3.5 space-y-1 text-xs">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <p className="font-medium text-slate-900 dark:text-zinc-100">
                            {bl.provider}
                          </p>
                          <p className="font-mono text-[11px] text-slate-400 dark:text-zinc-500 break-all">
                            {bl.zone}
                          </p>
                        </div>
                        {bl.status === 'listed' ? (
                          <span className="inline-flex items-center gap-1 font-medium text-red-700 dark:text-red-400 shrink-0">
                            <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                            Listed
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 font-medium text-emerald-700 dark:text-emerald-400 shrink-0">
                            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                            Clean
                          </span>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-zinc-400">
                        <span>{bl.category}</span>
                        {bl.responseCodes.length > 0 && (
                          <span className="font-mono tabular-nums">
                            Code: {bl.responseCodes.join(', ')}
                          </span>
                        )}
                      </div>
                    </div>
                  ))}
              </div>
            </>
          )}
        </div>
      </div>

      {/* AlienVault OTX Validations */}
      {otx.validations.length > 0 && (
        <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] px-4 py-3 space-y-2">
          <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
            OTX Context &amp; Allowlist Validations
          </h3>
          <ul className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs">
            {otx.validations.map((val, idx) => (
              <li
                key={`${val.source}-${idx}`}
                className="py-1.5 first:pt-0 last:pb-0 flex flex-wrap gap-x-2 text-slate-600 dark:text-zinc-400"
              >
                <span className="font-medium text-slate-900 dark:text-zinc-100">{val.name}</span>
                <span aria-hidden="true">·</span>
                <span>{val.message}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono text-slate-500">{val.source}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* AlienVault OTX Threat Pulses — only shown when OTX returned live data */}
      {otx.available && (
        <div className="space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
            <div>
              <div className="flex items-center gap-3">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
                  AlienVault OTX Threat Pulses
                </h3>
                {isSafeExternalUrl(otx.otxUrl) && !isPrivateOrReserved && (
                  <a
                    href={otx.otxUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
                  >
                    <span>Open in OTX</span>
                    <ExternalLink className="w-3 h-3" aria-hidden="true" />
                  </a>
                )}
              </div>
              <p className="text-xs text-slate-500 dark:text-zinc-400">
                {otx.pulseCount > 0
                  ? `${otx.pulseCount} community and researcher threat report${otx.pulseCount === 1 ? '' : 's'} referencing this IP${otx.malwareCount > 0 ? ` · ${otx.malwareCount} malware samples` : ''}`
                  : 'No threat intelligence pulses currently reference this indicator in AlienVault OTX'}
              </p>
            </div>

            {otx.pulses.length > 0 && (
              <div className="flex flex-wrap items-center gap-2">
                {tlpOptions.length > 2 && (
                  <div
                    className="inline-flex items-center p-0.5 rounded-lg bg-slate-100 dark:bg-[#060608] border border-slate-200 dark:border-zinc-800/80 overflow-x-auto no-scrollbar max-w-full"
                    role="tablist"
                    aria-label="Filter threat pulses by TLP"
                  >
                    {tlpOptions.map((tlp) => (
                      <button
                        key={tlp}
                        type="button"
                        role="tab"
                        aria-selected={tlpFilter === tlp}
                        onClick={() => setTlpFilter(tlp)}
                        className={`px-2.5 py-1.5 sm:py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                          tlpFilter === tlp
                            ? 'bg-white dark:bg-[#18181B] text-slate-900 dark:text-zinc-100 shadow-xs'
                            : 'text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-200'
                        }`}
                      >
                        {tlp === 'ALL' ? 'All TLP' : `TLP:${tlp}`}
                      </button>
                    ))}
                  </div>
                )}

                <div className="relative flex-1 sm:flex-initial min-w-[160px]">
                  <Search
                    className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                    aria-hidden="true"
                  />
                  <input
                    type="text"
                    value={pulseQuery}
                    onChange={(e) => setPulseQuery(e.target.value)}
                    placeholder="Search reports, malware..."
                    aria-label="Search threat pulses"
                    className="pl-8 pr-3 h-9 sm:h-8 text-xs rounded-md border border-slate-200 dark:border-zinc-800/80 bg-white dark:bg-[#050506] text-slate-900 dark:text-zinc-100 placeholder:text-slate-400 dark:placeholder:text-zinc-500 focus:outline-none focus:ring-2 focus:ring-sky-500/40 w-full sm:w-48"
                  />
                </div>
              </div>
            )}
          </div>

          <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
            {otx.pulses.length === 0 ? (
              <div className="px-6 py-7 text-center">
                <p className="text-sm font-medium text-slate-700 dark:text-zinc-300">
                  Zero AlienVault OTX threat pulses found for this IP.
                </p>
                <p className="text-xs text-slate-500 dark:text-zinc-400 mt-1">
                  No published indicator collections currently flag this IP in OTX.
                </p>
              </div>
            ) : filteredPulses.length === 0 ? (
              <div className="px-6 py-7 text-center text-sm text-slate-500 dark:text-zinc-400">
                No threat intelligence pulses match your search filter.
              </div>
            ) : (
              <>
                <div className="grid grid-cols-1 2xl:grid-cols-2 divide-y 2xl:divide-y-0 2xl:gap-px bg-slate-200 dark:bg-zinc-800/80">
                  {visiblePulses.map((pulse) => (
                    <article
                      key={pulse.id || pulse.name}
                      className="p-3.5 sm:px-4 sm:py-3.5 bg-white dark:bg-[#0A0A0C] hover:bg-slate-50/70 dark:hover:bg-zinc-900/70 transition-colors space-y-1.5"
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0 space-y-0.5">
                          <h4 className="text-sm font-semibold text-slate-900 dark:text-zinc-100 leading-snug">
                            {isSafeExternalUrl(pulse.url) ? (
                              <a
                                href={pulse.url}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="hover:text-sky-700 dark:hover:text-sky-400 hover:underline inline-flex items-center gap-1.5"
                              >
                                <span>{pulse.name}</span>
                                <ExternalLink className="w-3.5 h-3.5 shrink-0 opacity-60" aria-hidden="true" />
                              </a>
                            ) : (
                              pulse.name
                            )}
                          </h4>

                          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-slate-500 dark:text-zinc-400">
                            <span>By {pulse.author}</span>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono">TLP:{pulse.tlp}</span>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono tabular-nums">
                              Updated {formatDateShort(pulse.modified || pulse.created)}
                            </span>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono tabular-nums">
                              {pulse.indicatorCount.toLocaleString()} indicators
                            </span>
                          </div>
                        </div>

                        {(pulse.adversary || pulse.malwareFamilies.length > 0) && (
                          <div className="shrink-0 flex items-center gap-1 text-xs font-medium text-amber-700 dark:text-amber-400">
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                            <span className="whitespace-nowrap">Attributed</span>
                          </div>
                        )}
                      </div>

                      {pulse.description && (
                        <p className="text-xs text-slate-600 dark:text-zinc-300 leading-relaxed line-clamp-2">
                          {pulse.description}
                        </p>
                      )}

                      {(pulse.adversary ||
                        pulse.malwareFamilies.length > 0 ||
                        pulse.attackIds.length > 0 ||
                        pulse.tags.length > 0) && (
                        <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1 pt-0.5 text-[11px] text-slate-500 dark:text-zinc-400">
                          {pulse.adversary && (
                            <span>
                              <strong className="font-medium text-slate-700 dark:text-zinc-300">Adversary:</strong>{' '}
                              {pulse.adversary}
                            </span>
                          )}
                          {pulse.malwareFamilies.length > 0 && (
                            <span>
                              <strong className="font-medium text-slate-700 dark:text-zinc-300">Malware:</strong>{' '}
                              {pulse.malwareFamilies.join(', ')}
                            </span>
                          )}
                          {pulse.attackIds.length > 0 && (
                            <span className="font-mono">
                              <strong className="font-sans font-medium text-slate-700 dark:text-zinc-300">ATT&amp;CK:</strong>{' '}
                              {pulse.attackIds.slice(0, 6).join(' · ')}
                            </span>
                          )}
                          {pulse.tags.length > 0 && (
                            <span className="truncate max-w-full">
                              <strong className="font-medium text-slate-700 dark:text-zinc-300">Topics:</strong>{' '}
                              {pulse.tags.slice(0, 8).join(' · ')}
                            </span>
                          )}
                        </div>
                      )}
                    </article>
                  ))}
                </div>

                {filteredPulses.length > 12 && (
                  <div className="px-4 py-2.5 border-t border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] flex items-center justify-between text-xs">
                    <span className="text-slate-500 dark:text-zinc-400 font-mono tabular-nums">
                      Showing {visiblePulses.length} of {filteredPulses.length} loaded pulses
                    </span>
                    <button
                      type="button"
                      onClick={() => setShowAllPulses((prev) => !prev)}
                      className="font-medium text-sky-700 dark:text-sky-400 hover:underline cursor-pointer"
                    >
                      {showAllPulses ? 'Show fewer' : `Show all ${filteredPulses.length} pulses`}
                    </button>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
