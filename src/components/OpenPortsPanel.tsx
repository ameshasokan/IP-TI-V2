import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ExternalLink,
  Info,
  Search,
  ShieldAlert,
} from 'lucide-react';
import type {
  OpenPortEntry,
  ParsedCpe,
  PortExposure,
  VulnerabilityEntry,
} from '../types/threatIntel';
import { isSafeExternalUrl } from '../utils/formatters';

interface OpenPortsPanelProps {
  openPorts: OpenPortEntry[];
  cpes: ParsedCpe[];
  vulnerabilities: VulnerabilityEntry[];
  isPrivateOrReserved: boolean;
}

type ExposureFilter = 'all' | PortExposure;

export function OpenPortsPanel({
  openPorts,
  cpes,
  vulnerabilities,
  isPrivateOrReserved,
}: OpenPortsPanelProps) {
  const [exposureFilter, setExposureFilter] = useState<ExposureFilter>('all');
  const [portQuery, setPortQuery] = useState('');
  const [cveQuery, setCveQuery] = useState('');
  const [selectedYear, setSelectedYear] = useState<string>('all');
  const [showAllCves, setShowAllCves] = useState(false);

  const filteredPorts = useMemo(() => {
    const q = portQuery.trim().toLowerCase();
    return openPorts.filter((p) => {
      if (exposureFilter !== 'all' && p.exposure !== exposureFilter) return false;
      if (!q) return true;
      return (
        String(p.port).includes(q) ||
        p.service.toLowerCase().includes(q) ||
        p.category.toLowerCase().includes(q) ||
        p.note.toLowerCase().includes(q)
      );
    });
  }, [openPorts, exposureFilter, portQuery]);

  const cveYears = useMemo(() => {
    const set = new Set<number>();
    for (const v of vulnerabilities) {
      if (v.year) set.add(v.year);
    }
    return Array.from(set).sort((a, b) => b - a);
  }, [vulnerabilities]);

  const filteredCves = useMemo(() => {
    const q = cveQuery.trim().toUpperCase();
    return vulnerabilities.filter((v) => {
      if (selectedYear !== 'all' && String(v.year) !== selectedYear) return false;
      if (!q) return true;
      return v.cveId.includes(q);
    });
  }, [vulnerabilities, cveQuery, selectedYear]);

  const visibleCves = showAllCves ? filteredCves : filteredCves.slice(0, 30);

  const exposureCounts = useMemo(
    () => ({
      all: openPorts.length,
      high: openPorts.filter((p) => p.exposure === 'high').length,
      elevated: openPorts.filter((p) => p.exposure === 'elevated').length,
      standard: openPorts.filter((p) => p.exposure === 'standard').length,
    }),
    [openPorts]
  );

  return (
    <section aria-labelledby="section-ports" className="space-y-5">
      {/* Open Ports & Services */}
      <div className="space-y-3.5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
          <div>
            <h2
              id="section-ports"
              className="text-base font-semibold tracking-tight text-slate-900 dark:text-zinc-100"
            >
              Open Ports &amp; Exposed Services
            </h2>
            <p className="text-xs text-slate-500 dark:text-zinc-400 mt-0.5">
              Externally observable ports, protocols, and exposure profiles from Shodan InternetDB
            </p>
          </div>

          {openPorts.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <div
                className="inline-flex items-center p-0.5 rounded-lg bg-slate-100 dark:bg-[#060608] border border-slate-200 dark:border-zinc-800/80 overflow-x-auto no-scrollbar max-w-full"
                role="tablist"
                aria-label="Filter ports by exposure level"
              >
                {(
                  [
                    ['all', `All (${exposureCounts.all})`],
                    ['high', `High (${exposureCounts.high})`],
                    ['elevated', `Elevated (${exposureCounts.elevated})`],
                    ['standard', `Standard (${exposureCounts.standard})`],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    role="tab"
                    aria-selected={exposureFilter === key}
                    onClick={() => setExposureFilter(key)}
                    className={`px-2.5 py-1.5 sm:py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      exposureFilter === key
                        ? 'bg-white dark:bg-[#18181B] text-slate-900 dark:text-zinc-100 shadow-xs'
                        : 'text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-200'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <div className="relative flex-1 sm:flex-initial min-w-[140px]">
                <Search
                  className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  value={portQuery}
                  onChange={(e) => setPortQuery(e.target.value)}
                  placeholder="Filter ports..."
                  aria-label="Filter open ports"
                  className="pl-8 pr-3 h-9 sm:h-8 text-xs rounded-md border border-slate-200 dark:border-zinc-800/80 bg-white dark:bg-[#050506] text-slate-900 dark:text-zinc-100 placeholder:text-slate-400 dark:placeholder:text-zinc-500 focus:outline-none focus:ring-2 focus:ring-sky-500/40 w-full sm:w-40"
                />
              </div>
            </div>
          )}
        </div>

        <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
          {openPorts.length === 0 ? (
            <div className="px-6 py-7 text-center">
              <p className="text-sm font-medium text-slate-700 dark:text-zinc-300">
                {isPrivateOrReserved
                  ? 'Port telemetry is not available for private or reserved IP ranges.'
                  : 'No open ports indexed in Shodan InternetDB for this IP.'}
              </p>
              <p className="text-xs text-slate-500 dark:text-zinc-400 mt-1">
                {isPrivateOrReserved
                  ? 'Internal addresses cannot be observed from public internet scanners.'
                  : 'This host may drop unsolicited probes, sit behind a firewall, or operate as an outbound-only endpoint.'}
              </p>
            </div>
          ) : filteredPorts.length === 0 ? (
            <div className="px-6 py-7 text-center">
              <p className="text-sm text-slate-600 dark:text-zinc-400">
                No open ports match the active filter.
              </p>
            </div>
          ) : (
            <>
              <div className="hidden md:block overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] text-xs font-medium text-slate-500 dark:text-zinc-400">
                      <th className="py-2 pl-4 pr-3 text-right w-24">Port</th>
                      <th className="py-2 px-3 w-24">Protocol</th>
                      <th className="py-2 px-3 w-36">Service</th>
                      <th className="py-2 px-3 w-36">Category</th>
                      <th className="py-2 px-3 w-32">Exposure</th>
                      <th className="py-2 pl-3 pr-4">Analyst Note</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs">
                    {filteredPorts.map((item) => (
                      <tr
                        key={item.port}
                        className="hover:bg-slate-50/80 dark:hover:bg-zinc-900/70 transition-colors"
                      >
                        <td className="py-2 pl-4 pr-3 text-right font-mono font-semibold text-slate-900 dark:text-zinc-100 tabular-nums">
                          {item.port}
                        </td>
                        <td className="py-2 px-3 font-mono text-slate-600 dark:text-zinc-400">
                          {item.protocol}
                        </td>
                        <td className="py-2 px-3 font-medium text-slate-900 dark:text-zinc-100 whitespace-nowrap">
                          {item.service}
                        </td>
                        <td className="py-2 px-3 text-slate-600 dark:text-zinc-400 whitespace-nowrap">
                          {item.category}
                        </td>
                        <td className="py-2 px-3 whitespace-nowrap">
                          {item.exposure === 'high' ? (
                            <span className="inline-flex items-center gap-1.5 font-medium text-red-700 dark:text-red-400">
                              <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                              High
                            </span>
                          ) : item.exposure === 'elevated' ? (
                            <span className="inline-flex items-center gap-1.5 font-medium text-amber-700 dark:text-amber-400">
                              <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                              Elevated
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1.5 font-medium text-slate-600 dark:text-zinc-400">
                              <Info className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                              Standard
                            </span>
                          )}
                        </td>
                        <td className="py-2 pl-3 pr-4 text-slate-600 dark:text-zinc-400">
                          {item.note}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {/* Mobile Stacked Cards */}
              <div className="md:hidden divide-y divide-slate-200 dark:divide-zinc-800/80">
                {filteredPorts.map((item) => (
                  <div key={item.port} className="p-3.5 space-y-1 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="font-mono font-semibold text-slate-900 dark:text-zinc-100 tabular-nums">
                          {item.port}/{item.protocol}
                        </span>
                        <span className="font-medium text-slate-800 dark:text-zinc-200 truncate">
                          {item.service}
                        </span>
                      </div>
                      {item.exposure === 'high' ? (
                        <span className="inline-flex items-center gap-1 font-medium text-red-700 dark:text-red-400 shrink-0">
                          <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                          High
                        </span>
                      ) : item.exposure === 'elevated' ? (
                        <span className="inline-flex items-center gap-1 font-medium text-amber-700 dark:text-amber-400 shrink-0">
                          <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                          Elevated
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 font-medium text-slate-600 dark:text-zinc-400 shrink-0">
                          <Info className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                          Standard
                        </span>
                      )}
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-zinc-400">
                      {item.category} · {item.note}
                    </p>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      </div>

      {/* Detected Software Stack (CPEs) */}
      {cpes.length > 0 && (
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
              Observed Software Fingerprints (CPE)
            </h3>
            <p className="text-xs text-slate-500 dark:text-zinc-400">
              {cpes.length} Common Platform Enumeration identifier{cpes.length === 1 ? '' : 's'} detected in service banners
            </p>
          </div>
          <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
            <div className="hidden md:block overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] text-xs font-medium text-slate-500 dark:text-zinc-400">
                    <th className="py-2 pl-4 pr-3">Vendor</th>
                    <th className="py-2 px-3">Product</th>
                    <th className="py-2 px-3">Version</th>
                    <th className="py-2 px-3">Type</th>
                    <th className="py-2 pl-3 pr-4">CPE Identifier</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs">
                  {cpes.map((cpe) => (
                    <tr
                      key={cpe.raw}
                      className="hover:bg-slate-50/80 dark:hover:bg-zinc-900/70 transition-colors"
                    >
                      <td className="py-2 pl-4 pr-3 font-medium text-slate-900 dark:text-zinc-100 whitespace-nowrap">
                        {cpe.vendor}
                      </td>
                      <td className="py-2 px-3 text-slate-800 dark:text-zinc-200 whitespace-nowrap">
                        {cpe.product}
                      </td>
                      <td className="py-2 px-3 font-mono text-slate-700 dark:text-zinc-300">
                        {cpe.version ?? 'Unspecified'}
                      </td>
                      <td className="py-2 px-3 text-slate-500 dark:text-zinc-400 whitespace-nowrap">
                        {cpe.part}
                      </td>
                      <td className="py-2 pl-3 pr-4 font-mono text-slate-500 dark:text-zinc-400 truncate max-w-md">
                        {cpe.raw}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Mobile CPE Cards */}
            <div className="md:hidden divide-y divide-slate-200 dark:divide-zinc-800/80">
              {cpes.map((cpe) => (
                <div key={cpe.raw} className="p-3.5 space-y-1 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-900 dark:text-zinc-100">
                      {cpe.vendor} {cpe.product}
                    </span>
                    <span className="font-mono text-slate-700 dark:text-zinc-300 shrink-0">
                      {cpe.version ?? 'Unspecified'}
                    </span>
                  </div>
                  <p className="font-mono text-[11px] text-slate-500 dark:text-zinc-400 break-all">
                    {cpe.part} · {cpe.raw}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Known Vulnerabilities (CVEs) */}
      <div className="space-y-2.5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
              Associated Vulnerabilities (CVEs)
            </h3>
            <p className="text-xs text-slate-500 dark:text-zinc-400">
              {vulnerabilities.length > 0
                ? `${vulnerabilities.length} CVE identifier${vulnerabilities.length === 1 ? '' : 's'} mapped to observed banner versions; verify patch backports before escalating`
                : 'No CVEs currently mapped to this IP in Shodan InternetDB'}
            </p>
          </div>

          {vulnerabilities.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={selectedYear}
                onChange={(e) => {
                  setSelectedYear(e.target.value);
                  setShowAllCves(false);
                }}
                aria-label="Filter CVEs by year"
                className="px-2.5 h-9 sm:h-8 text-xs rounded-md border border-slate-200 dark:border-zinc-800/80 bg-white dark:bg-[#050506] text-slate-800 dark:text-zinc-200 focus:outline-none focus:ring-2 focus:ring-sky-500/40"
              >
                <option value="all">All Years ({vulnerabilities.length})</option>
                {cveYears.map((yr) => (
                  <option key={yr} value={String(yr)}>
                    {yr}
                  </option>
                ))}
              </select>

              <div className="relative flex-1 sm:flex-initial min-w-[140px]">
                <Search
                  className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  value={cveQuery}
                  onChange={(e) => setCveQuery(e.target.value)}
                  placeholder="Search CVE..."
                  aria-label="Search CVE identifiers"
                  className="pl-8 pr-3 h-9 sm:h-8 text-xs rounded-md border border-slate-200 dark:border-zinc-800/80 bg-white dark:bg-[#050506] text-slate-900 dark:text-zinc-100 placeholder:text-slate-400 dark:placeholder:text-zinc-500 focus:outline-none focus:ring-2 focus:ring-sky-500/40 w-full sm:w-40"
                />
              </div>
            </div>
          )}
        </div>

        {vulnerabilities.length > 0 && (
          <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
            {filteredCves.length === 0 ? (
              <div className="px-6 py-7 text-center text-sm text-slate-500 dark:text-zinc-400">
                No CVEs match your filter criteria.
              </div>
            ) : (
              <>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-5 divide-y sm:divide-y-0 sm:gap-px bg-slate-200 dark:bg-zinc-800/80">
                  {visibleCves.map((vuln) => (
                    <div
                      key={vuln.cveId}
                      className="flex items-center justify-between gap-2 px-3.5 py-2 bg-white dark:bg-[#0A0A0C] hover:bg-slate-50 dark:hover:bg-zinc-900/70 transition-colors"
                    >
                      <div className="min-w-0 truncate">
                        <span className="font-mono text-xs font-medium text-slate-900 dark:text-zinc-100 tabular-nums">
                          {vuln.cveId}
                        </span>
                      </div>
                      {isSafeExternalUrl(vuln.nvdUrl) && (
                        <a
                          href={vuln.nvdUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
                        >
                          <span>NVD</span>
                          <ExternalLink className="w-3 h-3" aria-hidden="true" />
                        </a>
                      )}
                    </div>
                  ))}
                </div>

                {filteredCves.length > 30 && (
                  <div className="px-4 py-2.5 border-t border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] flex items-center justify-between text-xs">
                    <span className="text-slate-500 dark:text-zinc-400 font-mono tabular-nums">
                      Showing {visibleCves.length} of {filteredCves.length} CVEs
                    </span>
                    <button
                      type="button"
                      onClick={() => setShowAllCves((prev) => !prev)}
                      className="font-medium text-sky-700 dark:text-sky-400 hover:underline cursor-pointer"
                    >
                      {showAllCves ? 'Show fewer' : `Show all ${filteredCves.length} CVEs`}
                    </button>
                  </div>
                )}
              </>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
