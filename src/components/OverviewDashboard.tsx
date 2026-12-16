import { useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Info,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { IpIntelligenceReport, ProviderVerdict } from '../types/threatIntel';
import {
  formatCoordinates,
  formatDateShort,
  formatLocalTimeInZone,
  isSafeExternalUrl,
} from '../utils/formatters';
import { CountryFlag } from './CountryFlag';
import { CompanyIcon } from './CompanyIcon';

export type OverviewTargetSection =
  | 'privacy'
  | 'threats'
  | 'ports'
  | 'geolocation'
  | 'incident_osint';

interface OverviewDashboardProps {
  report: IpIntelligenceReport;
  onNavigate: (section: OverviewTargetSection) => void;
  onEscalateCase?: (report: IpIntelligenceReport) => void;
}

function getVerdictStyle(verdict: ProviderVerdict) {
  switch (verdict) {
    case 'malicious':
      return {
        label: 'Malicious',
        textClass: 'text-red-700 dark:text-red-400',
      };
    case 'suspicious':
      return {
        label: 'Suspicious',
        textClass: 'text-amber-700 dark:text-amber-400',
      };
    case 'benign':
      return {
        label: 'Benign',
        textClass: 'text-emerald-700 dark:text-emerald-400',
      };
    case 'clean':
      return {
        label: 'Clean',
        textClass: 'text-emerald-700 dark:text-emerald-400',
      };
    default:
      return {
        label: 'Unobserved',
        textClass: 'text-slate-500 dark:text-zinc-400',
      };
  }
}

export function OverviewDashboard({
  report,
  onNavigate,
  onEscalateCase,
}: OverviewDashboardProps) {
  const [copiedField, setCopiedField] = useState<string | null>(null);

  const handleCopy = async (field: string, value: string | null) => {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(field);
      setTimeout(() => setCopiedField(null), 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  const {
    privacy,
    reputation,
    geolocation,
    network,
    openPorts,
    cpes,
    vulnerabilities,
    threatReports,
    sources,
  } = report;

  const privacyFlags: Array<{
    label: string;
    detail: string;
    active: boolean;
    tone: 'alert' | 'warn' | 'info';
  }> = [
    { label: 'VPN', detail: privacy.vpnOperator?.name ?? 'Commercial VPN tunnel', active: privacy.isVpn, tone: 'warn' },
    { label: 'Proxy', detail: 'Open or residential proxy', active: privacy.isProxy, tone: 'warn' },
    { label: 'Tor Exit', detail: 'Tor onion exit node', active: privacy.isTor, tone: 'alert' },
    { label: 'Relay', detail: 'Private relay network', active: privacy.isRelay, tone: 'info' },
    { label: 'Hosting', detail: 'Datacenter / cloud ASN', active: privacy.isHosting, tone: 'info' },
    { label: 'Anycast', detail: 'Globally routed prefix', active: privacy.isAnycast, tone: 'info' },
  ];

  const riskScore = reputation.riskScore;
  const barWidth = riskScore !== null ? Math.max(2, Math.min(100, riskScore)) : 0;
  const barTone =
    riskScore === null
      ? 'bg-slate-300 dark:bg-zinc-700'
      : riskScore >= 60
      ? 'bg-red-600 dark:bg-red-500'
      : riskScore >= 30
      ? 'bg-amber-500 dark:bg-amber-400'
      : 'bg-emerald-600 dark:bg-emerald-500';

  const riskTextTone =
    riskScore === null
      ? 'text-slate-600 dark:text-zinc-400'
      : riskScore >= 60
      ? 'text-red-700 dark:text-red-400'
      : riskScore >= 30
      ? 'text-amber-700 dark:text-amber-400'
      : 'text-emerald-700 dark:text-emerald-400';

  const verdictPriority: Record<ProviderVerdict, number> = {
    malicious: 0,
    suspicious: 1,
    benign: 2,
    clean: 3,
    unobserved: 4,
    unconfigured: 5,
  };
  const liveEngines = threatReports.providers
    .filter((p) => p.status === 'live')
    .slice()
    .sort((a, b) => verdictPriority[a.verdict] - verdictPriority[b.verdict]);
  const flaggedEngines = liveEngines.filter(
    (p) => p.verdict === 'malicious' || p.verdict === 'suspicious'
  );

  const exposurePriority: Record<'high' | 'elevated' | 'standard', number> = {
    high: 0,
    elevated: 1,
    standard: 2,
  };
  const prioritizedPorts = openPorts
    .slice()
    .sort((a, b) => exposurePriority[a.exposure] - exposurePriority[b.exposure] || a.port - b.port);

  const listedDnsbl = threatReports.dnsbl.checks.filter((c) => c.status === 'listed');
  const listedCommunity = threatReports.communityFeeds.filter((f) => f.listed);
  const activeSources = sources.filter((s) => s.ok);

  const locationLine =
    [
      geolocation.city,
      geolocation.region && geolocation.regionCode
        ? `${geolocation.region} (${geolocation.regionCode})`
        : geolocation.region,
      geolocation.country,
    ]
      .filter(Boolean)
      .join(', ') ||
    (report.isPrivateOrReserved ? 'Local / Reserved Range' : 'Unavailable');

  const coordString =
    geolocation.latitude !== null && geolocation.longitude !== null
      ? `${geolocation.latitude.toFixed(4)}, ${geolocation.longitude.toFixed(4)}`
      : null;

  const googleMapsUrl =
    geolocation.latitude !== null && geolocation.longitude !== null
      ? `https://www.google.com/maps?q=${geolocation.latitude.toFixed(5)},${geolocation.longitude.toFixed(5)}`
      : null;

  const localTime = formatLocalTimeInZone(geolocation.timezoneId);

  return (
    <div className="space-y-6">
      {/* Row 1: Threat Engine Consensus Table & Privacy + Reputation */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Left: Threat Engine Consensus Matrix (single-level hairline table) */}
        <section
          aria-labelledby="ov-engines"
          className="lg:col-span-7 rounded-2xl border border-slate-200/85 dark:border-zinc-800/80 bg-white dark:bg-[#0B0C0F] flex flex-col overflow-hidden"
        >
          <div className="flex items-center justify-between gap-4 px-5 py-4 border-b border-slate-100 dark:border-zinc-800/80">
            <div className="min-w-0">
              <h2
                id="ov-engines"
                className="text-sm font-semibold tracking-tight text-slate-900 dark:text-zinc-100"
              >
                Threat Engine Consensus
              </h2>
              <p className="text-xs text-slate-500 dark:text-zinc-400 mt-0.5 tabular-nums">
                {report.isPrivateOrReserved
                  ? 'Skipped for private or reserved address space'
                  : `${liveEngines.length} live engines · ${flaggedEngines.length} flagged · ${liveEngines.length - flaggedEngines.length} clean or benign`}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('threats')}
              className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:text-sky-900 dark:hover:text-sky-300 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>Full Matrix</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>

          {report.isPrivateOrReserved ? (
            <div className="px-5 py-8 text-sm text-slate-500 dark:text-zinc-400 flex-1 flex items-center">
              External threat intelligence engines are intentionally skipped for RFC reserved and private IP ranges.
            </div>
          ) : liveEngines.length === 0 ? (
            <div className="px-5 py-8 text-sm text-slate-500 dark:text-zinc-400 flex-1 flex items-center">
              No live threat engines responded for this lookup.
            </div>
          ) : (
            <div className="overflow-x-auto flex-1">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-100 dark:border-zinc-800/80 text-[11.5px] font-medium text-slate-500 dark:text-zinc-400">
                    <th className="py-2.5 pl-5 pr-3 font-medium">Engine</th>
                    <th className="py-2.5 px-3 font-medium">Verdict</th>
                    <th className="py-2.5 pl-3 pr-5 font-medium text-right">Reported Signal</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-zinc-800/70 text-[13px]">
                  {liveEngines.map((engine) => {
                    const st = getVerdictStyle(engine.verdict);
                    return (
                      <tr
                        key={engine.id}
                        className="hover:bg-slate-50/80 dark:hover:bg-zinc-900/40 transition-colors"
                      >
                        <td className="py-2.5 pl-5 pr-3 font-medium text-slate-900 dark:text-zinc-100 whitespace-nowrap">
                          {isSafeExternalUrl(engine.lookupUrl) ? (
                            <a
                              href={engine.lookupUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1.5 hover:text-sky-700 dark:hover:text-sky-400 transition-colors"
                            >
                              <span>{engine.name}</span>
                              <ExternalLink className="w-3 h-3 text-slate-400 dark:text-zinc-500" aria-hidden="true" />
                            </a>
                          ) : (
                            engine.name
                          )}
                        </td>
                        <td className={`py-2.5 px-3 font-medium whitespace-nowrap ${st.textClass}`}>
                          {st.label}
                        </td>
                        <td className="py-2.5 pl-3 pr-5 text-right font-mono text-xs text-slate-700 dark:text-zinc-300 tabular-nums whitespace-nowrap">
                          {engine.score ?? engine.summary}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Right: Reputation Risk & Privacy Matrix (open hairline rows, zero nested cards) */}
        <section
          aria-labelledby="ov-privacy"
          className="lg:col-span-5 rounded-2xl border border-slate-200/85 dark:border-zinc-800/80 bg-white dark:bg-[#0B0C0F] flex flex-col overflow-hidden"
        >
          <div className="flex items-center justify-between gap-4 px-5 py-4 border-b border-slate-100 dark:border-zinc-800/80">
            <div className="min-w-0">
              <h2
                id="ov-privacy"
                className="text-sm font-semibold tracking-tight text-slate-900 dark:text-zinc-100"
              >
                Privacy &amp; Reputation
              </h2>
              <p
                className={`text-xs font-medium mt-0.5 ${
                  privacy.isAnonymous
                    ? 'text-amber-700 dark:text-amber-400'
                    : 'text-emerald-700 dark:text-emerald-400'
                }`}
              >
                {privacy.isAnonymous ? 'Anonymizer Detected' : 'Direct / Standard Connection'}
                <span className="text-slate-400 dark:text-zinc-600 font-normal"> · </span>
                <span className="text-slate-500 dark:text-zinc-400 font-normal">
                  {privacy.usageType ?? 'Residential / ISP'}
                </span>
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('privacy')}
              className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:text-sky-900 dark:hover:text-sky-300 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>Details</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>

          <div className="px-5 py-4 border-b border-slate-100 dark:border-zinc-800/80 space-y-2.5">
            <div className="flex items-baseline justify-between gap-4">
              <div className="flex items-baseline gap-1.5">
                <span className={`text-3xl font-bold font-mono tabular-nums tracking-tight ${riskTextTone}`}>
                  {riskScore !== null ? riskScore : '—'}
                </span>
                <span className="text-xs font-mono text-slate-500 dark:text-zinc-400">/ 100 risk</span>
              </div>
              <span className={`text-xs font-semibold capitalize ${riskTextTone}`}>
                {reputation.riskLevel === 'unknown' ? 'Unscored' : `${reputation.riskLevel} Risk`}
              </span>
            </div>
            <div
              className="h-2 w-full rounded-full bg-slate-100 dark:bg-zinc-800/80 overflow-hidden"
              role="progressbar"
              aria-valuenow={riskScore ?? 0}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label="IP reputation risk score"
            >
              <div
                className={`h-full rounded-full transition-all duration-300 ${barTone}`}
                style={{ width: `${barWidth}%` }}
              />
            </div>
            <p className="text-[11.5px] text-slate-500 dark:text-zinc-400 truncate">
              {reputation.riskSource ? `Scored by ${reputation.riskSource}` : 'No composite risk sources available'}
            </p>
          </div>

          <dl className="divide-y divide-slate-100 dark:divide-zinc-800/70 text-[13px] flex-1">
            {privacyFlags.map((flag) => {
              const Icon = flag.active
                ? flag.tone === 'alert'
                  ? ShieldAlert
                  : flag.tone === 'warn'
                  ? AlertTriangle
                  : Info
                : CheckCircle2;
              const statusTone = flag.active
                ? flag.tone === 'alert'
                  ? 'text-red-700 dark:text-red-400 font-semibold'
                  : flag.tone === 'warn'
                  ? 'text-amber-700 dark:text-amber-400 font-semibold'
                  : 'text-sky-700 dark:text-sky-400 font-medium'
                : 'text-slate-500 dark:text-zinc-400';

              return (
                <div
                  key={flag.label}
                  className="flex items-center justify-between gap-4 px-5 py-2.5"
                >
                  <dt className="min-w-0 flex items-baseline gap-2">
                    <span className="font-medium text-slate-900 dark:text-zinc-100">
                      {flag.label}
                    </span>
                    <span className="text-xs text-slate-500 dark:text-zinc-500 truncate hidden sm:inline">
                      {flag.detail}
                    </span>
                  </dt>
                  <dd className={`inline-flex items-center gap-1.5 text-xs shrink-0 ${statusTone}`}>
                    <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                    <span>{flag.active ? 'Detected' : 'No'}</span>
                  </dd>
                </div>
              );
            })}
          </dl>

          {privacy.vpnOperator && (
            <div className="px-5 py-3 border-t border-slate-100 dark:border-zinc-800/80 bg-slate-50/60 dark:bg-[#08090C] flex items-center justify-between gap-3 text-xs">
              <span className="inline-flex items-center gap-2 min-w-0 truncate text-slate-700 dark:text-zinc-300">
                <CompanyIcon name={privacy.vpnOperator.name} className="w-4 h-4" />
                <span className="truncate font-medium">
                  {privacy.vpnOperator.name}
                  {privacy.vpnOperator.loggingPolicy ? ` · ${privacy.vpnOperator.loggingPolicy} logs` : ''}
                </span>
              </span>
              {isSafeExternalUrl(privacy.vpnOperator.url) && (
                <a
                  href={privacy.vpnOperator.url!}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
                >
                  <span>Operator</span>
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </a>
              )}
            </div>
          )}
        </section>
      </div>

      {/* Row 2: Geolocation & Routing + Blocklists & Threat Feeds */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Geolocation & Routing */}
        <section
          aria-labelledby="ov-geo-net"
          className="lg:col-span-6 rounded-2xl border border-slate-200/85 dark:border-zinc-800/80 bg-white dark:bg-[#0B0C0F] flex flex-col overflow-hidden"
        >
          <div className="flex items-center justify-between gap-4 px-5 py-4 border-b border-slate-100 dark:border-zinc-800/80">
            <h2
              id="ov-geo-net"
              className="text-sm font-semibold tracking-tight text-slate-900 dark:text-zinc-100"
            >
              Geolocation &amp; Network Routing
            </h2>
            <button
              type="button"
              onClick={() => onNavigate('geolocation')}
              className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:text-sky-900 dark:hover:text-sky-300 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>Map &amp; DNS</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>

          <dl className="divide-y divide-slate-100 dark:divide-zinc-800/70 text-[13px] flex-1">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4 px-5 py-3">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Location</dt>
              <dd className="flex items-center sm:justify-end gap-2 font-medium text-slate-900 dark:text-zinc-100 min-w-0 text-left sm:text-right">
                {geolocation.countryCode && (
                  <CountryFlag
                    countryCode={geolocation.countryCode}
                    countryName={geolocation.country}
                  />
                )}
                <span className="break-words">
                  {locationLine}
                  {geolocation.postal ? ` · ${geolocation.postal}` : ''}
                </span>
              </dd>
            </div>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4 px-5 py-3">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Coordinates</dt>
              <dd className="flex items-center gap-2 min-w-0">
                <span className="font-mono text-xs text-slate-800 dark:text-zinc-200 tabular-nums">
                  {formatCoordinates(geolocation.latitude, geolocation.longitude)}
                </span>
                {coordString && (
                  <>
                    <button
                      type="button"
                      onClick={() => void handleCopy('coords', coordString)}
                      aria-label="Copy coordinates"
                      title="Copy coordinates"
                      className="p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-zinc-200 transition-colors cursor-pointer"
                    >
                      {copiedField === 'coords' ? (
                        <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                    {googleMapsUrl && isSafeExternalUrl(googleMapsUrl) && (
                      <a
                        href={googleMapsUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        aria-label="Open coordinates in Google Maps"
                        title="Open in Google Maps"
                        className="p-1 rounded text-sky-700 dark:text-sky-400 hover:text-sky-900 dark:hover:text-sky-300 transition-colors"
                      >
                        <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                      </a>
                    )}
                  </>
                )}
              </dd>
            </div>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4 px-5 py-3">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Timezone</dt>
              <dd className="font-mono text-xs text-slate-800 dark:text-zinc-200 tabular-nums text-left sm:text-right">
                {geolocation.timezoneId
                  ? `${geolocation.timezoneId}${geolocation.timezoneAbbr ? ` (${geolocation.timezoneAbbr}${geolocation.timezoneUtcOffset ? ` ${geolocation.timezoneUtcOffset}` : ''})` : ''}${localTime !== '—' ? ` · ${localTime}` : ''}`
                  : '—'}
              </dd>
            </div>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4 px-5 py-3">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">ASN &amp; Organization</dt>
              <dd className="flex items-center sm:justify-end gap-2 font-medium text-slate-900 dark:text-zinc-100 min-w-0 text-left sm:text-right">
                {(network.org || network.isp) && (
                  <CompanyIcon
                    name={network.org ?? network.isp}
                    domain={network.domain}
                    className="w-3.5 h-3.5"
                  />
                )}
                <span className="break-words">
                  {network.asn ? `${network.asn} · ` : ''}
                  {network.org ?? network.isp ?? 'Unavailable'}
                </span>
              </dd>
            </div>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4 px-5 py-3">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">BGP Prefix</dt>
              <dd className="font-mono text-xs text-slate-800 dark:text-zinc-200 tabular-nums text-left sm:text-right break-all">
                {network.announcedPrefix ?? '—'}
                {network.domain ? ` · ${network.domain}` : ''}
              </dd>
            </div>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4 px-5 py-3">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Reverse DNS (PTR)</dt>
              <dd className="font-mono text-xs text-slate-700 dark:text-zinc-300 text-left sm:text-right break-all">
                {network.hostnames.length > 0
                  ? network.hostnames.slice(0, 2).join(', ') +
                    (network.hostnames.length > 2 ? ` +${network.hostnames.length - 2}` : '')
                  : 'No PTR / hostname'}
              </dd>
            </div>
          </dl>
        </section>

        {/* Blocklists, Feeds & Threat Pulses */}
        <section
          aria-labelledby="ov-blocklists"
          className="lg:col-span-6 rounded-2xl border border-slate-200/85 dark:border-zinc-800/80 bg-white dark:bg-[#0B0C0F] flex flex-col overflow-hidden"
        >
          <div className="flex items-center justify-between gap-4 px-5 py-4 border-b border-slate-100 dark:border-zinc-800/80">
            <h2
              id="ov-blocklists"
              className="text-sm font-semibold tracking-tight text-slate-900 dark:text-zinc-100"
            >
              Blocklists, Feeds &amp; Threat Pulses
            </h2>
            <button
              type="button"
              onClick={() => onNavigate('threats')}
              className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:text-sky-900 dark:hover:text-sky-300 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>View Reports</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>

          <dl className="divide-y divide-slate-100 dark:divide-zinc-800/70 text-[13px] flex-1">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4 px-5 py-3">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">DNSBL Blocklists</dt>
              <dd
                className={`text-left sm:text-right font-medium tabular-nums break-words ${
                  listedDnsbl.length > 0
                    ? 'text-red-700 dark:text-red-400 font-semibold'
                    : 'text-emerald-700 dark:text-emerald-400'
                }`}
              >
                {report.isPrivateOrReserved
                  ? 'Skipped'
                  : listedDnsbl.length > 0
                  ? `${listedDnsbl.length} listed (${listedDnsbl.map((d) => d.provider).join(', ')})`
                  : `Clean · 0 of ${threatReports.dnsbl.checked} listed`}
              </dd>
            </div>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4 px-5 py-3">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Botnet / C2 Feeds</dt>
              <dd
                className={`text-left sm:text-right font-medium break-words ${
                  listedCommunity.length > 0
                    ? 'text-red-700 dark:text-red-400 font-semibold'
                    : 'text-emerald-700 dark:text-emerald-400'
                }`}
              >
                {report.isPrivateOrReserved
                  ? 'Skipped'
                  : listedCommunity.length > 0
                  ? listedCommunity.map((f) => f.feed).join(', ')
                  : 'Not listed in Feodo or CINS Army'}
              </dd>
            </div>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4 px-5 py-3">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Abuse Flags</dt>
              <dd className="text-left sm:text-right text-xs text-slate-700 dark:text-zinc-300 font-medium">
                Abuser:{' '}
                <span className={reputation.isAbuser ? 'text-red-700 dark:text-red-400 font-semibold' : ''}>
                  {reputation.isAbuser ? 'Yes' : 'No'}
                </span>
                {' · '}
                Scanner:{' '}
                <span className={reputation.isScanner ? 'text-amber-700 dark:text-amber-400 font-semibold' : ''}>
                  {reputation.isScanner ? 'Yes' : 'No'}
                </span>
                {' · '}
                Compromised:{' '}
                <span className={reputation.isCompromised ? 'text-red-700 dark:text-red-400 font-semibold' : ''}>
                  {reputation.isCompromised ? 'Yes' : 'No'}
                </span>
              </dd>
            </div>
            {threatReports.pulsedive.available && (
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4 px-5 py-3">
                <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Pulsedive</dt>
                <dd className="font-mono text-xs text-slate-800 dark:text-zinc-200 tabular-nums text-left sm:text-right">
                  Risk {(threatReports.pulsedive.risk ?? 'none').toUpperCase()} ·{' '}
                  {threatReports.pulsedive.threats.length} threats ·{' '}
                  {threatReports.pulsedive.feeds.length} feeds
                </dd>
              </div>
            )}
            {threatReports.otx.validations.length > 0 && (
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4 px-5 py-3">
                <dt className="text-slate-500 dark:text-zinc-400 shrink-0">OTX Validation</dt>
                <dd className="text-left sm:text-right text-emerald-700 dark:text-emerald-400 font-medium break-words">
                  {threatReports.otx.validations.map((v) => v.name).join(', ')}
                </dd>
              </div>
            )}
            <div className="px-5 py-3 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <dt className="text-slate-500 dark:text-zinc-400">Latest OTX Pulses</dt>
                <span className="font-mono text-xs text-slate-500 dark:text-zinc-400 tabular-nums">
                  {threatReports.otx.pulseCount} total
                </span>
              </div>
              {threatReports.otx.pulses.length > 0 ? (
                <ul className="space-y-1">
                  {threatReports.otx.pulses.slice(0, 2).map((pulse) => (
                    <li key={pulse.id || pulse.name} className="truncate">
                      {isSafeExternalUrl(pulse.url) ? (
                        <a
                          href={pulse.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline max-w-full truncate"
                        >
                          <span className="truncate">{pulse.name}</span>
                          <ExternalLink className="w-3 h-3 shrink-0" aria-hidden="true" />
                        </a>
                      ) : (
                        <span className="text-xs text-slate-800 dark:text-zinc-200">{pulse.name}</span>
                      )}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-slate-500 dark:text-zinc-400 flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" aria-hidden="true" />
                  <span>No AlienVault OTX threat pulses linked.</span>
                </p>
              )}
            </div>
          </dl>
        </section>
      </div>

      {/* Row 3: Exposure Surface & WHOIS Registry */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Open Ports, CPEs & Vulnerabilities */}
        <section
          aria-labelledby="ov-ports"
          className="lg:col-span-6 rounded-2xl border border-slate-200/85 dark:border-zinc-800/80 bg-white dark:bg-[#0B0C0F] flex flex-col overflow-hidden"
        >
          <div className="flex items-center justify-between gap-4 px-5 py-4 border-b border-slate-100 dark:border-zinc-800/80">
            <div className="min-w-0">
              <h2
                id="ov-ports"
                className="text-sm font-semibold tracking-tight text-slate-900 dark:text-zinc-100"
              >
                Exposure Surface
              </h2>
              <p className="text-xs text-slate-500 dark:text-zinc-400 mt-0.5 tabular-nums">
                {openPorts.length} ports · {cpes.length} CPEs · {vulnerabilities.length} CVEs
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('ports')}
              className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:text-sky-900 dark:hover:text-sky-300 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>Inspect Surface</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>

          {openPorts.length === 0 && cpes.length === 0 && vulnerabilities.length === 0 ? (
            <p className="px-5 py-8 text-sm text-slate-500 dark:text-zinc-400 flex-1">
              {report.isPrivateOrReserved
                ? 'Port, software fingerprint, and CVE scanning skipped for private or reserved IP ranges.'
                : 'No open ports, software fingerprints, or CVEs currently indexed for this host.'}
            </p>
          ) : (
            <div className="flex-1 divide-y divide-slate-100 dark:divide-zinc-800/70">
              {openPorts.length > 0 && (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-100 dark:border-zinc-800/80 text-[11.5px] font-medium text-slate-500 dark:text-zinc-400">
                        <th className="py-2 pl-5 pr-3 font-medium">Port</th>
                        <th className="py-2 px-3 font-medium">Service</th>
                        <th className="py-2 pl-3 pr-5 font-medium text-right">Exposure</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-zinc-800/60 text-xs">
                      {prioritizedPorts.slice(0, 8).map((p) => (
                        <tr key={p.port} className="hover:bg-slate-50/80 dark:hover:bg-zinc-900/40 transition-colors">
                          <td className="py-2 pl-5 pr-3 font-mono font-semibold text-slate-900 dark:text-zinc-100 tabular-nums whitespace-nowrap">
                            {p.port}
                            <span className="text-slate-400 dark:text-zinc-500 font-normal">/{p.protocol}</span>
                          </td>
                          <td className="py-2 px-3 text-slate-700 dark:text-zinc-300">
                            {p.service}
                          </td>
                          <td
                            className={`py-2 pl-3 pr-5 text-right font-medium capitalize whitespace-nowrap ${
                              p.exposure === 'high'
                                ? 'text-red-700 dark:text-red-400'
                                : p.exposure === 'elevated'
                                ? 'text-amber-700 dark:text-amber-400'
                                : 'text-slate-500 dark:text-zinc-400'
                            }`}
                          >
                            {p.exposure}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {openPorts.length > 8 && (
                    <div className="px-5 py-2 text-right border-t border-slate-100 dark:border-zinc-800/60">
                      <button
                        type="button"
                        onClick={() => onNavigate('ports')}
                        className="text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline cursor-pointer"
                      >
                        View all {openPorts.length} ports →
                      </button>
                    </div>
                  )}
                </div>
              )}

              {(cpes.length > 0 || vulnerabilities.length > 0) && (
                <div className="px-5 py-3.5 grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
                  <div className="space-y-1.5">
                    <p className="font-medium text-slate-500 dark:text-zinc-400">
                      Software Fingerprints ({cpes.length})
                    </p>
                    {cpes.length > 0 ? (
                      <ul className="space-y-1">
                        {cpes.slice(0, 4).map((cpe) => (
                          <li key={cpe.raw} className="flex items-center justify-between gap-2 text-slate-800 dark:text-zinc-200">
                            <span className="truncate font-medium">
                              {cpe.vendor} {cpe.product}
                            </span>
                            <span className="font-mono text-slate-500 dark:text-zinc-400 shrink-0">
                              {cpe.version ?? '—'}
                            </span>
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className="text-slate-500 dark:text-zinc-500">None detected</p>
                    )}
                  </div>
                  <div className="space-y-1.5">
                    <p className="font-medium text-slate-500 dark:text-zinc-400">
                      Vulnerabilities ({vulnerabilities.length})
                    </p>
                    {vulnerabilities.length > 0 ? (
                      <ul className="space-y-1">
                        {vulnerabilities.slice(0, 4).map((v) => (
                          <li key={v.cveId} className="flex items-center justify-between gap-2">
                            <span className="font-mono font-medium text-amber-700 dark:text-amber-400 tabular-nums">
                              {v.cveId}
                            </span>
                            {isSafeExternalUrl(v.nvdUrl) && (
                              <a
                                href={v.nvdUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-0.5 text-sky-700 dark:text-sky-400 hover:underline shrink-0"
                              >
                                <span>NVD</span>
                                <ExternalLink className="w-2.5 h-2.5" aria-hidden="true" />
                              </a>
                            )}
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className="text-slate-500 dark:text-zinc-500">0 CVEs mapped</p>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}
        </section>

        {/* WHOIS & RDAP Registry */}
        <section
          aria-labelledby="ov-whois"
          className="lg:col-span-6 rounded-2xl border border-slate-200/85 dark:border-zinc-800/80 bg-white dark:bg-[#0B0C0F] flex flex-col overflow-hidden"
        >
          <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 px-5 py-4 border-b border-slate-100 dark:border-zinc-800/80">
            <div className="min-w-0">
              <h2
                id="ov-whois"
                className="text-sm font-semibold tracking-tight text-slate-900 dark:text-zinc-100"
              >
                WHOIS &amp; RDAP Registry
              </h2>
              {network.rir && (
                <p className="text-xs font-mono text-slate-500 dark:text-zinc-400 mt-0.5">
                  {network.rir}
                  {network.whoisServer ? ` · ${network.whoisServer}` : ''}
                </p>
              )}
            </div>
            <div className="flex items-center gap-3 shrink-0 text-xs font-medium">
              {isSafeExternalUrl(network.whoisComUrl) && !report.isPrivateOrReserved && (
                <a
                  href={network.whoisComUrl!}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap"
                >
                  <span>Whois.com</span>
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </a>
              )}
              {isSafeExternalUrl(network.rdapUrl) && !report.isPrivateOrReserved && (
                <a
                  href={network.rdapUrl!}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap"
                >
                  <span>RDAP</span>
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </a>
              )}
              <button
                type="button"
                onClick={() => onNavigate('geolocation')}
                className="inline-flex items-center gap-1 text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap cursor-pointer"
              >
                <span>Full Record</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>

          <dl className="divide-y divide-slate-100 dark:divide-zinc-800/70 text-[13px] flex-1">
            {network.domainWhois && (
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4 px-5 py-3 bg-sky-50/40 dark:bg-sky-500/[0.04]">
                <dt className="text-slate-600 dark:text-zinc-300 font-medium shrink-0">Domain WHOIS</dt>
                <dd className="flex items-center gap-2 font-mono text-xs font-semibold text-slate-900 dark:text-zinc-100">
                  <span className="break-words">
                    {network.domainWhois.domain}
                    {network.domainWhois.registrar ? ` · ${network.domainWhois.registrar}` : ''}
                    {network.domainWhois.expiresOn
                      ? ` · Exp ${formatDateShort(network.domainWhois.expiresOn)}`
                      : ''}
                  </span>
                </dd>
              </div>
            )}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4 px-5 py-3">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Registrant Org</dt>
              <dd className="flex flex-wrap items-center sm:justify-end gap-2 font-medium text-slate-900 dark:text-zinc-100 text-left sm:text-right">
                <span>{network.rdapOrg ?? network.org ?? '—'}</span>
                {network.rdapCountry && (
                  <span className="inline-flex items-center gap-1 font-mono text-xs text-slate-600 dark:text-zinc-300">
                    <CountryFlag countryCode={network.rdapCountry} />
                    <span>{network.rdapCountry}</span>
                  </span>
                )}
              </dd>
            </div>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4 px-5 py-3">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Net Name / Handle</dt>
              <dd className="font-mono text-xs text-slate-800 dark:text-zinc-200 text-left sm:text-right break-all">
                {network.rdapName ?? '—'}
                {network.rdapHandle ? ` · ${network.rdapHandle}` : ''}
              </dd>
            </div>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4 px-5 py-3">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">IP Range</dt>
              <dd className="font-mono text-xs text-slate-800 dark:text-zinc-200 tabular-nums text-left sm:text-right break-all">
                {network.rdapRange ?? (network.rdapCidrs.length > 0 ? network.rdapCidrs.join(', ') : '—')}
              </dd>
            </div>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4 px-5 py-3">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Registered / Updated</dt>
              <dd className="font-mono text-xs text-slate-700 dark:text-zinc-300 tabular-nums text-left sm:text-right">
                {network.rdapRegisteredAt ? formatDateShort(network.rdapRegisteredAt) : '—'}
                {network.rdapUpdatedAt ? ` · ${formatDateShort(network.rdapUpdatedAt)}` : ''}
              </dd>
            </div>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4 px-5 py-3">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Abuse Email</dt>
              <dd className="flex items-center gap-1.5 min-w-0">
                <span className="font-mono text-xs text-slate-800 dark:text-zinc-200 break-all">
                  {network.abuseEmail ?? '—'}
                </span>
                {network.abuseEmail && (
                  <button
                    type="button"
                    onClick={() => void handleCopy('abuse', network.abuseEmail)}
                    aria-label="Copy abuse contact email"
                    title="Copy abuse contact email"
                    className="p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-zinc-200 transition-colors cursor-pointer shrink-0"
                  >
                    {copiedField === 'abuse' ? (
                      <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                  </button>
                )}
              </dd>
            </div>
          </dl>
        </section>
      </div>

      {/* Quiet Verified Sources Footer Strip */}
      {(activeSources.length > 0 || network.tags.length > 0) && (
        <div className="px-1 flex flex-wrap items-center justify-between gap-x-6 gap-y-2 text-xs text-slate-500 dark:text-zinc-400">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="font-medium text-slate-700 dark:text-zinc-300">Verified sources:</span>
            {activeSources.map((src, idx) => (
              <span key={src.name}>
                <span className="text-slate-800 dark:text-zinc-200">{src.name}</span>
                {idx < activeSources.length - 1 && (
                  <span className="ml-2 text-slate-300 dark:text-zinc-700" aria-hidden="true">·</span>
                )}
              </span>
            ))}
          </div>
          {network.tags.length > 0 && (
            <span className="font-mono text-[11.5px] text-slate-500 dark:text-zinc-400">
              {network.tags.join(' · ')}
            </span>
          )}
        </div>
      )}

      {/* Admin-Only Private SOC Watchlist Hits, Custom Providers & Custom Fields */}
      {((report.iocMatches && report.iocMatches.length > 0) ||
        (report.customProviderResults && report.customProviderResults.length > 0) ||
        (report.customFieldsApplied && report.customFieldsApplied.length > 0)) && (
        <section
          aria-labelledby="ov-admin-soc"
          className="rounded-2xl border border-sky-200/80 dark:border-sky-500/30 bg-white dark:bg-[#0B0C0F] overflow-hidden"
        >
          <div className="px-5 py-3.5 border-b border-sky-200/60 dark:border-sky-500/20 bg-sky-50/50 dark:bg-sky-500/[0.05] flex flex-wrap items-center justify-between gap-2">
            <h2
              id="ov-admin-soc"
              className="text-sm font-semibold text-slate-900 dark:text-zinc-100"
            >
              Private SOC Enrichment
            </h2>
            {onEscalateCase && (
              <button
                type="button"
                onClick={() => onEscalateCase(report)}
                className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline cursor-pointer"
              >
                <span>Open in Case Manager</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            )}
          </div>

          <div className="p-5 grid grid-cols-1 lg:grid-cols-3 gap-6 text-xs">
            {report.iocMatches && report.iocMatches.length > 0 && (
              <div className="space-y-2">
                <p className="font-semibold text-red-700 dark:text-red-400">
                  Watchlist Hits ({report.iocMatches.length})
                </p>
                <ul className="divide-y divide-slate-100 dark:divide-zinc-800/70">
                  {report.iocMatches.map((m) => (
                    <li key={m.ruleId} className="py-2 first:pt-0">
                      <div className="font-mono font-semibold text-slate-900 dark:text-zinc-100">
                        {m.action.toUpperCase()} · {m.indicator} ({m.severity})
                      </div>
                      <p className="text-slate-600 dark:text-zinc-400 mt-0.5">
                        {m.reason} {m.ticketRef ? `· ${m.ticketRef}` : ''}
                      </p>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {report.customProviderResults && report.customProviderResults.length > 0 && (
              <div className="space-y-2">
                <p className="font-semibold text-slate-700 dark:text-zinc-300">
                  Custom Feeds ({report.customProviderResults.length})
                </p>
                <ul className="divide-y divide-slate-100 dark:divide-zinc-800/70">
                  {report.customProviderResults.map((cp) => (
                    <li key={cp.id} className="py-2 first:pt-0">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-slate-900 dark:text-zinc-100">
                          {cp.name}
                        </span>
                        <span
                          className={`font-mono tabular-nums ${
                            cp.ok ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'
                          }`}
                        >
                          {cp.statusCode} · {cp.latencyMs}ms
                        </span>
                      </div>
                      <p className="font-mono text-slate-600 dark:text-zinc-400 mt-0.5">
                        {cp.verdict ?? '—'} {cp.score ? `· ${cp.score}` : ''}
                      </p>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {report.customFieldsApplied && report.customFieldsApplied.length > 0 && (
              <div className="space-y-2">
                <p className="font-semibold text-slate-700 dark:text-zinc-300">
                  Custom Config Fields ({report.customFieldsApplied.length})
                </p>
                <dl className="divide-y divide-slate-100 dark:divide-zinc-800/70">
                  {report.customFieldsApplied.map((cf) => (
                    <div key={cf.key} className="py-1.5 first:pt-0 flex items-center justify-between gap-2">
                      <dt className="text-slate-500 dark:text-zinc-400 truncate">{cf.label}</dt>
                      <dd className="font-mono text-slate-900 dark:text-zinc-100 truncate">
                        {cf.value}
                      </dd>
                    </div>
                  ))}
                </dl>
              </div>
            )}
          </div>
        </section>
      )}
    </div>
  );
}
