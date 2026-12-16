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

function getProviderVerdictStyle(verdict: ProviderVerdict) {
  switch (verdict) {
    case 'malicious':
      return {
        label: 'Malicious',
        textClass: 'text-red-700 dark:text-red-400',
        dotClass: 'bg-red-500',
      };
    case 'suspicious':
      return {
        label: 'Suspicious',
        textClass: 'text-amber-700 dark:text-amber-400',
        dotClass: 'bg-amber-500',
      };
    case 'benign':
    case 'clean':
      return {
        label: verdict === 'benign' ? 'Benign' : 'Clean',
        textClass: 'text-emerald-700 dark:text-emerald-400',
        dotClass: 'bg-emerald-500',
      };
    default:
      return {
        label: 'Unobserved',
        textClass: 'text-slate-500 dark:text-zinc-400',
        dotClass: 'bg-slate-400 dark:bg-zinc-600',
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
    active: boolean;
    tone: 'alert' | 'warn' | 'info';
  }> = [
    { label: 'VPN', active: privacy.isVpn, tone: 'warn' },
    { label: 'Proxy', active: privacy.isProxy, tone: 'warn' },
    { label: 'Tor Exit', active: privacy.isTor, tone: 'alert' },
    { label: 'Hosting', active: privacy.isHosting, tone: 'info' },
    { label: 'Mobile', active: privacy.isMobile, tone: 'info' },
    { label: 'Anycast', active: privacy.isAnycast, tone: 'info' },
  ];

  const riskScore = reputation.riskScore;
  const barWidth = riskScore !== null ? Math.max(2, Math.min(100, riskScore)) : 0;
  const barTone =
    riskScore === null
      ? 'bg-slate-300 dark:bg-zinc-800'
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

  const vtProvider = threatReports.providers.find((p) => p.id === 'virustotal');
  const abuseProvider = threatReports.providers.find((p) => p.id === 'abuseipdb');

  const otxValidatedBenign = threatReports.otx.validations.some((v) =>
    /whitelist|akamai|cloudflare|google|rfc|false/i.test(`${v.source} ${v.name} ${v.message}`)
  );

  const coreEngineSummary: Array<{
    name: string;
    value: string;
    tone: 'red' | 'amber' | 'green' | 'neutral';
  }> = [
    {
      name: 'VirusTotal',
      value: report.isPrivateOrReserved
        ? 'Skipped'
        : vtProvider?.status === 'live'
        ? vtProvider.score ?? 'Checked'
        : vtProvider?.status === 'needs_key'
        ? 'Needs API Key'
        : 'Unavailable',
      tone:
        report.isPrivateOrReserved || vtProvider?.status !== 'live'
          ? 'neutral'
          : vtProvider.verdict === 'malicious'
          ? 'red'
          : vtProvider.verdict === 'suspicious'
          ? 'amber'
          : 'green',
    },
    {
      name: 'AbuseIPDB',
      value: report.isPrivateOrReserved
        ? 'Skipped'
        : abuseProvider?.status === 'live'
        ? abuseProvider.score ?? 'Checked'
        : abuseProvider?.status === 'needs_key'
        ? 'Needs API Key'
        : 'Unavailable',
      tone:
        report.isPrivateOrReserved || abuseProvider?.status !== 'live'
          ? 'neutral'
          : abuseProvider.verdict === 'malicious'
          ? 'red'
          : abuseProvider.verdict === 'suspicious'
          ? 'amber'
          : 'green',
    },
    {
      name: 'GreyNoise',
      value: report.isPrivateOrReserved
        ? 'Skipped'
        : !threatReports.greynoise.available
        ? 'Unavailable'
        : threatReports.greynoise.classification === 'malicious'
        ? 'Malicious'
        : threatReports.greynoise.riot
        ? 'RIOT Benign'
        : threatReports.greynoise.noise
        ? 'Scanner Noise'
        : 'Not Observed',
      tone:
        report.isPrivateOrReserved || !threatReports.greynoise.available
          ? 'neutral'
          : threatReports.greynoise.classification === 'malicious'
          ? 'red'
          : threatReports.greynoise.noise
          ? 'amber'
          : 'green',
    },
    {
      name: 'AlienVault OTX',
      value: report.isPrivateOrReserved
        ? 'Skipped'
        : !threatReports.otx.available
        ? 'Unavailable'
        : threatReports.otx.malwareCount > 0
        ? `${threatReports.otx.pulseCount} pulses · ${threatReports.otx.malwareCount} malware`
        : otxValidatedBenign && threatReports.otx.pulseCount > 0
        ? `Allowlisted (${threatReports.otx.pulseCount})`
        : `${threatReports.otx.pulseCount} pulse${threatReports.otx.pulseCount === 1 ? '' : 's'}`,
      tone:
        report.isPrivateOrReserved || !threatReports.otx.available
          ? 'neutral'
          : threatReports.otx.malwareCount > 0 ||
            (threatReports.otx.pulseCount >= 5 && !otxValidatedBenign)
          ? 'red'
          : threatReports.otx.pulseCount > 0 && !otxValidatedBenign
          ? 'amber'
          : 'green',
    },
  ];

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

  const locationLine =
    [geolocation.city, geolocation.region, geolocation.country].filter(Boolean).join(', ') ||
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
  const activeSources = sources.filter((s) => s.ok);

  return (
    <div className="space-y-4">
      {/* Row 1: Privacy Detection & Reputation Risk */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        {/* Card 1: Privacy Detection */}
        <section
          aria-labelledby="ov-privacy"
          className="lg:col-span-6 rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden flex flex-col"
        >
          <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
            <div className="flex items-center gap-2.5 min-w-0">
              <h2
                id="ov-privacy"
                className="text-xs font-semibold text-slate-900 dark:text-zinc-100 whitespace-nowrap"
              >
                Privacy Detection
              </h2>
              <span
                className={`text-[11px] font-medium truncate ${
                  privacy.isAnonymous
                    ? 'text-amber-700 dark:text-amber-400'
                    : 'text-emerald-700 dark:text-emerald-400'
                }`}
              >
                {privacy.isAnonymous ? 'Anonymizer Active' : 'Direct Connection'}
              </span>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('privacy')}
              className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>Details</span>
              <ArrowRight className="w-3 h-3" aria-hidden="true" />
            </button>
          </div>

          <div className="p-4 flex-1 flex flex-col justify-between gap-3.5">
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
              {privacyFlags.map((flag) => {
                const activeTone =
                  flag.tone === 'alert'
                    ? 'border-red-200/90 dark:border-red-500/30 bg-red-50/70 dark:bg-red-500/[0.08] text-red-700 dark:text-red-400'
                    : flag.tone === 'warn'
                    ? 'border-amber-200/90 dark:border-amber-500/30 bg-amber-50/70 dark:bg-amber-500/[0.08] text-amber-700 dark:text-amber-400'
                    : 'border-sky-200/90 dark:border-sky-500/30 bg-sky-50/70 dark:bg-sky-500/[0.08] text-sky-700 dark:text-sky-400';

                return (
                  <div
                    key={flag.label}
                    className={`flex items-center justify-between gap-2 px-3 py-2 rounded-lg border ${
                      flag.active
                        ? activeTone
                        : 'border-slate-200/80 dark:border-zinc-800/80 bg-slate-50/60 dark:bg-[#060608] text-slate-600 dark:text-zinc-400'
                    }`}
                  >
                    <span className="text-xs font-medium">{flag.label}</span>
                    {flag.active ? (
                      <span className="inline-flex items-center gap-1 text-xs font-semibold">
                        {flag.tone === 'alert' ? (
                          <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        ) : flag.tone === 'warn' ? (
                          <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        ) : (
                          <Info className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        )}
                        Yes
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-xs text-slate-400 dark:text-zinc-500">
                        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        No
                      </span>
                    )}
                  </div>
                );
              })}
            </div>

            <div className="pt-3 border-t border-slate-100 dark:border-zinc-800/70 space-y-1.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-slate-600 dark:text-zinc-400">
                  Usage:{' '}
                  <strong className="font-medium text-slate-900 dark:text-zinc-100">
                    {privacy.usageType ?? 'Residential / ISP'}
                  </strong>
                </span>
                <span className="text-slate-500 dark:text-zinc-400">
                  Relay:{' '}
                  <strong className="font-medium text-slate-800 dark:text-zinc-200">
                    {privacy.isRelay ? 'Yes' : 'No'}
                  </strong>
                </span>
              </div>

              {privacy.vpnOperator && (
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-600 dark:text-zinc-400">
                  <span className="inline-flex items-center gap-1.5 min-w-0 truncate">
                    <CompanyIcon name={privacy.vpnOperator.name} className="w-3.5 h-3.5" />
                    <span className="truncate">
                      Operator:{' '}
                      <strong className="font-semibold text-slate-900 dark:text-zinc-100">
                        {privacy.vpnOperator.name}
                      </strong>
                      {privacy.vpnOperator.loggingPolicy
                        ? ` · ${privacy.vpnOperator.loggingPolicy} logs`
                        : ''}
                      {privacy.vpnOperator.protocols.length > 0
                        ? ` · ${privacy.vpnOperator.protocols.slice(0, 3).join(', ')}`
                        : ''}
                    </span>
                  </span>
                  {isSafeExternalUrl(privacy.vpnOperator.url) && (
                    <a
                      href={privacy.vpnOperator.url!}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
                    >
                      <span>Provider</span>
                      <ExternalLink className="w-3 h-3" aria-hidden="true" />
                    </a>
                  )}
                </div>
              )}
            </div>
          </div>
        </section>

        {/* Card 2: Reputation Risk */}
        <section
          aria-labelledby="ov-reputation"
          className="lg:col-span-6 rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden flex flex-col"
        >
          <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
            <div className="flex items-center gap-2.5 min-w-0">
              <h2
                id="ov-reputation"
                className="text-xs font-semibold text-slate-900 dark:text-zinc-100 whitespace-nowrap"
              >
                Reputation Risk
              </h2>
              <span className={`text-[11px] font-semibold capitalize ${riskTextTone}`}>
                {reputation.riskLevel === 'unknown' ? 'Unscored' : `${reputation.riskLevel} Risk`}
              </span>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('privacy')}
              className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>Breakdown</span>
              <ArrowRight className="w-3 h-3" aria-hidden="true" />
            </button>
          </div>

          <div className="p-4 flex-1 flex flex-col justify-between gap-3.5">
            <div className="space-y-2">
              <div className="flex items-baseline justify-between gap-4">
                <div className="flex items-baseline gap-1.5">
                  <span className={`text-2xl font-bold font-mono tabular-nums ${riskTextTone}`}>
                    {riskScore !== null ? riskScore : '—'}
                  </span>
                  <span className="text-xs font-mono text-slate-500 dark:text-zinc-400">/ 100</span>
                </div>
                <span
                  title={reputation.riskSource ?? undefined}
                  className="text-[11px] font-mono text-slate-500 dark:text-zinc-400 truncate max-w-[260px]"
                >
                  {reputation.riskSource ?? 'VT · AbuseIPDB · GreyNoise · OTX'}
                </span>
              </div>

              <div
                className="h-2 w-full rounded-full bg-slate-100 dark:bg-zinc-900 overflow-hidden"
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
            </div>

            <div className="grid grid-cols-2 gap-2">
              {coreEngineSummary.map((item) => {
                const valueColor =
                  item.tone === 'red'
                    ? 'text-red-700 dark:text-red-400 font-semibold'
                    : item.tone === 'amber'
                    ? 'text-amber-700 dark:text-amber-400 font-semibold'
                    : item.tone === 'green'
                    ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                    : 'text-slate-500 dark:text-zinc-400';

                return (
                  <div
                    key={item.name}
                    className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg border border-slate-200/80 dark:border-zinc-800/80 bg-slate-50/60 dark:bg-[#060608]"
                  >
                    <span className="text-xs text-slate-600 dark:text-zinc-400 truncate">
                      {item.name}
                    </span>
                    <span className={`text-xs font-mono tabular-nums truncate ${valueColor}`}>
                      {item.value}
                    </span>
                  </div>
                );
              })}
            </div>

            <div className="pt-2.5 border-t border-slate-100 dark:border-zinc-800/70 flex flex-wrap items-center justify-between gap-x-4 gap-y-1 text-[11px] text-slate-500 dark:text-zinc-400">
              <span>
                Abuser:{' '}
                <strong
                  className={
                    reputation.isAbuser
                      ? 'text-red-700 dark:text-red-400'
                      : 'text-slate-800 dark:text-zinc-200'
                  }
                >
                  {reputation.isAbuser ? 'Yes' : 'No'}
                </strong>
              </span>
              <span>
                Scanner:{' '}
                <strong
                  className={
                    reputation.isScanner
                      ? 'text-amber-700 dark:text-amber-400'
                      : 'text-slate-800 dark:text-zinc-200'
                  }
                >
                  {reputation.isScanner ? 'Yes' : 'No'}
                </strong>
              </span>
              <span>
                Compromised:{' '}
                <strong
                  className={
                    reputation.isCompromised
                      ? 'text-red-700 dark:text-red-400'
                      : 'text-slate-800 dark:text-zinc-200'
                  }
                >
                  {reputation.isCompromised ? 'Yes' : 'No'}
                </strong>
              </span>
              {reputation.subnetDevices !== null && (
                <span className="font-mono tabular-nums">
                  /24 Devices:{' '}
                  <strong className="text-slate-800 dark:text-zinc-200">
                    {reputation.subnetDevices}
                  </strong>
                </span>
              )}
            </div>
          </div>
        </section>
      </div>

      {/* Row 2: Threat Engines & Blocklists / Threat Reports */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        {/* Card 3: Active Threat Intelligence Engines */}
        <section
          aria-labelledby="ov-engines"
          className="lg:col-span-6 rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden flex flex-col"
        >
          <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
            <div className="flex items-center gap-2.5 min-w-0">
              <h2
                id="ov-engines"
                className="text-xs font-semibold text-slate-900 dark:text-zinc-100 whitespace-nowrap"
              >
                Threat Engines
              </h2>
              <span className="text-[11px] font-mono text-slate-500 dark:text-zinc-400 tabular-nums">
                {report.isPrivateOrReserved
                  ? 'Skipped'
                  : `${liveEngines.length} live · ${flaggedEngines.length} flagged`}
              </span>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('threats')}
              className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>Full Matrix</span>
              <ArrowRight className="w-3 h-3" aria-hidden="true" />
            </button>
          </div>

          {report.isPrivateOrReserved ? (
            <div className="p-4 text-xs text-slate-500 dark:text-zinc-400 flex-1 flex items-center">
              External threat engine queries are skipped for private and reserved IP ranges.
            </div>
          ) : liveEngines.length === 0 ? (
            <div className="p-4 text-xs text-slate-500 dark:text-zinc-400 flex-1 flex items-center">
              No live threat engines responded for this query.
            </div>
          ) : (
            <div className="p-4 grid grid-cols-1 sm:grid-cols-2 gap-2 flex-1 content-start">
              {liveEngines.map((engine) => {
                const st = getProviderVerdictStyle(engine.verdict);
                return (
                  <a
                    key={engine.id}
                    href={isSafeExternalUrl(engine.lookupUrl) ? engine.lookupUrl : undefined}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="group flex items-center justify-between gap-2 px-3 py-2 rounded-lg border border-slate-200/80 dark:border-zinc-800/80 bg-slate-50/50 dark:bg-[#060608] hover:bg-slate-100/80 dark:hover:bg-zinc-900/70 transition-colors"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <span
                        className={`w-2 h-2 rounded-full shrink-0 ${st.dotClass}`}
                        aria-hidden="true"
                      />
                      <span className="text-xs font-medium text-slate-900 dark:text-zinc-100 truncate">
                        {engine.name}
                      </span>
                    </div>
                    <span
                      className={`text-[11px] font-mono tabular-nums whitespace-nowrap shrink-0 ${st.textClass}`}
                    >
                      {engine.score ?? st.label}
                    </span>
                  </a>
                );
              })}
            </div>
          )}
        </section>

        {/* Card 4: Blocklists, Pulsedive & Threat Pulses */}
        <section
          aria-labelledby="ov-blocklists"
          className="lg:col-span-6 rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden flex flex-col"
        >
          <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
            <h2
              id="ov-blocklists"
              className="text-xs font-semibold text-slate-900 dark:text-zinc-100"
            >
              Blocklists, Feeds &amp; Threat Pulses
            </h2>
            <button
              type="button"
              onClick={() => onNavigate('threats')}
              className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>View Reports</span>
              <ArrowRight className="w-3 h-3" aria-hidden="true" />
            </button>
          </div>

          <dl className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs flex-1">
            <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">DNSBL Checks</dt>
              <dd
                className={`text-left sm:text-right font-medium break-words ${
                  listedDnsbl.length > 0
                    ? 'text-red-700 dark:text-red-400 font-semibold'
                    : 'text-emerald-700 dark:text-emerald-400'
                }`}
              >
                {report.isPrivateOrReserved
                  ? 'Skipped'
                  : listedDnsbl.length > 0
                  ? `${listedDnsbl.length} listed (${listedDnsbl.map((d) => d.provider).join(', ')})`
                  : `Clean (0 of ${threatReports.dnsbl.checked} listed)`}
              </dd>
            </div>

            <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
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

            {threatReports.pulsedive.available && (
              <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
                <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Pulsedive</dt>
                <dd className="text-left sm:text-right font-mono text-slate-800 dark:text-zinc-200 break-words">
                  Risk: {(threatReports.pulsedive.risk ?? 'none').toUpperCase()} ·{' '}
                  {threatReports.pulsedive.threats.length} threats ·{' '}
                  {threatReports.pulsedive.feeds.length} feeds
                </dd>
              </div>
            )}

            {threatReports.otx.validations.length > 0 && (
              <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
                <dt className="text-slate-500 dark:text-zinc-400 shrink-0">OTX Validation</dt>
                <dd className="text-left sm:text-right text-emerald-700 dark:text-emerald-400 font-medium break-words">
                  {threatReports.otx.validations.map((v) => v.name).join(', ')}
                </dd>
              </div>
            )}

            <div className="px-4 py-2.5 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <dt className="text-slate-500 dark:text-zinc-400">Latest OTX Pulses</dt>
                <span className="font-mono text-[11px] text-slate-500 dark:text-zinc-400 tabular-nums">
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
                          className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline max-w-full truncate"
                        >
                          <span className="truncate">{pulse.name}</span>
                          <ExternalLink className="w-3 h-3 shrink-0" aria-hidden="true" />
                        </a>
                      ) : (
                        <span className="text-slate-800 dark:text-zinc-200">{pulse.name}</span>
                      )}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-slate-500 dark:text-zinc-400 flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" aria-hidden="true" />
                  No AlienVault OTX threat pulses linked.
                </p>
              )}
            </div>
          </dl>
        </section>
      </div>

      {/* Row 3: Geolocation & Routing + Dedicated WHOIS / RDAP Registry */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        {/* Card 5: Geolocation & Network Routing */}
        <section
          aria-labelledby="ov-geo-net"
          className="lg:col-span-6 rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden flex flex-col"
        >
          <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
            <h2
              id="ov-geo-net"
              className="text-xs font-semibold text-slate-900 dark:text-zinc-100"
            >
              Geolocation &amp; Routing
            </h2>
            <button
              type="button"
              onClick={() => onNavigate('geolocation')}
              className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>Map &amp; DNS</span>
              <ArrowRight className="w-3 h-3" aria-hidden="true" />
            </button>
          </div>

          <dl className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs flex-1">
            <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Location</dt>
              <dd className="flex items-center sm:justify-end gap-1.5 min-w-0 text-left sm:text-right font-medium text-slate-900 dark:text-zinc-100">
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
            <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Coordinates</dt>
              <dd className="flex items-center gap-1.5 text-left sm:text-right min-w-0">
                <span className="font-mono text-slate-800 dark:text-zinc-200 tabular-nums">
                  {formatCoordinates(geolocation.latitude, geolocation.longitude)}
                </span>
                {coordString && (
                  <>
                    <button
                      type="button"
                      onClick={() => void handleCopy('coords', coordString)}
                      aria-label="Copy coordinates"
                      title="Copy coordinates"
                      className="p-0.5 rounded text-slate-400 hover:text-slate-700 dark:hover:text-zinc-200 transition-colors shrink-0 cursor-pointer"
                    >
                      {copiedField === 'coords' ? (
                        <Check className="w-3 h-3 text-emerald-600 dark:text-emerald-400" />
                      ) : (
                        <Copy className="w-3 h-3" />
                      )}
                    </button>
                    {googleMapsUrl && isSafeExternalUrl(googleMapsUrl) && (
                      <a
                        href={googleMapsUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        aria-label="Open coordinates in Google Maps"
                        title="Open in Google Maps"
                        className="p-0.5 rounded text-sky-700 dark:text-sky-400 hover:text-sky-900 dark:hover:text-sky-300 transition-colors shrink-0"
                      >
                        <ExternalLink className="w-3 h-3" aria-hidden="true" />
                      </a>
                    )}
                  </>
                )}
              </dd>
            </div>
            <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Timezone / Local</dt>
              <dd className="text-left sm:text-right font-mono text-slate-700 dark:text-zinc-300 tabular-nums break-words">
                {geolocation.timezoneId
                  ? `${geolocation.timezoneId}${localTime !== '—' ? ` · ${localTime}` : ''}`
                  : '—'}
              </dd>
            </div>
            <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Continent / Currency</dt>
              <dd className="text-left sm:text-right text-slate-700 dark:text-zinc-300 break-words">
                {geolocation.continent ?? '—'}
                {geolocation.currencyCode ? ` · ${geolocation.currencyCode}` : ''}
                {geolocation.isEu !== null ? (geolocation.isEu ? ' · EU' : ' · Non-EU') : ''}
              </dd>
            </div>
            <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">ASN &amp; ISP</dt>
              <dd className="flex items-center sm:justify-end gap-1.5 min-w-0 text-left sm:text-right font-medium text-slate-900 dark:text-zinc-100">
                {(network.isp || network.org) && (
                  <CompanyIcon
                    name={network.isp ?? network.org}
                    domain={network.domain}
                    className="w-3.5 h-3.5"
                  />
                )}
                <span className="break-words">
                  {network.asn ? `${network.asn} · ` : ''}
                  {network.isp ?? network.org ?? 'Unavailable'}
                </span>
              </dd>
            </div>
            <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">BGP Prefix / Domain</dt>
              <dd className="text-left sm:text-right font-mono text-slate-700 dark:text-zinc-300 break-all">
                {network.announcedPrefix ?? '—'}
                {network.domain ? ` · ${network.domain}` : ''}
              </dd>
            </div>
            <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Reverse DNS / Hosts</dt>
              <dd className="text-left sm:text-right font-mono text-slate-700 dark:text-zinc-300 break-all">
                {network.hostnames.length > 0
                  ? network.hostnames.slice(0, 2).join(', ') +
                    (network.hostnames.length > 2 ? ` +${network.hostnames.length - 2}` : '')
                  : 'No PTR / hostname'}
              </dd>
            </div>
          </dl>
        </section>

        {/* Card 6: WHOIS & RDAP Registry */}
        <section
          aria-labelledby="ov-whois"
          className="lg:col-span-6 rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden flex flex-col"
        >
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
            <div className="flex items-center gap-2 min-w-0">
              <h2
                id="ov-whois"
                className="text-xs font-semibold text-slate-900 dark:text-zinc-100 whitespace-nowrap"
              >
                WHOIS &amp; RDAP Registry
              </h2>
              {network.rir && (
                <span className="text-[11px] font-mono text-slate-500 dark:text-zinc-400">
                  {network.rir}
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-3 shrink-0">
              {isSafeExternalUrl(network.whoisComUrl) && !report.isPrivateOrReserved && (
                <a
                  href={network.whoisComUrl!}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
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
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
                >
                  <span>RDAP</span>
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </a>
              )}
              <button
                type="button"
                onClick={() => onNavigate('geolocation')}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
              >
                <span>Full WHOIS</span>
                <ArrowRight className="w-3 h-3" aria-hidden="true" />
              </button>
            </div>
          </div>

          <dl className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs flex-1">
            {network.domainWhois && (
              <div className="px-4 py-2 bg-sky-50/40 dark:bg-sky-500/[0.04] flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4">
                <dt className="text-slate-600 dark:text-zinc-300 font-medium shrink-0">
                  Domain WHOIS
                </dt>
                <dd className="flex items-center gap-2 min-w-0 text-left sm:text-right">
                  {network.domainWhois.registrar && (
                    <CompanyIcon
                      name={network.domainWhois.registrar}
                      domain={network.domainWhois.domain}
                      className="w-3.5 h-3.5"
                    />
                  )}
                  <span className="font-mono font-semibold text-slate-900 dark:text-zinc-100 break-words">
                    {network.domainWhois.domain}
                    {network.domainWhois.registrar ? ` · ${network.domainWhois.registrar}` : ''}
                    {network.domainWhois.expiresOn
                      ? ` · Exp ${formatDateShort(network.domainWhois.expiresOn)}`
                      : ''}
                  </span>
                  {isSafeExternalUrl(network.domainWhois.whoisComUrl) && (
                    <a
                      href={network.domainWhois.whoisComUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      aria-label={`Open ${network.domainWhois.domain} on Whois.com`}
                      className="text-sky-700 dark:text-sky-400 hover:underline shrink-0"
                    >
                      <ExternalLink className="w-3 h-3" aria-hidden="true" />
                    </a>
                  )}
                </dd>
              </div>
            )}
            <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Registrant Org</dt>
              <dd className="flex flex-wrap items-center sm:justify-end gap-1.5 min-w-0 text-left sm:text-right font-medium text-slate-900 dark:text-zinc-100">
                {(network.rdapOrg || network.org) && (
                  <CompanyIcon
                    name={network.rdapOrg ?? network.org}
                    domain={network.domain}
                    className="w-3.5 h-3.5"
                  />
                )}
                <span className="break-words">
                  {network.rdapOrg ?? network.org ?? '—'}
                </span>
                {network.rdapCountry && (
                  <span className="inline-flex items-center gap-1 shrink-0 text-slate-600 dark:text-zinc-300 font-mono">
                    <CountryFlag countryCode={network.rdapCountry} />
                    <span>({network.rdapCountry})</span>
                  </span>
                )}
              </dd>
            </div>
            <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">WHOIS Server / Type</dt>
              <dd className="text-left sm:text-right font-mono text-slate-700 dark:text-zinc-300 break-all">
                {network.whoisServer ?? '—'}
                {network.rdapType ? ` · ${network.rdapType}` : ''}
              </dd>
            </div>
            <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Net Name / Handle</dt>
              <dd className="text-left sm:text-right font-mono text-slate-800 dark:text-zinc-200 break-all">
                {network.rdapName ?? '—'}
                {network.rdapHandle ? ` · ${network.rdapHandle}` : ''}
              </dd>
            </div>
            <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">IP Range / CIDRs</dt>
              <dd className="text-left sm:text-right font-mono text-slate-700 dark:text-zinc-300 tabular-nums break-all">
                {network.rdapRange ?? (network.rdapCidrs.length > 0 ? network.rdapCidrs.join(', ') : '—')}
              </dd>
            </div>
            <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Registered / Updated</dt>
              <dd className="text-left sm:text-right font-mono text-slate-700 dark:text-zinc-300 tabular-nums break-words">
                {network.rdapRegisteredAt ? formatDateShort(network.rdapRegisteredAt) : '—'}
                {network.rdapUpdatedAt ? ` · Updated ${formatDateShort(network.rdapUpdatedAt)}` : ''}
              </dd>
            </div>
            {(network.whoisMaintainer || network.whoisTechContacts.length > 0) && (
              <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
                <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Maintainer / Handles</dt>
                <dd className="text-left sm:text-right font-mono text-slate-700 dark:text-zinc-300 break-all">
                  {[network.whoisMaintainer, ...network.whoisTechContacts.slice(0, 2)]
                    .filter(Boolean)
                    .join(' · ')}
                </dd>
              </div>
            )}
            <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2">
              <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Abuse Email</dt>
              <dd className="flex items-center gap-1.5 min-w-0 text-left sm:text-right">
                <span className="font-mono text-slate-800 dark:text-zinc-200 break-all">
                  {network.abuseEmail ?? '—'}
                </span>
                {network.abuseEmail && (
                  <button
                    type="button"
                    onClick={() => void handleCopy('abuse', network.abuseEmail)}
                    aria-label="Copy abuse contact email"
                    title="Copy abuse contact email"
                    className="p-0.5 rounded text-slate-400 hover:text-slate-700 dark:hover:text-zinc-200 transition-colors shrink-0 cursor-pointer"
                  >
                    {copiedField === 'abuse' ? (
                      <Check className="w-3 h-3 text-emerald-600 dark:text-emerald-400" />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                  </button>
                )}
              </dd>
            </div>
            {(network.rdapAddress || network.whoisDescr[0] || network.rdapRemarks[0]) && (
              <div className="px-4 py-2 text-[11px] text-slate-500 dark:text-zinc-400 break-words">
                <span className="font-medium text-slate-700 dark:text-zinc-300">
                  {network.rdapAddress ? 'Address: ' : 'Note: '}
                </span>
                {network.rdapAddress ?? network.whoisDescr[0] ?? network.rdapRemarks[0]}
              </div>
            )}
          </dl>
        </section>
      </div>

      {/* Row 4: Open Ports, Software Fingerprints (CPE) & Vulnerabilities (CVEs) */}
      <section
        aria-labelledby="ov-ports"
        className="rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden"
      >
        <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 min-w-0">
            <h2
              id="ov-ports"
              className="text-xs font-semibold text-slate-900 dark:text-zinc-100 whitespace-nowrap"
            >
              Open Ports, Software (CPE) &amp; Vulnerabilities
            </h2>
            <span className="text-[11px] font-mono text-slate-500 dark:text-zinc-400 tabular-nums">
              {openPorts.length} ports · {cpes.length} CPEs · {vulnerabilities.length} CVEs
            </span>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('ports')}
            className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
          >
            <span>Inspect Surface</span>
            <ArrowRight className="w-3 h-3" aria-hidden="true" />
          </button>
        </div>

        <div className="p-4">
          {openPorts.length === 0 && cpes.length === 0 && vulnerabilities.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-zinc-400">
              {report.isPrivateOrReserved
                ? 'Port, software fingerprint, and CVE scanning skipped for private or reserved IP ranges.'
                : 'No open ports, software fingerprints, or CVEs currently indexed for this host.'}
            </p>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
              {/* Open Ports */}
              <div className="lg:col-span-5 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <p className="text-[11px] font-medium text-slate-500 dark:text-zinc-400">
                    Observed Ports ({openPorts.length})
                  </p>
                  {openPorts.length > 9 && (
                    <button
                      type="button"
                      onClick={() => onNavigate('ports')}
                      className="text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline cursor-pointer"
                    >
                      +{openPorts.length - 9} more →
                    </button>
                  )}
                </div>
                {openPorts.length > 0 ? (
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5">
                    {prioritizedPorts.slice(0, 9).map((p) => (
                      <div
                        key={p.port}
                        className={`flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-md border text-xs ${
                          p.exposure === 'high'
                            ? 'border-red-200/80 dark:border-red-500/30 bg-red-50/50 dark:bg-red-500/[0.06] text-red-700 dark:text-red-400'
                            : p.exposure === 'elevated'
                            ? 'border-amber-200/80 dark:border-amber-500/30 bg-amber-50/50 dark:bg-amber-500/[0.06] text-amber-700 dark:text-amber-400'
                            : 'border-slate-200/80 dark:border-zinc-800/80 bg-slate-50/60 dark:bg-[#060608] text-slate-800 dark:text-zinc-200'
                        }`}
                      >
                        <span className="font-mono font-semibold tabular-nums">{p.port}</span>
                        <span className="text-[11px] truncate opacity-85">{p.service}</span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-slate-500 dark:text-zinc-400">None indexed</p>
                )}
              </div>

              {/* Software Stack (CPE) */}
              <div className="lg:col-span-4 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <p className="text-[11px] font-medium text-slate-500 dark:text-zinc-400">
                    Software Fingerprints ({cpes.length})
                  </p>
                  {cpes.length > 4 && (
                    <button
                      type="button"
                      onClick={() => onNavigate('ports')}
                      className="text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline cursor-pointer"
                    >
                      +{cpes.length - 4} more →
                    </button>
                  )}
                </div>
                {cpes.length > 0 ? (
                  <ul className="space-y-1 text-xs">
                    {cpes.slice(0, 4).map((cpe) => (
                      <li
                        key={cpe.raw}
                        className="flex items-center justify-between gap-2 px-2.5 py-1 rounded-md border border-slate-200/70 dark:border-zinc-800/70 bg-slate-50/50 dark:bg-[#060608]"
                      >
                        <span className="font-medium text-slate-800 dark:text-zinc-200 truncate">
                          {cpe.vendor} {cpe.product}
                        </span>
                        <span className="font-mono text-[11px] text-slate-500 dark:text-zinc-400 shrink-0">
                          {cpe.version ?? '—'}
                        </span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-slate-500 dark:text-zinc-400">
                    No CPE software banners detected
                  </p>
                )}
              </div>

              {/* CVEs */}
              <div className="lg:col-span-3 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <p className="text-[11px] font-medium text-slate-500 dark:text-zinc-400">
                    Vulnerabilities ({vulnerabilities.length})
                  </p>
                  {vulnerabilities.length > 4 && (
                    <button
                      type="button"
                      onClick={() => onNavigate('ports')}
                      className="text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline cursor-pointer"
                    >
                      +{vulnerabilities.length - 4} more →
                    </button>
                  )}
                </div>
                {vulnerabilities.length > 0 ? (
                  <ul className="space-y-1 text-xs">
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
                            className="inline-flex items-center gap-0.5 text-[11px] text-sky-700 dark:text-sky-400 hover:underline shrink-0"
                          >
                            <span>NVD</span>
                            <ExternalLink className="w-2.5 h-2.5" aria-hidden="true" />
                          </a>
                        )}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-slate-500 dark:text-zinc-400">0 CVEs mapped</p>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Active Sources & Tags Footer */}
        {(activeSources.length > 0 || network.tags.length > 0) && (
          <div className="px-4 py-2.5 border-t border-slate-200 dark:border-zinc-800/80 bg-slate-50/70 dark:bg-[#060608] flex flex-wrap items-center justify-between gap-x-5 gap-y-1.5 text-[11px]">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-slate-600 dark:text-zinc-400">
              <span className="font-medium text-slate-700 dark:text-zinc-300">Sources:</span>
              {activeSources.map((src) => (
                <span key={src.name} className="inline-flex items-center gap-1">
                  <CheckCircle2
                    className="w-3 h-3 text-emerald-600 dark:text-emerald-400 shrink-0"
                    aria-hidden="true"
                  />
                  <span className="font-medium text-slate-800 dark:text-zinc-200">{src.name}</span>
                  <span className="text-slate-500 dark:text-zinc-500">({src.note})</span>
                </span>
              ))}
            </div>
            {network.tags.length > 0 && (
              <span className="font-mono text-slate-500 dark:text-zinc-400">
                Tags: {network.tags.join(' · ')}
              </span>
            )}
          </div>
        )}
      </section>

      {/* Admin-Only Private SOC Watchlist Hits, Custom Providers & Custom Fields */}
      {((report.iocMatches && report.iocMatches.length > 0) ||
        (report.customProviderResults && report.customProviderResults.length > 0) ||
        (report.customFieldsApplied && report.customFieldsApplied.length > 0)) && (
        <section
          aria-labelledby="ov-admin-soc"
          className="rounded-xl border border-sky-200/80 dark:border-sky-500/30 bg-white dark:bg-[#0A0A0C] overflow-hidden"
        >
          <div className="px-4 py-2.5 border-b border-sky-200/70 dark:border-sky-500/20 bg-sky-50/60 dark:bg-sky-500/[0.06] flex flex-wrap items-center justify-between gap-2">
            <h2
              id="ov-admin-soc"
              className="text-xs font-semibold text-slate-900 dark:text-zinc-100"
            >
              Private SOC Enrichment &amp; Custom Integrations (Admin View)
            </h2>
            {onEscalateCase && (
              <button
                type="button"
                onClick={() => onEscalateCase(report)}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline cursor-pointer"
              >
                <span>Open in TheHive Case</span>
                <ArrowRight className="w-3 h-3" aria-hidden="true" />
              </button>
            )}
          </div>

          <div className="p-4 grid grid-cols-1 lg:grid-cols-3 gap-4 text-xs">
            {report.iocMatches && report.iocMatches.length > 0 && (
              <div className="space-y-2">
                <p className="text-[11px] font-semibold text-red-700 dark:text-red-400">
                  Private Watchlist Hits ({report.iocMatches.length})
                </p>
                <ul className="space-y-1.5">
                  {report.iocMatches.map((m) => (
                    <li
                      key={m.ruleId}
                      className="p-2 rounded-lg border border-red-200/80 dark:border-red-500/30 bg-red-50/50 dark:bg-red-500/[0.06]"
                    >
                      <div className="font-mono font-semibold text-slate-900 dark:text-zinc-100">
                        {m.action.toUpperCase()} · {m.indicator} ({m.severity})
                      </div>
                      <p className="text-[11px] text-slate-600 dark:text-zinc-300 mt-0.5">
                        {m.reason} {m.ticketRef ? `· ${m.ticketRef}` : ''}
                      </p>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {report.customProviderResults && report.customProviderResults.length > 0 && (
              <div className="space-y-2">
                <p className="text-[11px] font-semibold text-slate-600 dark:text-zinc-300">
                  Custom HTTP Threat Feeds ({report.customProviderResults.length})
                </p>
                <ul className="space-y-1.5">
                  {report.customProviderResults.map((cp) => (
                    <li
                      key={cp.id}
                      className="p-2 rounded-lg border border-slate-200 dark:border-zinc-800 bg-slate-50/70 dark:bg-[#050507]"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-slate-900 dark:text-zinc-100">
                          {cp.name}
                        </span>
                        <span
                          className={`font-mono text-[10px] ${
                            cp.ok ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-500'
                          }`}
                        >
                          HTTP {cp.statusCode} · {cp.latencyMs}ms
                        </span>
                      </div>
                      <p className="font-mono text-[11px] text-slate-600 dark:text-zinc-400 mt-0.5">
                        {cp.verdict ?? '—'} {cp.score ? `· ${cp.score}` : ''}
                      </p>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {report.customFieldsApplied && report.customFieldsApplied.length > 0 && (
              <div className="space-y-2">
                <p className="text-[11px] font-semibold text-slate-600 dark:text-zinc-300">
                  SOC Custom Config Fields ({report.customFieldsApplied.length})
                </p>
                <dl className="divide-y divide-slate-200 dark:divide-zinc-800 border border-slate-200 dark:border-zinc-800 rounded-lg">
                  {report.customFieldsApplied.map((cf) => (
                    <div key={cf.key} className="px-2.5 py-1.5 flex items-center justify-between gap-2">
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
