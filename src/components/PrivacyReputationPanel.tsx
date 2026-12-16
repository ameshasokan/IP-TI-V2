import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Info,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type {
  PrivacyDetection,
  ReputationSummary,
  ThreatIntelReports,
} from '../types/threatIntel';
import { isSafeExternalUrl } from '../utils/formatters';
import { CompanyIcon } from './CompanyIcon';

interface PrivacyReputationPanelProps {
  privacy: PrivacyDetection;
  reputation: ReputationSummary;
  threatReports: ThreatIntelReports;
  openPortCount: number;
  vulnCount: number;
  isPrivateOrReserved: boolean;
  hideSectionHeader?: boolean;
}

export function PrivacyReputationPanel({
  privacy,
  reputation,
  threatReports,
  openPortCount,
  vulnCount,
  isPrivateOrReserved,
  hideSectionHeader = false,
}: PrivacyReputationPanelProps) {
  const privacyRows: Array<{
    label: string;
    detected: boolean;
    detail: string;
    severityWhenTrue: 'alert' | 'warn' | 'neutral';
  }> = [
    {
      label: 'VPN',
      detected: privacy.isVpn,
      detail: privacy.vpnOperator?.name
        ? privacy.vpnOperator.name
        : privacy.isVpn
        ? 'VPN exit'
        : 'Not detected',
      severityWhenTrue: 'warn',
    },
    {
      label: 'Proxy',
      detected: privacy.isProxy,
      detail: privacy.isProxy ? privacy.usageType || 'Anonymizing proxy' : 'Not detected',
      severityWhenTrue: 'warn',
    },
    {
      label: 'Tor Exit',
      detected: privacy.isTor,
      detail: privacy.isTor ? 'Active Tor relay' : 'Not detected',
      severityWhenTrue: 'alert',
    },
    {
      label: 'Relay',
      detected: privacy.isRelay,
      detail: privacy.isRelay ? 'Privacy relay' : 'Not detected',
      severityWhenTrue: 'neutral',
    },
    {
      label: 'Hosting',
      detected: privacy.isHosting,
      detail: privacy.isHosting ? 'Datacenter / Cloud' : 'Non-datacenter',
      severityWhenTrue: 'neutral',
    },
    {
      label: 'Mobile',
      detected: privacy.isMobile,
      detail: privacy.isMobile ? 'Cellular carrier' : 'Fixed-line',
      severityWhenTrue: 'neutral',
    },
    {
      label: 'Anycast',
      detected: privacy.isAnycast,
      detail: privacy.isAnycast ? 'Anycast routed' : 'Unicast',
      severityWhenTrue: 'neutral',
    },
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

  const vtTone: 'red' | 'amber' | 'green' | 'neutral' =
    !vtProvider || vtProvider.status !== 'live'
      ? 'neutral'
      : vtProvider.verdict === 'malicious'
      ? 'red'
      : vtProvider.verdict === 'suspicious'
      ? 'amber'
      : 'green';

  const abuseTone: 'red' | 'amber' | 'green' | 'neutral' =
    !abuseProvider || abuseProvider.status !== 'live'
      ? 'neutral'
      : abuseProvider.verdict === 'malicious'
      ? 'red'
      : abuseProvider.verdict === 'suspicious'
      ? 'amber'
      : 'green';

  const otxValidatedBenign = threatReports.otx.validations.some((v) =>
    /whitelist|akamai|cloudflare|google|rfc|false/i.test(`${v.source} ${v.name} ${v.message}`)
  );

  const otxTone: 'red' | 'amber' | 'green' | 'neutral' =
    isPrivateOrReserved || !threatReports.otx.available
      ? 'neutral'
      : threatReports.otx.malwareCount > 0 ||
        (threatReports.otx.pulseCount >= 5 && !otxValidatedBenign)
      ? 'red'
      : threatReports.otx.pulseCount > 0 && !otxValidatedBenign
      ? 'amber'
      : 'green';

  const reputationSignals: Array<{
    label: string;
    value: string;
    tone?: 'red' | 'amber' | 'green' | 'neutral';
  }> = [
    {
      label: 'VirusTotal',
      value: isPrivateOrReserved
        ? 'Skipped (Private IP)'
        : vtProvider?.status === 'live'
        ? vtProvider.score ?? vtProvider.summary
        : vtProvider?.status === 'needs_key'
        ? 'Needs API Key'
        : 'Unavailable',
      tone: isPrivateOrReserved ? 'neutral' : vtTone,
    },
    {
      label: 'AbuseIPDB',
      value: isPrivateOrReserved
        ? 'Skipped (Private IP)'
        : abuseProvider?.status === 'live'
        ? abuseProvider.score ?? abuseProvider.summary
        : abuseProvider?.status === 'needs_key'
        ? 'Needs API Key'
        : 'Unavailable',
      tone: isPrivateOrReserved ? 'neutral' : abuseTone,
    },
    {
      label: 'GreyNoise',
      value: isPrivateOrReserved
        ? 'Skipped (Private IP)'
        : !threatReports.greynoise.available
        ? 'Unavailable'
        : threatReports.greynoise.classification === 'malicious'
        ? 'Malicious Scanner'
        : threatReports.greynoise.riot
        ? `Benign (${threatReports.greynoise.name ?? 'RIOT'})`
        : threatReports.greynoise.noise
        ? 'Internet Scanner'
        : 'Not Observed',
      tone:
        isPrivateOrReserved || !threatReports.greynoise.available
          ? 'neutral'
          : threatReports.greynoise.classification === 'malicious'
          ? 'red'
          : threatReports.greynoise.noise
          ? 'amber'
          : 'green',
    },
    {
      label: 'AlienVault OTX',
      value: isPrivateOrReserved
        ? 'Skipped (Private IP)'
        : !threatReports.otx.available
        ? 'Unavailable'
        : threatReports.otx.malwareCount > 0
        ? `${threatReports.otx.pulseCount} pulses · ${threatReports.otx.malwareCount} malware`
        : otxValidatedBenign && threatReports.otx.pulseCount > 0
        ? `Allowlisted (${threatReports.otx.pulseCount} pulses)`
        : `${threatReports.otx.pulseCount} threat pulse${threatReports.otx.pulseCount === 1 ? '' : 's'}`,
      tone: otxTone,
    },
    {
      label: 'DNSBL Blocklists',
      value: isPrivateOrReserved
        ? 'Skipped (Private IP)'
        : `${threatReports.dnsbl.listedCount} of ${threatReports.dnsbl.checked} listed`,
      tone: isPrivateOrReserved ? 'neutral' : threatReports.dnsbl.listedCount > 0 ? 'red' : 'green',
    },
    {
      label: 'Exposed Surface',
      value: `${openPortCount} port${openPortCount === 1 ? '' : 's'} · ${vulnCount} CVE${vulnCount === 1 ? '' : 's'}`,
      tone: vulnCount >= 10 ? 'amber' : 'neutral',
    },
  ];

  return (
    <section aria-labelledby="section-privacy-risk" className="space-y-3.5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div>
          <h2
            id="section-privacy-risk"
            className="text-base font-semibold tracking-tight text-slate-900 dark:text-zinc-100"
          >
            {hideSectionHeader ? 'Privacy Detection & Reputation Risk' : 'Privacy & Risk Assessment'}
          </h2>
          <p className="text-xs text-slate-500 dark:text-zinc-400 mt-0.5">
            Separate anonymizer detection flags and multi-engine reputation risk scoring
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        {/* Separate Card 1: Privacy Detection */}
        <section
          aria-labelledby="section-privacy-detection"
          className="lg:col-span-6 border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden flex flex-col"
        >
          <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
            <h3
              id="section-privacy-detection"
              className="text-xs font-semibold text-slate-900 dark:text-zinc-100"
            >
              Privacy Detection
            </h3>
            <span
              className={`text-xs font-medium ${
                privacy.isAnonymous
                  ? 'text-amber-700 dark:text-amber-400'
                  : 'text-slate-500 dark:text-zinc-400'
              }`}
            >
              {privacy.isAnonymous ? 'Anonymizer Detected' : 'Direct Connection'}
            </span>
          </div>

          <dl className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs flex-1">
            {privacyRows.map((row) => (
              <div
                key={row.label}
                className="flex items-center justify-between gap-4 px-4 py-2.5 hover:bg-slate-50/70 dark:hover:bg-zinc-900/70 transition-colors"
              >
                <div className="min-w-0">
                  <dt className="font-medium text-slate-900 dark:text-zinc-100">{row.label}</dt>
                  <p className="flex items-center gap-1.5 text-[11px] text-slate-500 dark:text-zinc-400 mt-0.5 min-w-0">
                    {row.label === 'VPN' && privacy.vpnOperator?.name && (
                      <CompanyIcon name={privacy.vpnOperator.name} className="w-3.5 h-3.5" />
                    )}
                    <span className="truncate">{row.detail}</span>
                  </p>
                </div>

                <dd className="shrink-0">
                  {row.detected ? (
                    row.severityWhenTrue === 'alert' ? (
                      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-700 dark:text-red-400">
                        <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
                        Yes
                      </span>
                    ) : row.severityWhenTrue === 'warn' ? (
                      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-700 dark:text-amber-400">
                        <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
                        Yes
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-sky-700 dark:text-sky-400">
                        <Info className="w-4 h-4 shrink-0" aria-hidden="true" />
                        Yes
                      </span>
                    )
                  ) : (
                    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-zinc-400">
                      <CheckCircle2 className="w-3.5 h-3.5 text-slate-400 dark:text-zinc-600 shrink-0" aria-hidden="true" />
                      No
                    </span>
                  )}
                </dd>
              </div>
            ))}
          </dl>

          {privacy.vpnOperator && (
            <div className="px-4 py-3 border-t border-slate-200 dark:border-zinc-800/80 bg-slate-50/80 dark:bg-[#060608] space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <h4 className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-zinc-100 min-w-0">
                  <CompanyIcon name={privacy.vpnOperator.name} className="w-4 h-4" />
                  <span className="truncate">
                    VPN Provider Profile: {privacy.vpnOperator.name}
                  </span>
                </h4>
                {isSafeExternalUrl(privacy.vpnOperator.url) && (
                  <a
                    href={privacy.vpnOperator.url!}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
                  >
                    <span>Provider Site</span>
                    <ExternalLink className="w-3 h-3" aria-hidden="true" />
                  </a>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-600 dark:text-zinc-400">
                {privacy.vpnOperator.anonymity && (
                  <span>
                    Anonymity:{' '}
                    <strong className="font-medium capitalize text-slate-900 dark:text-zinc-200">
                      {privacy.vpnOperator.anonymity}
                    </strong>
                  </span>
                )}
                {privacy.vpnOperator.protocols.length > 0 && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span>
                      Protocols:{' '}
                      <strong className="font-mono font-medium text-slate-900 dark:text-zinc-200">
                        {privacy.vpnOperator.protocols.join(', ')}
                      </strong>
                    </span>
                  </>
                )}
                {privacy.vpnOperator.loggingPolicy && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span>
                      Logging:{' '}
                      <strong className="font-medium capitalize text-slate-900 dark:text-zinc-200">
                        {privacy.vpnOperator.loggingPolicy}
                      </strong>
                    </span>
                  </>
                )}
                {privacy.vpnOperator.anonymousPayments && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span>
                      Anonymous Pay:{' '}
                      <strong className="font-medium capitalize text-slate-900 dark:text-zinc-200">
                        {privacy.vpnOperator.anonymousPayments}
                      </strong>
                    </span>
                  </>
                )}
              </div>
            </div>
          )}
        </section>

        {/* Separate Card 2: Reputation Risk */}
        <section
          aria-labelledby="section-reputation-risk"
          className="lg:col-span-6 border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden flex flex-col"
        >
          <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
            <h3
              id="section-reputation-risk"
              className="text-xs font-semibold text-slate-900 dark:text-zinc-100 shrink-0"
            >
              Reputation Risk
            </h3>
            <span
              title={reputation.riskSource ?? undefined}
              className="text-[11px] font-mono text-slate-500 dark:text-zinc-400 truncate max-w-[290px]"
            >
              {reputation.riskSource ?? 'VT · AbuseIPDB · GreyNoise · OTX'}
            </span>
          </div>

          <div className="p-4 border-b border-slate-200 dark:border-zinc-800/80 space-y-2.5">
            <div className="flex items-baseline justify-between gap-4">
              <div className="flex items-baseline gap-2">
                <span className={`text-2xl font-bold font-mono tabular-nums ${riskTextTone}`}>
                  {riskScore !== null ? riskScore : '—'}
                </span>
                <span className="text-xs font-mono text-slate-500 dark:text-zinc-400">/ 100</span>
              </div>
              <span className={`text-xs font-semibold capitalize ${riskTextTone}`}>
                {reputation.riskLevel === 'unknown' ? 'Unscored' : `${reputation.riskLevel} Risk`}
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

            <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 dark:text-zinc-500 tabular-nums">
              <span>0 · Low</span>
              <span>30 · Moderate</span>
              <span>60 · High</span>
              <span>80+ · Critical</span>
            </div>
          </div>

          <dl className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs flex-1">
            {reputationSignals.map((sig) => (
              <div
                key={sig.label}
                className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2.5 hover:bg-slate-50/70 dark:hover:bg-zinc-900/70 transition-colors"
              >
                <dt className="text-slate-500 dark:text-zinc-400 shrink-0">{sig.label}</dt>
                <dd className="text-left sm:text-right font-medium min-w-0 max-w-full break-words">
                  {sig.tone === 'red' ? (
                    <span className="inline-flex items-center gap-1.5 font-semibold text-red-700 dark:text-red-400">
                      <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      {sig.value}
                    </span>
                  ) : sig.tone === 'amber' ? (
                    <span className="inline-flex items-center gap-1.5 font-semibold text-amber-700 dark:text-amber-400">
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      {sig.value}
                    </span>
                  ) : sig.tone === 'green' ? (
                    <span className="inline-flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-400">
                      <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      {sig.value}
                    </span>
                  ) : (
                    <span className="text-slate-800 dark:text-zinc-200">{sig.value}</span>
                  )}
                </dd>
              </div>
            ))}
          </dl>
        </section>
      </div>
    </section>
  );
}
