import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  GitCompareArrows,
  HelpCircle,
  Info,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { IpIntelligenceReport } from '../types/threatIntel';
import {
  buildCorrelationMarkdown,
  correlateTelemetry,
  type CorrelationFinding,
  type CorrelationSeverity,
  type EngineTelemetryRow,
} from '../utils/correlateTelemetry';
import { isSafeExternalUrl } from '../utils/formatters';
import { CompanyIcon } from './CompanyIcon';
import { CountryFlag } from './CountryFlag';

export type CorrelatedTargetSection = 'privacy' | 'threats' | 'ports' | 'geolocation';

interface CorrelatedPanelProps {
  report: IpIntelligenceReport;
  onNavigate: (section: CorrelatedTargetSection) => void;
}

type FindingFilter = 'all' | 'high' | 'conflicts' | 'risk' | 'verified';
type SignalFilter = 'all' | 'flagged' | 'clean';

const DOMAIN_LABELS: Record<CorrelationFinding['domain'], string> = {
  reputation: 'Reputation & Blocklists',
  anonymizer: 'Privacy & Egress',
  surface: 'Attack Surface',
  identity: 'Identity & Registry',
  threat_context: 'Campaign Context',
};

const SECTION_LABELS: Record<CorrelatedTargetSection, string> = {
  privacy: 'Privacy & Risk',
  threats: 'Threat Reports',
  ports: 'Ports & CVEs',
  geolocation: 'Geo & Network',
};

function getSeverityVisual(severity: CorrelationSeverity) {
  switch (severity) {
    case 'critical':
      return {
        label: 'Critical Correlation',
        textClass: 'text-red-700 dark:text-red-400',
        Icon: ShieldAlert,
      };
    case 'conflict':
      return {
        label: 'Signal Discrepancy',
        textClass: 'text-amber-700 dark:text-amber-400',
        Icon: GitCompareArrows,
      };
    case 'warning':
      return {
        label: 'Elevated Signal',
        textClass: 'text-amber-700 dark:text-amber-400',
        Icon: AlertTriangle,
      };
    case 'verified':
      return {
        label: 'Verified Alignment',
        textClass: 'text-emerald-700 dark:text-emerald-400',
        Icon: ShieldCheck,
      };
    case 'info':
    default:
      return {
        label: 'Corroborated Context',
        textClass: 'text-sky-700 dark:text-sky-400',
        Icon: Info,
      };
  }
}

function getConsensusToneClass(
  tone: 'critical' | 'warning' | 'verified' | 'clean' | 'neutral'
): string {
  switch (tone) {
    case 'critical':
      return 'text-red-700 dark:text-red-400';
    case 'warning':
      return 'text-amber-700 dark:text-amber-400';
    case 'verified':
    case 'clean':
      return 'text-emerald-700 dark:text-emerald-400';
    default:
      return 'text-slate-700 dark:text-zinc-300';
  }
}

function getSignalCell(state: EngineTelemetryRow['signalState']) {
  switch (state) {
    case 'malicious':
      return {
        label: 'Malicious',
        textClass: 'text-red-700 dark:text-red-400 font-semibold',
        Icon: ShieldAlert,
      };
    case 'suspicious':
      return {
        label: 'Elevated',
        textClass: 'text-amber-700 dark:text-amber-400 font-semibold',
        Icon: AlertTriangle,
      };
    case 'benign':
      return {
        label: 'Benign',
        textClass: 'text-emerald-700 dark:text-emerald-400 font-medium',
        Icon: ShieldCheck,
      };
    case 'clean':
      return {
        label: 'Clean',
        textClass: 'text-emerald-700 dark:text-emerald-400 font-medium',
        Icon: CheckCircle2,
      };
    default:
      return {
        label: 'Unobserved',
        textClass: 'text-slate-500 dark:text-zinc-400 font-medium',
        Icon: HelpCircle,
      };
  }
}

export function CorrelatedPanel({ report, onNavigate }: CorrelatedPanelProps) {
  const [findingFilter, setFindingFilter] = useState<FindingFilter>('all');
  const [signalFilter, setSignalFilter] = useState<SignalFilter>('all');
  const [copyStatus, setCopyStatus] = useState<'idle' | 'copied' | 'failed'>('idle');

  const analysis = useMemo(() => correlateTelemetry(report), [report]);

  const filteredFindings = useMemo(() => {
    switch (findingFilter) {
      case 'high':
        return analysis.findings.filter((f) => f.confidence === 'High');
      case 'conflicts':
        return analysis.findings.filter((f) => f.severity === 'conflict');
      case 'risk':
        return analysis.findings.filter(
          (f) => f.severity === 'critical' || f.severity === 'warning'
        );
      case 'verified':
        return analysis.findings.filter(
          (f) => f.severity === 'verified' || f.severity === 'info'
        );
      default:
        return analysis.findings;
    }
  }, [analysis.findings, findingFilter]);

  const filteredSignals = useMemo(() => {
    switch (signalFilter) {
      case 'flagged':
        return analysis.signalRows.filter(
          (r) => r.signalState === 'malicious' || r.signalState === 'suspicious'
        );
      case 'clean':
        return analysis.signalRows.filter(
          (r) => r.signalState === 'clean' || r.signalState === 'benign'
        );
      default:
        return analysis.signalRows;
    }
  }, [analysis.signalRows, signalFilter]);

  const flaggedSignalsCount = useMemo(
    () =>
      analysis.signalRows.filter(
        (r) => r.signalState === 'malicious' || r.signalState === 'suspicious'
      ).length,
    [analysis.signalRows]
  );

  const cleanSignalsCount = useMemo(
    () =>
      analysis.signalRows.filter(
        (r) => r.signalState === 'clean' || r.signalState === 'benign'
      ).length,
    [analysis.signalRows]
  );

  const hasOtxContext =
    analysis.otxContext.adversaries.length > 0 ||
    analysis.otxContext.malwareFamilies.length > 0 ||
    analysis.otxContext.attackIds.length > 0 ||
    analysis.otxContext.targetedIndustries.length > 0 ||
    analysis.otxContext.topTags.length > 0 ||
    analysis.otxContext.allowlistedValidations.length > 0;

  const handleCopySynthesis = async () => {
    try {
      await navigator.clipboard.writeText(buildCorrelationMarkdown(report, analysis));
      setCopyStatus('copied');
      window.setTimeout(() => setCopyStatus('idle'), 1800);
    } catch {
      setCopyStatus('failed');
      window.setTimeout(() => setCopyStatus('idle'), 2000);
    }
  };

  return (
    <section aria-labelledby="section-correlated-intel" className="space-y-5">
      {/* Header & 4-Column Consensus Strip */}
      <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
        <div className="px-4 py-3.5 sm:px-5 sm:py-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-0.5 min-w-0">
            <h2
              id="section-correlated-intel"
              className="text-base sm:text-lg font-semibold tracking-tight text-slate-900 dark:text-zinc-100"
            >
              Correlated Threat Telemetry
            </h2>
            <p className="text-xs text-slate-500 dark:text-zinc-400">
              {analysis.consensusSummary}
            </p>
          </div>

          <button
            type="button"
            onClick={handleCopySynthesis}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050506] text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 transition-colors whitespace-nowrap shrink-0 self-start lg:self-auto cursor-pointer"
          >
            {copyStatus === 'copied' ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                <span>Copied Synthesis</span>
              </>
            ) : copyStatus === 'failed' ? (
              <>
                <Copy className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400" aria-hidden="true" />
                <span>Copy Failed</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Copy Synthesis</span>
              </>
            )}
          </button>
        </div>

        {/* 4-Column Crisp Divider Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-px border-t border-slate-200 dark:border-zinc-800/80 bg-slate-200 dark:bg-zinc-800/80">
          <div className="px-4 py-3 bg-slate-50 dark:bg-[#060608]">
            <p className="text-[11px] font-medium text-slate-500 dark:text-zinc-400">
              Working TI Coverage
            </p>
            <p className="mt-0.5 text-base sm:text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-zinc-100">
              {analysis.workingEngineCount}{' '}
              <span className="text-xs font-sans font-normal text-slate-500 dark:text-zinc-400">
                engines
              </span>
            </p>
            <p className="text-[11px] text-slate-500 dark:text-zinc-400 font-mono tabular-nums truncate">
              {analysis.totalTelemetrySourcesCount} correlated telemetry layers
            </p>
          </div>

          <div className="px-4 py-3 bg-slate-50 dark:bg-[#060608]">
            <p className="text-[11px] font-medium text-slate-500 dark:text-zinc-400">
              Cross-Engine Consensus
            </p>
            <p
              className={`mt-0.5 text-sm sm:text-base font-semibold truncate ${getConsensusToneClass(
                analysis.consensusTone
              )}`}
            >
              {analysis.consensusLabel}
            </p>
            <p className="text-[11px] text-slate-500 dark:text-zinc-400 font-mono tabular-nums truncate">
              {analysis.agreementRatio
                ? `${analysis.agreementRatio.matching}/${analysis.agreementRatio.total} decisive (${analysis.agreementRatio.percent}%)`
                : 'Single-scope classification'}
            </p>
          </div>

          <div className="px-4 py-3 bg-slate-50 dark:bg-[#060608]">
            <p className="text-[11px] font-medium text-slate-500 dark:text-zinc-400">
              Correlated Findings
            </p>
            <p className="mt-0.5 text-base sm:text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-zinc-100">
              {analysis.findings.length}
            </p>
            <p className="text-[11px] text-slate-500 dark:text-zinc-400 font-mono tabular-nums truncate">
              {analysis.highConfidenceCount} high-confidence synthesis
            </p>
          </div>

          <div className="px-4 py-3 bg-slate-50 dark:bg-[#060608]">
            <p className="text-[11px] font-medium text-slate-500 dark:text-zinc-400">
              Signal Discrepancies
            </p>
            <p
              className={`mt-0.5 text-base sm:text-lg font-semibold font-mono tabular-nums ${
                analysis.conflictsCount > 0
                  ? 'text-amber-700 dark:text-amber-400'
                  : 'text-emerald-700 dark:text-emerald-400'
              }`}
            >
              {analysis.conflictsCount}
            </p>
            <p className="text-[11px] text-slate-500 dark:text-zinc-400 truncate">
              {analysis.conflictsCount > 0
                ? 'Cross-feed contradiction noted'
                : 'No contradictions across feeds'}
            </p>
          </div>
        </div>
      </div>

      {/* Cross-Source Correlated Findings */}
      <div className="space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
          <div>
            <h3 className="text-base font-semibold tracking-tight text-slate-900 dark:text-zinc-100">
              Cross-Source Intelligence Synthesis
            </h3>
            <p className="text-xs text-slate-500 dark:text-zinc-400 mt-0.5">
              Relationships, corroborations, and discrepancies joined across every active TI feed
            </p>
          </div>

          <div
            className="inline-flex items-center p-0.5 rounded-lg bg-slate-100 dark:bg-[#060608] border border-slate-200 dark:border-zinc-800/80 self-start sm:self-auto overflow-x-auto no-scrollbar max-w-full"
            role="tablist"
            aria-label="Filter correlated findings"
          >
            {(
              [
                ['all', `All (${analysis.findings.length})`],
                ['high', `High Confidence (${analysis.highConfidenceCount})`],
                ...(analysis.conflictsCount > 0
                  ? ([['conflicts', `Conflicts (${analysis.conflictsCount})`]] as const)
                  : []),
                ['risk', 'Risk & Warnings'],
                ['verified', 'Verified & Context'],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={findingFilter === key}
                onClick={() => setFindingFilter(key)}
                className={`px-2.5 py-1.5 sm:py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  findingFilter === key
                    ? 'bg-white dark:bg-[#18181B] text-slate-900 dark:text-zinc-100 shadow-xs'
                    : 'text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden divide-y divide-slate-200 dark:divide-zinc-800/80">
          {filteredFindings.length === 0 ? (
            <div className="px-5 py-8 text-center text-xs text-slate-500 dark:text-zinc-400">
              No correlated findings match this filter. Switch back to All to inspect every synthesis rule.
            </div>
          ) : (
            filteredFindings.map((finding) => {
              const sev = getSeverityVisual(finding.severity);
              return (
                <article key={finding.id} className="p-4 sm:px-5 sm:py-4 space-y-2.5">
                  <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2">
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px]">
                        <span className={`inline-flex items-center gap-1 font-semibold ${sev.textClass}`}>
                          <sev.Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                          <span>{sev.label}</span>
                        </span>
                        <span className="text-slate-300 dark:text-zinc-700" aria-hidden="true">
                          ·
                        </span>
                        <span className="text-slate-500 dark:text-zinc-400 font-medium">
                          {DOMAIN_LABELS[finding.domain]}
                        </span>
                        <span className="text-slate-300 dark:text-zinc-700" aria-hidden="true">
                          ·
                        </span>
                        <span className="font-mono text-slate-600 dark:text-zinc-300">
                          {finding.confidence} confidence
                        </span>
                      </div>

                      <h4 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
                        {finding.title}
                      </h4>
                    </div>

                    <button
                      type="button"
                      onClick={() => onNavigate(finding.targetSection)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0 self-start cursor-pointer"
                    >
                      <span>Inspect in {SECTION_LABELS[finding.targetSection]}</span>
                      <ArrowRight className="w-3 h-3" aria-hidden="true" />
                    </button>
                  </div>

                  <p className="text-xs text-slate-700 dark:text-zinc-300 leading-relaxed">
                    {finding.summary}
                  </p>

                  {finding.evidence.length > 0 && (
                    <ul className="space-y-1 text-xs text-slate-600 dark:text-zinc-400 pt-0.5">
                      {finding.evidence.map((line, idx) => (
                        <li key={`${finding.id}-ev-${idx}`} className="flex items-start gap-2">
                          <span className="text-slate-400 dark:text-zinc-600 select-none" aria-hidden="true">
                            ·
                          </span>
                          <span className="leading-snug">{line}</span>
                        </li>
                      ))}
                    </ul>
                  )}

                  <div className="pt-1 text-[11px] text-slate-500 dark:text-zinc-400">
                    <span className="font-medium text-slate-700 dark:text-zinc-300">
                      Correlated Sources:{' '}
                    </span>
                    <span>{finding.contributingSources.join(' · ')}</span>
                  </div>
                </article>
              );
            })
          )}
        </div>
      </div>

      {/* Identity Alignment + OTX Threat Context 2-Column Split */}
      {!report.isPrivateOrReserved && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
          <div
            className={`${
              hasOtxContext ? 'lg:col-span-6' : 'lg:col-span-12'
            } border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden flex flex-col`}
          >
            <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
              <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                Network, WHOIS &amp; Geolocation Alignment
              </h3>
              <button
                type="button"
                onClick={() => onNavigate('geolocation')}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap cursor-pointer"
              >
                <span>Geo &amp; WHOIS</span>
                <ArrowRight className="w-3 h-3" aria-hidden="true" />
              </button>
            </div>

            <dl className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs flex-1">
              <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2.5">
                <dt className="text-slate-500 dark:text-zinc-400 shrink-0">ASN &amp; Organization</dt>
                <dd className="flex items-center sm:justify-end gap-1.5 min-w-0 font-mono text-left sm:text-right text-slate-900 dark:text-zinc-100">
                  {analysis.identityAlignment.org && (
                    <CompanyIcon
                      name={analysis.identityAlignment.org}
                      domain={report.network.domain}
                      className="w-3.5 h-3.5"
                    />
                  )}
                  <span className="break-words">
                    {[analysis.identityAlignment.asn, analysis.identityAlignment.org]
                      .filter(Boolean)
                      .join(' · ') || 'Unavailable'}
                  </span>
                </dd>
              </div>
              <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2.5">
                <dt className="text-slate-500 dark:text-zinc-400 shrink-0">Registry vs. Geolocation</dt>
                <dd className="text-left sm:text-right font-mono tabular-nums">
                  <span
                    className={`inline-flex items-center gap-1.5 flex-wrap sm:justify-end ${
                      analysis.identityAlignment.crossBorder
                        ? 'text-amber-700 dark:text-amber-400 font-medium'
                        : 'text-slate-900 dark:text-zinc-100'
                    }`}
                  >
                    <span>{analysis.identityAlignment.rir ?? 'RIR'}</span>
                    <span className="inline-flex items-center gap-1">
                      (
                      {analysis.identityAlignment.rdapCountry && (
                        <CountryFlag countryCode={analysis.identityAlignment.rdapCountry} />
                      )}
                      <span>{analysis.identityAlignment.rdapCountry ?? '—'}</span>
                      )
                    </span>
                    <span aria-hidden="true">→</span>
                    <span className="inline-flex items-center gap-1">
                      <span>Geo</span>
                      {analysis.identityAlignment.geoCountry && (
                        <CountryFlag countryCode={analysis.identityAlignment.geoCountry} />
                      )}
                      <span>{analysis.identityAlignment.geoCountry ?? '—'}</span>
                    </span>
                  </span>
                </dd>
              </div>
              <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2.5">
                <dt className="text-slate-500 dark:text-zinc-400">DNS &amp; Banner Hostnames</dt>
                <dd className="font-mono tabular-nums text-slate-900 dark:text-zinc-100">
                  {analysis.identityAlignment.ptrCount} PTR ·{' '}
                  {analysis.identityAlignment.hostnameCount} total hostnames
                </dd>
              </div>
              {analysis.identityAlignment.domainMatchesPtr !== null && (
                <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2.5">
                  <dt className="text-slate-500 dark:text-zinc-400">
                    Queried Domain vs. Host Banners
                  </dt>
                  <dd
                    className={
                      analysis.identityAlignment.domainMatchesPtr
                        ? 'font-medium text-emerald-700 dark:text-emerald-400'
                        : 'text-slate-600 dark:text-zinc-300'
                    }
                  >
                    {analysis.identityAlignment.domainMatchesPtr
                      ? 'Forward & reverse names align'
                      : 'Distinct CDN / shared edge hostname'}
                  </dd>
                </div>
              )}
              <div className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2.5">
                <dt className="text-slate-500 dark:text-zinc-400">Surface Footprint</dt>
                <dd className="font-mono tabular-nums text-slate-900 dark:text-zinc-100">
                  {report.openPorts.length} ports · {report.cpes.length} CPEs ·{' '}
                  {report.vulnerabilities.length} CVEs
                </dd>
              </div>
            </dl>
          </div>

          {hasOtxContext && (
            <div className="lg:col-span-6 border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden flex flex-col">
              <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                  Aggregated OTX Threat Context
                </h3>
                <button
                  type="button"
                  onClick={() => onNavigate('threats')}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap cursor-pointer"
                >
                  <span>All Pulses ({report.threatReports.otx.pulseCount})</span>
                  <ArrowRight className="w-3 h-3" aria-hidden="true" />
                </button>
              </div>

              <div className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs flex-1">
                {analysis.otxContext.allowlistedValidations.length > 0 && (
                  <div className="px-4 py-2.5 space-y-0.5">
                    <p className="font-medium text-emerald-700 dark:text-emerald-400">
                      Allowlist Validations
                    </p>
                    <p className="text-slate-600 dark:text-zinc-300 leading-relaxed">
                      {analysis.otxContext.allowlistedValidations.join(' · ')}
                    </p>
                  </div>
                )}

                {analysis.otxContext.adversaries.length > 0 && (
                  <div className="px-4 py-2.5 space-y-0.5">
                    <p className="font-medium text-slate-700 dark:text-zinc-300">
                      Attributed Adversaries
                    </p>
                    <p className="text-slate-600 dark:text-zinc-400 leading-relaxed">
                      {analysis.otxContext.adversaries.join(' · ')}
                    </p>
                  </div>
                )}

                {analysis.otxContext.malwareFamilies.length > 0 && (
                  <div className="px-4 py-2.5 space-y-0.5">
                    <p className="font-medium text-slate-700 dark:text-zinc-300">
                      Correlated Malware Families
                    </p>
                    <p className="text-red-700 dark:text-red-400 font-medium leading-relaxed">
                      {analysis.otxContext.malwareFamilies.join(' · ')}
                    </p>
                  </div>
                )}

                {analysis.otxContext.attackIds.length > 0 && (
                  <div className="px-4 py-2.5 space-y-0.5">
                    <p className="font-medium text-slate-700 dark:text-zinc-300">
                      MITRE ATT&amp;CK Techniques
                    </p>
                    <p className="font-mono text-slate-600 dark:text-zinc-400 leading-relaxed">
                      {analysis.otxContext.attackIds.join(' · ')}
                    </p>
                  </div>
                )}

                {(analysis.otxContext.targetedIndustries.length > 0 ||
                  analysis.otxContext.targetedCountries.length > 0) && (
                  <div className="px-4 py-2.5 space-y-0.5">
                    <p className="font-medium text-slate-700 dark:text-zinc-300">
                      Targeted Sectors &amp; Regions
                    </p>
                    <p className="text-slate-600 dark:text-zinc-400 leading-relaxed">
                      {[
                        ...analysis.otxContext.targetedIndustries,
                        ...analysis.otxContext.targetedCountries,
                      ].join(' · ')}
                    </p>
                  </div>
                )}

                {analysis.otxContext.topTags.length > 0 && (
                  <div className="px-4 py-2.5 space-y-0.5">
                    <p className="font-medium text-slate-700 dark:text-zinc-300">
                      Recurring Pulse Tags
                    </p>
                    <p className="font-mono text-slate-500 dark:text-zinc-400 leading-relaxed">
                      {analysis.otxContext.topTags.join(' · ')}
                    </p>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Working TI Signal Matrix */}
      {analysis.signalRows.length > 0 && (
        <div className="space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
            <div>
              <h3 className="text-base font-semibold tracking-tight text-slate-900 dark:text-zinc-100">
                Working TI Telemetry Matrix
              </h3>
              <p className="text-xs text-slate-500 dark:text-zinc-400 mt-0.5">
                Every active threat engine, blocklist, and registry source contributing to this correlated result
              </p>
            </div>

            <div
              className="inline-flex items-center p-0.5 rounded-lg bg-slate-100 dark:bg-[#060608] border border-slate-200 dark:border-zinc-800/80 self-start sm:self-auto overflow-x-auto no-scrollbar max-w-full"
              role="tablist"
              aria-label="Filter working telemetry layers"
            >
              {(
                [
                  ['all', `All (${analysis.signalRows.length})`],
                  ['flagged', `Flagged (${flaggedSignalsCount})`],
                  ['clean', `Clean / Benign (${cleanSignalsCount})`],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  role="tab"
                  aria-selected={signalFilter === key}
                  onClick={() => setSignalFilter(key)}
                  className={`px-2.5 py-1.5 sm:py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    signalFilter === key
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
            {filteredSignals.length === 0 ? (
              <div className="px-5 py-7 text-center text-xs text-slate-500 dark:text-zinc-400">
                No working telemetry layers match this filter.
              </div>
            ) : (
              <>
                <div className="hidden md:block overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] text-xs font-medium text-slate-500 dark:text-zinc-400">
                        <th className="py-2 pl-4 pr-3 w-44">Source / Layer</th>
                        <th className="py-2 px-3 w-36">Signal</th>
                        <th className="py-2 px-3 w-44">Telemetry Metric</th>
                        <th className="py-2 px-3">Correlated Observation</th>
                        <th className="py-2 px-3 text-right w-24">Findings</th>
                        <th className="py-2 pl-3 pr-4 text-right w-24">Source</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs">
                      {filteredSignals.map((row) => {
                        const sig = getSignalCell(row.signalState);
                        return (
                          <tr
                            key={row.id}
                            className="hover:bg-slate-50/80 dark:hover:bg-zinc-900/70 transition-colors"
                          >
                            <td className="py-2.5 pl-4 pr-3 whitespace-nowrap">
                              <div className="font-medium text-slate-900 dark:text-zinc-100">
                                {row.name}
                              </div>
                              <div className="text-[11px] text-slate-500 dark:text-zinc-400">
                                {row.category}
                              </div>
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap">
                              <span className={`inline-flex items-center gap-1.5 ${sig.textClass}`}>
                                <sig.Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                                <span>{sig.label}</span>
                              </span>
                            </td>
                            <td className="py-2.5 px-3 font-mono tabular-nums text-slate-800 dark:text-zinc-200 whitespace-nowrap">
                              {row.metric}
                            </td>
                            <td className="py-2.5 px-3 text-slate-600 dark:text-zinc-300 leading-snug max-w-xl">
                              {row.detail}
                            </td>
                            <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-zinc-300 whitespace-nowrap">
                              {row.correlatedInCount}
                            </td>
                            <td className="py-2.5 pl-3 pr-4 text-right whitespace-nowrap">
                              {isSafeExternalUrl(row.lookupUrl) ? (
                                <a
                                  href={row.lookupUrl}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="inline-flex items-center gap-1 font-medium text-sky-700 dark:text-sky-400 hover:underline"
                                >
                                  <span>Inspect</span>
                                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                                </a>
                              ) : (
                                <span className="text-slate-400 dark:text-zinc-500">—</span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>

                {/* Mobile Telemetry Cards */}
                <div className="md:hidden divide-y divide-slate-200 dark:divide-zinc-800/80">
                  {filteredSignals.map((row) => {
                    const sig = getSignalCell(row.signalState);
                    return (
                      <div key={row.id} className="p-3.5 space-y-1.5 text-xs">
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0">
                            <p className="font-semibold text-slate-900 dark:text-zinc-100">
                              {row.name}
                            </p>
                            <p className="text-[11px] text-slate-500 dark:text-zinc-400">
                              {row.category}
                            </p>
                          </div>
                          {isSafeExternalUrl(row.lookupUrl) && (
                            <a
                              href={row.lookupUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 h-8 px-2.5 text-xs font-medium rounded-md border border-slate-200 dark:border-zinc-800 bg-slate-50 dark:bg-[#050506] text-sky-700 dark:text-sky-400 shrink-0"
                            >
                              <span>Inspect</span>
                              <ExternalLink className="w-3 h-3" aria-hidden="true" />
                            </a>
                          )}
                        </div>

                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                          <span className={`inline-flex items-center gap-1 ${sig.textClass}`}>
                            <sig.Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                            <span>{sig.label}</span>
                          </span>
                          <span className="text-slate-300 dark:text-zinc-700" aria-hidden="true">·</span>
                          <span className="font-mono tabular-nums text-slate-800 dark:text-zinc-200">
                            {row.metric}
                          </span>
                          <span className="text-slate-300 dark:text-zinc-700" aria-hidden="true">·</span>
                          <span className="font-mono tabular-nums text-slate-500 dark:text-zinc-400">
                            {row.correlatedInCount} correlated
                          </span>
                        </div>

                        <p className="text-slate-600 dark:text-zinc-300 leading-relaxed">
                          {row.detail}
                        </p>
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
