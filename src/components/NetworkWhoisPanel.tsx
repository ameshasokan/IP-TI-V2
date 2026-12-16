import { useState } from 'react';
import { Check, CheckCircle2, ChevronDown, ChevronRight, Copy, ExternalLink } from 'lucide-react';
import type { NetworkInfo, SourceStatus } from '../types/threatIntel';
import { formatDateShort, isSafeExternalUrl } from '../utils/formatters';
import { CompanyIcon } from './CompanyIcon';
import { CountryFlag } from './CountryFlag';

interface NetworkWhoisPanelProps {
  network: NetworkInfo;
  sources: SourceStatus[];
}

export function NetworkWhoisPanel({ network, sources }: NetworkWhoisPanelProps) {
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [showRawWhois, setShowRawWhois] = useState(false);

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

  const routingRows: Array<{ label: string; value: string; mono?: boolean; copyValue?: string | null }> = [
    { label: 'Autonomous System', value: network.asn ?? '—', mono: true, copyValue: network.asn },
    { label: 'AS Name', value: network.asName ?? '—', mono: true },
    { label: 'Organization', value: network.org ?? '—' },
    { label: 'ISP / Carrier', value: network.isp ?? '—' },
    { label: 'Network Domain', value: network.domain ?? '—', mono: true },
    { label: 'Announced BGP Prefix', value: network.announcedPrefix ?? '—', mono: true, copyValue: network.announcedPrefix },
    { label: 'Abuse Contact', value: network.abuseEmail ?? '—', mono: true, copyValue: network.abuseEmail },
  ];

  const registryRows: Array<{ label: string; value: string; mono?: boolean; copyValue?: string | null }> = [
    { label: 'Regional Registry (RIR)', value: network.rir ?? '—' },
    { label: 'WHOIS Server', value: network.whoisServer ?? '—', mono: true, copyValue: network.whoisServer },
    {
      label: 'Registrant Org',
      value: network.rdapOrg
        ? `${network.rdapOrg}${network.rdapCountry ? ` (${network.rdapCountry})` : ''}`
        : network.rdapCountry ?? '—',
    },
    { label: 'Registrant Address', value: network.rdapAddress ?? '—' },
    { label: 'RDAP Handle', value: network.rdapHandle ?? '—', mono: true, copyValue: network.rdapHandle },
    { label: 'Parent Handle', value: network.rdapParentHandle ?? '—', mono: true },
    {
      label: 'Allocation Name & Type',
      value: network.rdapName
        ? `${network.rdapName}${network.rdapType ? ` · ${network.rdapType}` : ''}`
        : network.rdapType ?? '—',
    },
    { label: 'IP Range', value: network.rdapRange ?? '—', mono: true, copyValue: network.rdapRange },
    {
      label: 'Registered CIDRs',
      value: network.rdapCidrs.length > 0 ? network.rdapCidrs.join(', ') : '—',
      mono: true,
    },
    {
      label: 'Registered / Updated',
      value: network.rdapRegisteredAt
        ? `${formatDateShort(network.rdapRegisteredAt)}${network.rdapUpdatedAt ? ` · Updated ${formatDateShort(network.rdapUpdatedAt)}` : ''}`
        : network.rdapUpdatedAt
        ? `Updated ${formatDateShort(network.rdapUpdatedAt)}`
        : '—',
      mono: true,
    },
    ...(network.whoisMaintainer
      ? [{ label: 'Maintainer / Org ID', value: network.whoisMaintainer, mono: true }]
      : []),
    ...(network.whoisTechContacts.length > 0
      ? [{ label: 'WHOIS Contacts', value: network.whoisTechContacts.join(' · '), mono: true }]
      : []),
    {
      label: 'Registry Status',
      value: network.rdapStatus.length > 0 ? network.rdapStatus.join(' · ') : '—',
    },
  ];

  const domainWhois = network.domainWhois;
  const domainRows: Array<{ label: string; value: string; mono?: boolean; copyValue?: string | null }> = domainWhois
    ? [
        { label: 'Domain', value: domainWhois.domain, mono: true, copyValue: domainWhois.domain },
        {
          label: 'Registrar',
          value: domainWhois.registrar
            ? `${domainWhois.registrar}${domainWhois.ianaId ? ` (IANA ${domainWhois.ianaId})` : ''}`
            : '—',
        },
        {
          label: 'Registered / Expires',
          value: [
            domainWhois.registeredOn ? `Reg ${formatDateShort(domainWhois.registeredOn)}` : null,
            domainWhois.expiresOn ? `Exp ${formatDateShort(domainWhois.expiresOn)}` : null,
            domainWhois.updatedOn ? `Upd ${formatDateShort(domainWhois.updatedOn)}` : null,
          ]
            .filter(Boolean)
            .join(' · ') || '—',
          mono: true,
        },
        {
          label: 'Name Servers',
          value: domainWhois.nameServers.length > 0 ? domainWhois.nameServers.join(', ') : '—',
          mono: true,
        },
        {
          label: 'Domain Status',
          value: domainWhois.status.length > 0 ? domainWhois.status.join(', ') : '—',
        },
        {
          label: 'Registrar Abuse',
          value:
            [domainWhois.abuseEmail, domainWhois.abusePhone].filter(Boolean).join(' · ') || '—',
          mono: true,
          copyValue: domainWhois.abuseEmail,
        },
        {
          label: 'Registrant Region',
          value:
            [domainWhois.registrantState, domainWhois.registrantCountry]
              .filter(Boolean)
              .join(', ') || '—',
        },
      ]
    : [];

  return (
    <section aria-labelledby="section-network" className="space-y-3.5">
      <div>
        <h2
          id="section-network"
          className="text-base font-semibold tracking-tight text-slate-900 dark:text-zinc-100"
        >
          Network Routing, WHOIS/RDAP &amp; DNS
        </h2>
        <p className="text-xs text-slate-500 dark:text-zinc-400 mt-0.5">
          Autonomous system ownership, BGP announcement, Whois.com &amp; RDAP registration, and reverse DNS records
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 items-stretch">
        {/* BGP & Ownership */}
        <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden flex flex-col">
          <div className="px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
              ASN &amp; Routing Ownership
            </h3>
          </div>
          <dl className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs flex-1">
            {routingRows.map((row) => (
              <div
                key={row.label}
                className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2.5 sm:py-2 hover:bg-slate-50/70 dark:hover:bg-zinc-900/70 transition-colors"
              >
                <dt className="text-slate-500 dark:text-zinc-400 shrink-0">{row.label}</dt>
                <dd className="flex items-center gap-2 min-w-0 max-w-full text-left sm:text-right">
                  {(row.label === 'Organization' || row.label === 'ISP / Carrier') &&
                    row.value !== '—' && (
                      <CompanyIcon
                        name={row.value}
                        domain={network.domain}
                        className="w-3.5 h-3.5"
                      />
                    )}
                  <span
                    className={`break-words text-slate-900 dark:text-zinc-100 ${
                      row.mono ? 'font-mono break-all' : 'font-medium'
                    }`}
                  >
                    {row.value}
                  </span>
                  {row.copyValue && (
                    <button
                      type="button"
                      onClick={() => handleCopy(row.label, row.copyValue ?? null)}
                      aria-label={`Copy ${row.label}`}
                      className="p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-zinc-200 transition-colors shrink-0 cursor-pointer"
                      title={`Copy ${row.label}`}
                    >
                      {copiedField === row.label ? (
                        <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  )}
                </dd>
              </div>
            ))}
          </dl>
        </div>

        {/* RDAP / WHOIS Registration */}
        <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden flex flex-col">
          <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
              WHOIS / RDAP Allocation
            </h3>
            <div className="flex items-center gap-3 shrink-0">
              {isSafeExternalUrl(network.whoisComUrl) && (
                <a
                  href={network.whoisComUrl!}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
                >
                  <span>Whois.com</span>
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </a>
              )}
              {isSafeExternalUrl(network.rdapUrl) && (
                <a
                  href={network.rdapUrl!}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
                >
                  <span>RDAP</span>
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </a>
              )}
            </div>
          </div>
          <dl className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs flex-1">
            {registryRows.map((row) => (
              <div
                key={row.label}
                className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2.5 sm:py-2 hover:bg-slate-50/70 dark:hover:bg-zinc-900/70 transition-colors"
              >
                <dt className="text-slate-500 dark:text-zinc-400 shrink-0">{row.label}</dt>
                <dd className="flex items-center gap-1.5 min-w-0 max-w-full text-left sm:text-right">
                  {row.label === 'Registrant Org' && network.rdapOrg && (
                    <CompanyIcon
                      name={network.rdapOrg}
                      domain={network.domain}
                      className="w-3.5 h-3.5"
                    />
                  )}
                  {row.label === 'Registrant Org' && network.rdapCountry && (
                    <CountryFlag countryCode={network.rdapCountry} />
                  )}
                  <span
                    className={`break-words text-slate-900 dark:text-zinc-100 ${
                      row.mono ? 'font-mono break-all' : 'font-medium'
                    }`}
                  >
                    {row.value}
                  </span>
                  {row.copyValue && (
                    <button
                      type="button"
                      onClick={() => handleCopy(row.label, row.copyValue ?? null)}
                      aria-label={`Copy ${row.label}`}
                      className="p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-zinc-200 transition-colors shrink-0 cursor-pointer"
                      title={`Copy ${row.label}`}
                    >
                      {copiedField === row.label ? (
                        <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  )}
                </dd>
              </div>
            ))}
          </dl>
          {(network.whoisDescr.length > 0 || network.rdapRemarks.length > 0 || network.whoisGeofeedUrl) && (
            <div className="px-4 py-2.5 border-t border-slate-200 dark:border-zinc-800/80 bg-slate-50/70 dark:bg-[#060608] text-xs text-slate-600 dark:text-zinc-400 space-y-1">
              <div className="flex items-center justify-between gap-2">
                <p className="font-medium text-slate-700 dark:text-zinc-300">Registry Remarks</p>
                {isSafeExternalUrl(network.whoisGeofeedUrl) && (
                  <a
                    href={network.whoisGeofeedUrl!}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
                  >
                    <span>Geofeed CSV</span>
                    <ExternalLink className="w-3 h-3" aria-hidden="true" />
                  </a>
                )}
              </div>
              {(network.whoisDescr.length > 0 || network.rdapRemarks.length > 0) && (
                <p className="leading-relaxed">
                  {(network.whoisDescr.length > 0 ? network.whoisDescr : network.rdapRemarks).join(' · ')}
                </p>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Domain WHOIS (via Whois.com when resolved from a hostname) */}
      {domainWhois && (
        <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
          <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
              Domain WHOIS ({domainWhois.domain})
            </h3>
            {isSafeExternalUrl(domainWhois.whoisComUrl) && (
              <a
                href={domainWhois.whoisComUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
              >
                <span>Open on Whois.com</span>
                <ExternalLink className="w-3 h-3" aria-hidden="true" />
              </a>
            )}
          </div>
          <dl className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs">
            {domainRows.map((row) => (
              <div
                key={row.label}
                className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2.5 sm:py-2 hover:bg-slate-50/70 dark:hover:bg-zinc-900/70 transition-colors"
              >
                <dt className="text-slate-500 dark:text-zinc-400 shrink-0">{row.label}</dt>
                <dd className="flex items-center gap-1.5 min-w-0 max-w-full text-left sm:text-right">
                  {row.label === 'Registrar' && domainWhois.registrar && (
                    <CompanyIcon
                      name={domainWhois.registrar}
                      domain={domainWhois.domain}
                      className="w-3.5 h-3.5"
                    />
                  )}
                  {row.label === 'Registrant Region' && domainWhois.registrantCountry && (
                    <CountryFlag countryCode={domainWhois.registrantCountry} />
                  )}
                  <span
                    className={`break-words text-slate-900 dark:text-zinc-100 ${
                      row.mono ? 'font-mono break-all' : 'font-medium'
                    }`}
                  >
                    {row.value}
                  </span>
                  {row.copyValue && (
                    <button
                      type="button"
                      onClick={() => handleCopy(`dom-${row.label}`, row.copyValue ?? null)}
                      aria-label={`Copy ${row.label}`}
                      className="p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-zinc-200 transition-colors shrink-0 cursor-pointer"
                      title={`Copy ${row.label}`}
                    >
                      {copiedField === `dom-${row.label}` ? (
                        <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  )}
                </dd>
              </div>
            ))}
          </dl>
        </div>
      )}

      {/* Raw WHOIS Record (from Whois.com) */}
      {network.whoisRawRecord && (
        <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
          <div className="flex items-center justify-between gap-3 px-4 py-2.5 bg-slate-50 dark:bg-[#050506]">
            <button
              type="button"
              onClick={() => setShowRawWhois((prev) => !prev)}
              className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-zinc-100 cursor-pointer"
            >
              {showRawWhois ? (
                <ChevronDown className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
              ) : (
                <ChevronRight className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
              )}
              <span>Raw WHOIS Record (Whois.com)</span>
            </button>
            <button
              type="button"
              onClick={() => void handleCopy('rawWhois', network.whoisRawRecord)}
              className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 dark:text-zinc-300 hover:text-slate-900 dark:hover:text-zinc-100 whitespace-nowrap shrink-0 cursor-pointer"
            >
              {copiedField === 'rawWhois' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy Raw</span>
                </>
              )}
            </button>
          </div>
          {showRawWhois && (
            <pre className="p-4 border-t border-slate-200 dark:border-zinc-800/80 bg-slate-50/40 dark:bg-[#060608] text-[11px] font-mono leading-relaxed text-slate-800 dark:text-zinc-300 overflow-x-auto max-h-80 overflow-y-auto whitespace-pre">
              {network.whoisRawRecord}
            </pre>
          )}
        </div>
      )}

      {/* Hostnames, Reverse DNS & Infrastructure Tags */}
      <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] divide-y divide-slate-200 dark:divide-zinc-800/80 overflow-hidden">
        <div className="grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-slate-200 dark:divide-zinc-800/80">
          <div className="p-3.5 space-y-1">
            <h3 className="text-xs font-medium text-slate-500 dark:text-zinc-400">
              Reverse DNS (PTR)
            </h3>
            {network.ptrRecords.length > 0 ? (
              <ul className="space-y-1 font-mono text-xs text-slate-900 dark:text-zinc-100">
                {network.ptrRecords.map((ptr) => (
                  <li key={ptr} className="truncate">
                    {ptr}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-slate-500 dark:text-zinc-400">No PTR record published</p>
            )}
          </div>

          <div className="p-3.5 space-y-1">
            <h3 className="text-xs font-medium text-slate-500 dark:text-zinc-400">
              Observed Hostnames
            </h3>
            {network.hostnames.length > 0 ? (
              <p className="font-mono text-xs text-slate-900 dark:text-zinc-100 leading-relaxed break-all">
                {network.hostnames.join(' · ')}
              </p>
            ) : (
              <p className="text-xs text-slate-500 dark:text-zinc-400">No hostnames observed</p>
            )}
          </div>

          <div className="p-3.5 space-y-1">
            <h3 className="text-xs font-medium text-slate-500 dark:text-zinc-400">
              Infrastructure Classifications
            </h3>
            {network.tags.length > 0 ? (
              <p className="text-xs font-medium text-slate-900 dark:text-zinc-100 leading-relaxed">
                {network.tags.join(' · ')}
              </p>
            ) : (
              <p className="text-xs text-slate-500 dark:text-zinc-400">None flagged by Shodan</p>
            )}
          </div>
        </div>

        {/* Contributing Intelligence Feeds */}
        {sources.filter((src) => src.ok).length > 0 && (
          <div className="px-4 py-2.5 bg-slate-50/70 dark:bg-[#060608]">
            <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs">
              <span className="font-medium text-slate-600 dark:text-zinc-400">Active Sources:</span>
              {sources
                .filter((src) => src.ok)
                .map((src) => (
                  <span
                    key={src.name}
                    className="inline-flex items-center gap-1.5 text-slate-700 dark:text-zinc-300"
                  >
                    <CheckCircle2
                      className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0"
                      aria-hidden="true"
                    />
                    <span className="font-medium">{src.name}</span>
                    <span className="text-slate-500 dark:text-zinc-400">({src.note})</span>
                  </span>
                ))}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
