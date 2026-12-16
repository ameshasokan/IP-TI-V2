import React, { useEffect, useState } from 'react';
import {
  Bug,
  ExternalLink,
  FileCheck2,
  Loader2,
  Radar,
  Search,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import { analyzeIocViaServer, fetchCveIntelligence } from '../services/adminApi';
import type { CveDetailRecord, IocEnrichmentReport } from '../types/admin';
import type { IpIntelligenceReport } from '../types/threatIntel';
import {
  isPublicIpv4Client,
  parseNessusReport,
  parseNmapOutput,
  type NessusFinding,
  type NmapParsedHost,
} from '../utils/forensicsParsers';

interface NetworkVulnVtPanelProps {
  activeReport: IpIntelligenceReport | null;
  initialIoc?: string | null;
  onLookupIp: (ip: string) => void;
}

export const NetworkVulnVtPanel: React.FC<NetworkVulnVtPanelProps> = ({
  activeReport,
  initialIoc,
  onLookupIp,
}) => {
  const [subTab, setSubTab] = useState<'vt' | 'nmap' | 'nessus'>('vt');

  // VirusTotal / Multi-IOC state
  const [iocInput, setIocInput] = useState(initialIoc ?? '');
  const [iocLoading, setIocLoading] = useState(false);
  const [iocError, setIocError] = useState<string | null>(null);
  const [iocReport, setIocReport] = useState<IocEnrichmentReport | null>(null);

  // Nmap state
  const [nmapRaw, setNmapRaw] = useState('');
  const [nmapHosts, setNmapHosts] = useState<NmapParsedHost[]>([]);

  // Nessus & CVE state
  const [cveInput, setCveInput] = useState('');
  const [cveDetails, setCveDetails] = useState<CveDetailRecord[]>([]);
  const [cveLoading, setCveLoading] = useState(false);
  const [nessusFindings, setNessusFindings] = useState<NessusFinding[]>([]);

  useEffect(() => {
    if (initialIoc) {
      setSubTab('vt');
      setIocInput(initialIoc);
      void runIocLookup(initialIoc);
    }
  }, [initialIoc]);

  useEffect(() => {
    const activeCves = activeReport?.vulnerabilities.map((v) => v.cveId) ?? [];
    if (activeCves.length > 0 && cveDetails.length === 0) {
      void loadCves(activeCves.slice(0, 10));
    }
  }, [activeReport]);

  const runIocLookup = async (indicator: string) => {
    const clean = indicator.trim();
    if (!clean) return;
    setIocLoading(true);
    setIocError(null);
    try {
      const res = await analyzeIocViaServer(clean);
      setIocReport(res);
    } catch (err) {
      setIocError(err instanceof Error ? err.message : 'Unable to analyze indicator.');
    } finally {
      setIocLoading(false);
    }
  };

  const handleHashLocalFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const buf = await file.arrayBuffer();
    const digest = await crypto.subtle.digest('SHA-256', buf);
    const hex = Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    setIocInput(hex);
    await runIocLookup(hex);
  };

  const loadCves = async (ids: string[]) => {
    if (ids.length === 0) return;
    setCveLoading(true);
    try {
      const data = await fetchCveIntelligence(ids);
      setCveDetails(data);
    } catch {
      // ignore non-fatal
    } finally {
      setCveLoading(false);
    }
  };

  const handleNmapFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setNmapRaw(text.slice(0, 300_000));
    setNmapHosts(parseNmapOutput(text));
  };

  const handleNessusFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    const findings = parseNessusReport(text);
    setNessusFindings(findings);
    const extractedCves = Array.from(new Set(findings.flatMap((f) => f.cves))).slice(0, 12);
    if (extractedCves.length > 0) {
      void loadCves(extractedCves);
    }
  };

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-[#0D0D10] p-4 sm:p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
              VirusTotal Multi-IOC, Nmap Discovery & Nessus Vulnerability Assessment
            </h2>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-0.5">
              Analyze file hashes, URLs, and domains; audit exposed services from live telemetry or Nmap scans; score CVEs using CVEDB CVSS, CISA KEV & FIRST EPSS.
            </p>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {[
              { id: 'vt' as const, label: 'VirusTotal IOC', icon: <FileCheck2 className="w-3.5 h-3.5" /> },
              { id: 'nmap' as const, label: 'Nmap Discovery', icon: <Radar className="w-3.5 h-3.5" /> },
              { id: 'nessus' as const, label: 'Nessus & CVE/EPSS', icon: <Bug className="w-3.5 h-3.5" /> },
            ].map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setSubTab(t.id)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition ${
                  subTab === t.id
                    ? 'bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 border-zinc-900 dark:border-zinc-100'
                    : 'bg-zinc-50 dark:bg-zinc-900/60 text-zinc-700 dark:text-zinc-300 border-zinc-200 dark:border-zinc-800'
                }`}
              >
                {t.icon}
                <span>{t.label}</span>
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* VIRUSTOTAL MULTI-IOC ANALYZER */}
      {subTab === 'vt' && (
        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-[#0D0D10] p-4 sm:p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                File Hash, URL & Domain Reputation Analyzer (VirusTotal + OTX + DoH)
              </h3>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Local files are hashed via WebCrypto SHA-256 inside your browser; file contents are never uploaded.
              </p>
            </div>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-zinc-300 dark:border-zinc-700 text-xs font-medium cursor-pointer hover:bg-zinc-100 dark:hover:bg-zinc-800">
              <Upload className="w-3.5 h-3.5" />
              <span>Hash & Check Local File</span>
              <input type="file" onChange={handleHashLocalFile} className="hidden" />
            </label>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void runIocLookup(iocInput);
            }}
            className="flex flex-col sm:flex-row gap-2"
          >
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-zinc-400 absolute left-3 top-2.5" />
              <input
                type="text"
                value={iocInput}
                onChange={(e) => setIocInput(e.target.value)}
                placeholder="Enter SHA-256 / SHA-1 / MD5 hash, domain, or https:// URL..."
                className="w-full pl-9 pr-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs font-mono text-zinc-900 dark:text-zinc-100"
              />
            </div>
            <button
              type="submit"
              disabled={iocLoading || !iocInput.trim()}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium disabled:opacity-40"
            >
              {iocLoading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              <span>Analyze Indicator</span>
            </button>
          </form>

          {iocError && (
            <div className="rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-3 py-2 text-xs text-red-700 dark:text-red-300">
              {iocError}
            </div>
          )}

          {iocReport && (
            <div className="space-y-4 border-t border-zinc-200 dark:border-zinc-800 pt-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="text-[11px] uppercase tracking-wider font-mono text-zinc-500">
                    {iocReport.indicatorType}
                  </span>
                  <h4 className="text-sm font-semibold font-mono break-all text-zinc-900 dark:text-zinc-100">
                    {iocReport.indicator}
                  </h4>
                  <p className="text-xs text-zinc-500 mt-0.5">{iocReport.summary}</p>
                </div>
                <span className={`px-2.5 py-1 rounded-md text-xs font-semibold ${
                  iocReport.verdictLevel === 'high_risk'
                    ? 'bg-red-100 dark:bg-red-950/50 text-red-700 dark:text-red-300'
                    : iocReport.verdictLevel === 'elevated'
                    ? 'bg-amber-100 dark:bg-amber-950/50 text-amber-700 dark:text-amber-300'
                    : 'bg-emerald-100 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300'
                }`}>
                  {iocReport.verdictLabel}
                </span>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950">
                  <div className="text-[11px] text-zinc-500">VT Malicious</div>
                  <div className="text-lg font-bold font-mono tabular-nums text-red-600 dark:text-red-400">
                    {iocReport.vtStats.available ? iocReport.vtStats.malicious : 'No Key'}
                  </div>
                </div>
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950">
                  <div className="text-[11px] text-zinc-500">VT Suspicious</div>
                  <div className="text-lg font-bold font-mono tabular-nums text-amber-600 dark:text-amber-400">
                    {iocReport.vtStats.available ? iocReport.vtStats.suspicious : '—'}
                  </div>
                </div>
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950">
                  <div className="text-[11px] text-zinc-500">VT Harmless</div>
                  <div className="text-lg font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
                    {iocReport.vtStats.available ? iocReport.vtStats.harmless : '—'}
                  </div>
                </div>
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950">
                  <div className="text-[11px] text-zinc-500">OTX Threat Pulses</div>
                  <div className="text-lg font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100">
                    {iocReport.otxStats.pulseCount}
                  </div>
                </div>
              </div>

              {iocReport.dnsRecords && (
                <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 p-3 text-xs space-y-1.5 font-mono">
                  <div className="font-sans font-semibold text-zinc-900 dark:text-zinc-100">DNS over HTTPS Records</div>
                  <div className="flex flex-wrap gap-1.5 items-center">
                    <span className="text-zinc-500">A:</span>
                    {iocReport.dnsRecords.a.length > 0 ? (
                      iocReport.dnsRecords.a.map((ip) => (
                        <button
                          key={ip}
                          type="button"
                          onClick={() => onLookupIp(ip)}
                          className="px-2 py-0.5 rounded border border-zinc-300 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800"
                        >
                          {ip} ↗
                        </button>
                      ))
                    ) : (
                      <span>None</span>
                    )}
                  </div>
                  {iocReport.dnsRecords.mx.length > 0 && (
                    <div><span className="text-zinc-500">MX:</span> {iocReport.dnsRecords.mx.join(', ')}</div>
                  )}
                  {iocReport.dnsRecords.txt.length > 0 && (
                    <div className="truncate"><span className="text-zinc-500">TXT:</span> {iocReport.dnsRecords.txt.join(' · ')}</div>
                  )}
                </div>
              )}

              {iocReport.iocMatches && iocReport.iocMatches.length > 0 && (
                <div className="rounded-lg border border-red-300 dark:border-red-900/70 bg-red-50 dark:bg-red-950/30 p-3 text-xs space-y-1">
                  <div className="font-semibold text-red-700 dark:text-red-300 flex items-center gap-1.5">
                    <ShieldAlert className="w-4 h-4" /> SOC Watchlist Hits ({iocReport.iocMatches.length})
                  </div>
                  {iocReport.iocMatches.map((m) => (
                    <div key={m.ruleId} className="font-mono text-[11px]">
                      [{m.action.toUpperCase()} · {m.severity}] {m.indicator} — {m.reason} ({m.ticketRef || 'No Ticket'})
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* NMAP DISCOVERY & SERVICE EXPOSURE */}
      {subTab === 'nmap' && (
        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-[#0D0D10] p-4 sm:p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                Nmap Network Discovery & Passive Exposure Audit
              </h3>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Combines passive InternetDB/Shodan service census for the active target with local <code className="font-mono">nmap -oX</code> / text scan ingestion (never executes unauthorized active internet scans).
              </p>
            </div>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              <span>Import Nmap XML / Output</span>
              <input type="file" accept=".xml,.nmap,.txt,.gnmap" onChange={handleNmapFile} className="hidden" />
            </label>
          </div>

          {activeReport && activeReport.openPorts.length > 0 && (
            <div className="space-y-2">
              <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                Active Target Passive Port Telemetry: {activeReport.ip} ({activeReport.openPorts.length} open services)
              </div>
              <div className="overflow-x-auto border border-zinc-200 dark:border-zinc-800 rounded-lg">
                <table className="w-full text-left border-collapse text-xs">
                  <thead className="bg-zinc-50 dark:bg-zinc-900 text-[11px] uppercase text-zinc-500">
                    <tr>
                      <th className="py-2 px-3">Port</th>
                      <th className="py-2 px-3">Service</th>
                      <th className="py-2 px-3">Category</th>
                      <th className="py-2 px-3">Exposure</th>
                      <th className="py-2 px-3">Security Guidance</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800/80">
                    {activeReport.openPorts.map((p) => (
                      <tr key={p.port}>
                        <td className="py-1.5 px-3 font-mono font-semibold">{p.port}/{p.protocol}</td>
                        <td className="py-1.5 px-3">{p.service}</td>
                        <td className="py-1.5 px-3 text-zinc-500">{p.category}</td>
                        <td className={`py-1.5 px-3 font-semibold uppercase text-[11px] ${
                          p.exposure === 'high' ? 'text-red-600 dark:text-red-400' : p.exposure === 'elevated' ? 'text-amber-600 dark:text-amber-400' : 'text-emerald-600 dark:text-emerald-400'
                        }`}>{p.exposure}</td>
                        <td className="py-1.5 px-3 text-zinc-600 dark:text-zinc-400">{p.note}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-4 gap-3">
            <textarea
              value={nmapRaw}
              onChange={(e) => setNmapRaw(e.target.value)}
              rows={3}
              placeholder="Paste Nmap XML (<nmaprun>...) or standard Nmap terminal output..."
              className="lg:col-span-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 px-3 py-2 text-xs font-mono"
            />
            <button
              type="button"
              onClick={() => setNmapHosts(parseNmapOutput(nmapRaw))}
              disabled={!nmapRaw.trim()}
              className="py-2 px-3 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium disabled:opacity-40"
            >
              Parse Nmap Scan
            </button>
          </div>

          {nmapHosts.length > 0 && (
            <div className="space-y-3">
              {nmapHosts.map((host, idx) => (
                <div key={idx} className="rounded-lg border border-zinc-200 dark:border-zinc-800 p-3 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-mono font-semibold">
                      {host.ip} {host.hostname ? `(${host.hostname})` : ''} {host.os ? `· OS: ${host.os}` : ''}
                    </span>
                    {isPublicIpv4Client(host.ip) && (
                      <button type="button" onClick={() => onLookupIp(host.ip)} className="underline font-mono">
                        Enrich Host IP ↗
                      </button>
                    )}
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {host.ports.map((p, i) => (
                      <span key={i} className="font-mono text-[11px] px-2 py-0.5 rounded bg-zinc-100 dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800">
                        {p.port}/{p.protocol} {p.state} {p.service} {p.version}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* NESSUS & LIVE CVE/EPSS VULNERABILITY ASSESSMENT */}
      {subTab === 'nessus' && (
        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-[#0D0D10] p-4 sm:p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                Nessus Vulnerability Assessment & Live CVSS / EPSS / KEV Scoring
              </h3>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Import <code className="font-mono">.nessus</code> XML reports or query CVE identifiers against live Shodan CVEDB and FIRST EPSS exploit probability feeds.
              </p>
            </div>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-zinc-300 dark:border-zinc-700 text-xs font-medium cursor-pointer hover:bg-zinc-100 dark:hover:bg-zinc-800">
              <Upload className="w-3.5 h-3.5" />
              <span>Import .nessus / CVE CSV</span>
              <input type="file" accept=".nessus,.xml,.csv,.txt" onChange={handleNessusFile} className="hidden" />
            </label>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              const ids = cveInput.split(/[\s,]+/).filter(Boolean);
              void loadCves(ids);
            }}
            className="flex flex-col sm:flex-row gap-2"
          >
            <input
              type="text"
              value={cveInput}
              onChange={(e) => setCveInput(e.target.value)}
              placeholder="Enter CVE IDs (e.g. CVE-2024-3094, CVE-2021-44228, CVE-2023-44487)"
              className="flex-1 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 px-3 py-2 text-xs font-mono"
            />
            <button
              type="submit"
              disabled={cveLoading || !cveInput.trim()}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium disabled:opacity-40"
            >
              {cveLoading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              <span>Score CVEs (CVSS + EPSS)</span>
            </button>
          </form>

          {cveDetails.length > 0 && (
            <div className="space-y-2.5">
              {cveDetails.map((cve) => (
                <div key={cve.cveId} className="rounded-lg border border-zinc-200 dark:border-zinc-800 p-3.5 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-sm font-bold text-zinc-900 dark:text-zinc-100">{cve.cveId}</span>
                      <span className={`px-2 py-0.5 rounded text-[11px] font-semibold ${
                        cve.severity === 'CRITICAL'
                          ? 'bg-red-100 dark:bg-red-950/60 text-red-700 dark:text-red-300'
                          : cve.severity === 'HIGH'
                          ? 'bg-orange-100 dark:bg-orange-950/60 text-orange-700 dark:text-orange-300'
                          : cve.severity === 'MEDIUM'
                          ? 'bg-amber-100 dark:bg-amber-950/60 text-amber-700 dark:text-amber-300'
                          : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300'
                      }`}>
                        {cve.severity} {cve.cvss !== null ? `· CVSS ${cve.cvss}` : ''}
                      </span>
                      {cve.kev && (
                        <span className="px-2 py-0.5 rounded bg-red-600 text-white text-[11px] font-semibold">
                          CISA KEV EXPLOITED
                        </span>
                      )}
                      {cve.epssScore !== null && (
                        <span className="font-mono text-[11px] text-zinc-600 dark:text-zinc-300 tabular-nums">
                          EPSS: {(cve.epssScore * 100).toFixed(2)}%
                        </span>
                      )}
                    </div>
                    <a
                      href={cve.nvdUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 text-xs text-zinc-600 dark:text-zinc-300 hover:underline"
                    >
                      NVD <ExternalLink className="w-3 h-3" />
                    </a>
                  </div>
                  <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">{cve.summary}</p>
                </div>
              ))}
            </div>
          )}

          {nessusFindings.length > 0 && (
            <div className="overflow-x-auto max-h-72 border border-zinc-200 dark:border-zinc-800 rounded-lg">
              <table className="w-full text-left border-collapse text-xs">
                <thead className="bg-zinc-50 dark:bg-zinc-900 sticky top-0 text-[11px] uppercase text-zinc-500">
                  <tr>
                    <th className="py-2 px-3">Severity</th>
                    <th className="py-2 px-3">Plugin</th>
                    <th className="py-2 px-3">Host:Port</th>
                    <th className="py-2 px-3">CVEs</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800/80">
                  {nessusFindings.map((f, i) => (
                    <tr key={i}>
                      <td className="py-1.5 px-3 font-semibold">{f.severity}{f.cvss ? ` (${f.cvss})` : ''}</td>
                      <td className="py-1.5 px-3">{f.pluginName}</td>
                      <td className="py-1.5 px-3 font-mono">{f.host}:{f.port}</td>
                      <td className="py-1.5 px-3 font-mono">{f.cves.join(', ') || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
