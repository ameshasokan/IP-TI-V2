import React, { useMemo, useState } from 'react';
import {
  Activity,
  Cpu,
  FileSearch,
  HardDrive,
  Network,
  Search,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import {
  analyzeFileForensically,
  evaluateSplunkQuery,
  isPublicIpv4Client,
  parsePcapOrFlowBuffer,
  parsePcapTextOrJson,
  parseSiemLogs,
  parseVolatilityDump,
  type FileForensicAnalysis,
  type PcapParseResult,
  type SiemEvent,
  type VolatilityNetRow,
  type VolatilityProcessRow,
} from '../utils/forensicsParsers';

interface ForensicsSiemWorkbenchProps {
  onLookupIp: (ip: string) => void;
  onLookupIoc: (indicator: string) => void;
}

type WorkbenchSubTab = 'wireshark' | 'splunk' | 'autopsy' | 'volatility';

export const ForensicsSiemWorkbench: React.FC<ForensicsSiemWorkbenchProps> = ({
  onLookupIp,
  onLookupIoc,
}) => {
  const [subTab, setSubTab] = useState<WorkbenchSubTab>('wireshark');

  // Wireshark state
  const [pcapResult, setPcapResult] = useState<PcapParseResult | null>(null);
  const [pcapRawInput, setPcapRawInput] = useState('');
  const [pcapFilter, setPcapFilter] = useState('');
  const [selectedPacketId, setSelectedPacketId] = useState<number | null>(null);

  // Splunk SIEM state
  const [siemEvents, setSiemEvents] = useState<SiemEvent[]>([]);
  const [siemRawInput, setSiemRawInput] = useState('');
  const [splQuery, setSplQuery] = useState('');

  // Autopsy / FTK state
  const [fileAnalysis, setFileAnalysis] = useState<FileForensicAnalysis | null>(null);
  const [fileLoading, setFileLoading] = useState(false);

  // Volatility state
  const [volRawInput, setVolRawInput] = useState('');
  const [volParsed, setVolParsed] = useState<{
    processes: VolatilityProcessRow[];
    connections: VolatilityNetRow[];
    publicIps: string[];
  } | null>(null);

  const [parseError, setParseError] = useState<string | null>(null);

  const handlePcapFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setParseError(null);
    try {
      const buf = await file.arrayBuffer();
      const res = parsePcapOrFlowBuffer(buf, file.name);
      setPcapResult(res);
      setSelectedPacketId(res.packets[0]?.id ?? null);
    } catch {
      setParseError('Unable to dissect packet capture file.');
    }
  };

  const handleParsePcapText = () => {
    setParseError(null);
    const res = parsePcapTextOrJson(pcapRawInput, 'Pasted Flow');
    setPcapResult(res);
    setSelectedPacketId(res.packets[0]?.id ?? null);
  };

  const filteredPackets = useMemo(() => {
    if (!pcapResult) return [];
    const q = pcapFilter.trim().toLowerCase();
    if (!q) return pcapResult.packets;
    return pcapResult.packets.filter(
      (p) =>
        p.protocol.toLowerCase().includes(q) ||
        p.srcIp.toLowerCase().includes(q) ||
        p.dstIp.toLowerCase().includes(q) ||
        p.info.toLowerCase().includes(q) ||
        String(p.dstPort ?? '').includes(q)
    );
  }, [pcapResult, pcapFilter]);

  const selectedPacket = useMemo(
    () => filteredPackets.find((p) => p.id === selectedPacketId) ?? filteredPackets[0] ?? null,
    [filteredPackets, selectedPacketId]
  );

  const handleSiemFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setSiemRawInput(text.slice(0, 400_000));
    setSiemEvents(parseSiemLogs(text));
  };

  const handleParseSiemText = () => {
    setSiemEvents(parseSiemLogs(siemRawInput));
  };

  const splResult = useMemo(
    () => evaluateSplunkQuery(siemEvents, splQuery),
    [siemEvents, splQuery]
  );

  const siemPublicIps = useMemo(() => {
    const set = new Set<string>();
    for (const ev of splResult.filtered) {
      if (ev.srcIp && isPublicIpv4Client(ev.srcIp)) set.add(ev.srcIp);
      if (ev.dstIp && isPublicIpv4Client(ev.dstIp)) set.add(ev.dstIp);
    }
    return Array.from(set).slice(0, 16);
  }, [splResult.filtered]);

  const handleForensicFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setFileLoading(true);
    setParseError(null);
    try {
      const analysis = await analyzeFileForensically(file);
      setFileAnalysis(analysis);
    } catch {
      setParseError('Unable to hash and inspect evidence file.');
    } finally {
      setFileLoading(false);
    }
  };

  const handleParseVolatility = () => {
    setVolParsed(parseVolatilityDump(volRawInput));
  };

  const handleVolatilityFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setVolRawInput(text.slice(0, 300_000));
    setVolParsed(parseVolatilityDump(text));
  };

  const tools: Array<{ id: WorkbenchSubTab; label: string; badge: string; icon: React.ReactNode }> = [
    { id: 'wireshark', label: 'Wireshark PCAP', badge: 'Packets', icon: <Network className="w-3.5 h-3.5" /> },
    { id: 'splunk', label: 'Splunk SIEM', badge: 'Logs & SPL', icon: <Activity className="w-3.5 h-3.5" /> },
    { id: 'autopsy', label: 'Autopsy & FTK', badge: 'Disk / Binary', icon: <HardDrive className="w-3.5 h-3.5" /> },
    { id: 'volatility', label: 'Volatility RAM', badge: 'Memory', icon: <Cpu className="w-3.5 h-3.5" /> },
  ];

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-[#0D0D10] p-4 sm:p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
              Forensics, Packet Inspection & SIEM Hunting Workbench
            </h2>
            <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-0.5">
              100% browser-local execution: captures, logs, disk binaries, and RAM dumps stay in local memory. Only explicitly selected public IPs or SHA-256 hashes query external TI feeds.
            </p>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {tools.map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setSubTab(t.id)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition ${
                  subTab === t.id
                    ? 'bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 border-zinc-900 dark:border-zinc-100'
                    : 'bg-zinc-50 dark:bg-zinc-900/60 text-zinc-700 dark:text-zinc-300 border-zinc-200 dark:border-zinc-800 hover:bg-zinc-100 dark:hover:bg-zinc-800'
                }`}
              >
                {t.icon}
                <span>{t.label}</span>
                <span className="text-[10px] opacity-70 hidden sm:inline">· {t.badge}</span>
              </button>
            ))}
          </div>
        </div>
        {parseError && (
          <div className="mt-3 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-3 py-2 text-xs text-red-700 dark:text-red-300">
            {parseError}
          </div>
        )}
      </div>

      {/* 1. WIRESHARK PCAP DISSECTOR */}
      {subTab === 'wireshark' && (
        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-[#0D0D10] p-4 sm:p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                Network Packet & TLS/DNS Flow Dissector (Wireshark-compatible)
              </h3>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Upload a binary <code className="font-mono">.pcap</code> capture or paste JSON / <code className="font-mono">tcpdump</code> text output. Extracts Ethernet, IPv4, TCP flags, DNS QNAME, and TLS SNI hostnames.
              </p>
            </div>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium cursor-pointer hover:opacity-90">
              <Upload className="w-3.5 h-3.5" />
              <span>Upload .pcap / .json</span>
              <input type="file" accept=".pcap,.cap,.json,.txt,.log" onChange={handlePcapFile} className="hidden" />
            </label>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
            <textarea
              value={pcapRawInput}
              onChange={(e) => setPcapRawInput(e.target.value)}
              rows={3}
              placeholder='Paste tcpdump lines or JSON frames (e.g. [{"srcIp":"192.168.1.10","dstIp":"1.1.1.1","dstPort":443,"protocol":"TLS","info":"ClientHello SNI=one.one.one.one"}])'
              className="lg:col-span-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 px-3 py-2 text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-1 focus:ring-zinc-400"
            />
            <div className="flex flex-col justify-between gap-2">
              <button
                type="button"
                onClick={handleParsePcapText}
                disabled={!pcapRawInput.trim()}
                className="w-full py-2 px-3 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium disabled:opacity-40"
              >
                Dissect Pasted Flow
              </button>
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-zinc-400 absolute left-2.5 top-2.5" />
                <input
                  type="text"
                  value={pcapFilter}
                  onChange={(e) => setPcapFilter(e.target.value)}
                  placeholder="Filter: TLS, DNS, 443, IP..."
                  className="w-full pl-8 pr-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs text-zinc-900 dark:text-zinc-100"
                />
              </div>
            </div>
          </div>

          {pcapResult && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-zinc-600 dark:text-zinc-400 border-t border-zinc-200 dark:border-zinc-800 pt-3">
                <div className="flex flex-wrap items-center gap-3">
                  <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                    {filteredPackets.length} packets
                  </span>
                  {Object.entries(pcapResult.protocolCounts).map(([proto, count]) => (
                    <span key={proto} className="font-mono text-[11px] bg-zinc-100 dark:bg-zinc-900 px-2 py-0.5 rounded">
                      {proto}: {count}
                    </span>
                  ))}
                </div>
                {pcapResult.uniquePublicIps.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] text-zinc-500">Enrich External IP:</span>
                    {pcapResult.uniquePublicIps.slice(0, 6).map((ip) => (
                      <button
                        key={ip}
                        type="button"
                        onClick={() => onLookupIp(ip)}
                        className="font-mono text-[11px] px-2 py-0.5 rounded border border-zinc-300 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-800 dark:text-zinc-200"
                      >
                        {ip} ↗
                      </button>
                    ))}
                  </div>
                )}
              </div>

              <div className="overflow-x-auto max-h-72 border border-zinc-200 dark:border-zinc-800 rounded-lg">
                <table className="w-full text-left border-collapse text-xs">
                  <thead className="bg-zinc-50 dark:bg-zinc-900/90 sticky top-0 text-[11px] uppercase tracking-wider text-zinc-500">
                    <tr>
                      <th className="py-2 px-3">No.</th>
                      <th className="py-2 px-3">Time (s)</th>
                      <th className="py-2 px-3">Source</th>
                      <th className="py-2 px-3">Destination</th>
                      <th className="py-2 px-3">Proto</th>
                      <th className="py-2 px-3">Len</th>
                      <th className="py-2 px-3">Dissected Info</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800/80 font-mono">
                    {filteredPackets.slice(0, 200).map((pkt) => (
                      <tr
                        key={pkt.id}
                        onClick={() => setSelectedPacketId(pkt.id)}
                        className={`cursor-pointer transition ${
                          selectedPacket?.id === pkt.id
                            ? 'bg-zinc-100 dark:bg-zinc-800/70'
                            : 'hover:bg-zinc-50 dark:hover:bg-zinc-900/40'
                        }`}
                      >
                        <td className="py-1.5 px-3 tabular-nums text-zinc-500">{pkt.id}</td>
                        <td className="py-1.5 px-3 tabular-nums text-zinc-500">{pkt.relSec.toFixed(4)}</td>
                        <td className="py-1.5 px-3">{pkt.srcIp}{pkt.srcPort ? `:${pkt.srcPort}` : ''}</td>
                        <td className="py-1.5 px-3">{pkt.dstIp}{pkt.dstPort ? `:${pkt.dstPort}` : ''}</td>
                        <td className="py-1.5 px-3 font-semibold text-zinc-800 dark:text-zinc-200">{pkt.protocol}</td>
                        <td className="py-1.5 px-3 tabular-nums">{pkt.length}</td>
                        <td className="py-1.5 px-3 font-sans truncate max-w-xs text-zinc-700 dark:text-zinc-300">{pkt.info}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {selectedPacket && (
                <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 p-3 text-xs space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                      Frame #{selectedPacket.id} · {selectedPacket.protocol} · {selectedPacket.length} bytes
                    </span>
                    <div className="flex gap-2">
                      {isPublicIpv4Client(selectedPacket.srcIp) && (
                        <button type="button" onClick={() => onLookupIp(selectedPacket.srcIp)} className="text-[11px] underline text-zinc-700 dark:text-zinc-300">
                          Lookup Src {selectedPacket.srcIp}
                        </button>
                      )}
                      {isPublicIpv4Client(selectedPacket.dstIp) && (
                        <button type="button" onClick={() => onLookupIp(selectedPacket.dstIp)} className="text-[11px] underline text-zinc-700 dark:text-zinc-300">
                          Lookup Dst {selectedPacket.dstIp}
                        </button>
                      )}
                    </div>
                  </div>
                  <div className="font-mono text-[11px] text-zinc-600 dark:text-zinc-400 break-all">
                    {selectedPacket.hexPreview || selectedPacket.info}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* 2. SPLUNK SIEM LOG THREAT HUNTER */}
      {subTab === 'splunk' && (
        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-[#0D0D10] p-4 sm:p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                Log Threat Hunting & SPL Query Engine (Splunk-compatible)
              </h3>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Index syslog, firewall CSV, or JSONL logs locally and hunt using SPL syntax (<code className="font-mono">level=ERROR | stats count by src_ip</code> or <code className="font-mono">status&gt;=400</code>).
              </p>
            </div>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium cursor-pointer hover:opacity-90">
              <Upload className="w-3.5 h-3.5" />
              <span>Load .log / .jsonl</span>
              <input type="file" accept=".log,.txt,.json,.jsonl,.csv,.cef" onChange={handleSiemFile} className="hidden" />
            </label>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-4 gap-3">
            <textarea
              value={siemRawInput}
              onChange={(e) => setSiemRawInput(e.target.value)}
              rows={3}
              placeholder="Paste syslog, firewall DENY, nginx access, or JSONL security events..."
              className="lg:col-span-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 px-3 py-2 text-xs font-mono text-zinc-900 dark:text-zinc-100"
            />
            <button
              type="button"
              onClick={handleParseSiemText}
              disabled={!siemRawInput.trim()}
              className="py-2 px-3 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium disabled:opacity-40"
            >
              Index Events
            </button>
          </div>

          <div className="flex flex-col sm:flex-row gap-2">
            <input
              type="text"
              value={splQuery}
              onChange={(e) => setSplQuery(e.target.value)}
              placeholder='SPL Hunt Query (e.g. level=ERROR status>=400 | stats count by src_ip)'
              className="flex-1 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 px-3 py-2 text-xs font-mono text-zinc-900 dark:text-zinc-100"
            />
            {['level=ERROR | stats count by src_ip', 'status>=400 | stats count by status', ''].map((preset, i) => (
              <button
                key={i}
                type="button"
                onClick={() => setSplQuery(preset)}
                className="px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-800 text-[11px] font-mono text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800"
              >
                {preset ? preset.split('|')[1]?.trim() || preset : 'Reset'}
              </button>
            ))}
          </div>

          {siemEvents.length > 0 && (
            <div className="space-y-3 border-t border-zinc-200 dark:border-zinc-800 pt-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                  Matched {splResult.filtered.length} of {siemEvents.length} indexed events
                </span>
                {siemPublicIps.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] text-zinc-500">Extracted IPs:</span>
                    {siemPublicIps.slice(0, 6).map((ip) => (
                      <button
                        key={ip}
                        type="button"
                        onClick={() => onLookupIp(ip)}
                        className="font-mono text-[11px] px-2 py-0.5 rounded border border-zinc-300 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800"
                      >
                        {ip} ↗
                      </button>
                    ))}
                  </div>
                )}
              </div>

              {splResult.statsRows && (
                <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-2">
                  {splResult.statsRows.map((row) => (
                    <div
                      key={row.key}
                      className="flex items-center justify-between px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs font-mono"
                    >
                      <span className="truncate">{row.key}</span>
                      <span className="font-semibold tabular-nums">{row.count}</span>
                    </div>
                  ))}
                </div>
              )}

              <div className="overflow-x-auto max-h-72 border border-zinc-200 dark:border-zinc-800 rounded-lg">
                <table className="w-full text-left border-collapse text-xs">
                  <thead className="bg-zinc-50 dark:bg-zinc-900 sticky top-0 text-[11px] uppercase text-zinc-500">
                    <tr>
                      <th className="py-2 px-3">Timestamp</th>
                      <th className="py-2 px-3">Level</th>
                      <th className="py-2 px-3">Src IP</th>
                      <th className="py-2 px-3">Status</th>
                      <th className="py-2 px-3">Raw Event</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800/80 font-mono">
                    {splResult.filtered.slice(0, 150).map((ev) => (
                      <tr key={ev.id} className="hover:bg-zinc-50 dark:hover:bg-zinc-900/40">
                        <td className="py-1.5 px-3 text-zinc-500 whitespace-nowrap">{ev.timestamp}</td>
                        <td className={`py-1.5 px-3 font-semibold ${
                          ev.level === 'CRITICAL' || ev.level === 'ERROR'
                            ? 'text-red-600 dark:text-red-400'
                            : ev.level === 'WARN'
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-emerald-600 dark:text-emerald-400'
                        }`}>{ev.level}</td>
                        <td className="py-1.5 px-3">
                          {ev.srcIp ? (
                            isPublicIpv4Client(ev.srcIp) ? (
                              <button type="button" onClick={() => onLookupIp(ev.srcIp!)} className="underline">
                                {ev.srcIp}
                              </button>
                            ) : (
                              ev.srcIp
                            )
                          ) : '—'}
                        </td>
                        <td className="py-1.5 px-3 tabular-nums">{ev.status ?? '—'}</td>
                        <td className="py-1.5 px-3 text-zinc-700 dark:text-zinc-300 max-w-md truncate">{ev.message}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* 3. AUTOPSY & FTK BINARY / ARTIFACT EXAMINER */}
      {subTab === 'autopsy' && (
        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-[#0D0D10] p-4 sm:p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                Digital Forensics & Artifact Examiner (Autopsy / FTK Style)
              </h3>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Inspect any suspicious file locally in browser memory: computes MD5/SHA-1/SHA-256 hashes, Shannon entropy, magic-byte masquerading detection, hex header, and embedded IOC strings.
              </p>
            </div>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium cursor-pointer hover:opacity-90">
              <FileSearch className="w-3.5 h-3.5" />
              <span>{fileLoading ? 'Analyzing...' : 'Examine Local File'}</span>
              <input type="file" onChange={handleForensicFile} className="hidden" />
            </label>
          </div>

          {fileAnalysis && (
            <div className="space-y-4 border-t border-zinc-200 dark:border-zinc-800 pt-4">
              <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950">
                  <div className="text-[11px] text-zinc-500">Evidence File</div>
                  <div className="text-xs font-semibold font-mono truncate mt-0.5">{fileAnalysis.fileName}</div>
                  <div className="text-[11px] text-zinc-500 mt-0.5 tabular-nums">{fileAnalysis.sizeBytes.toLocaleString()} bytes</div>
                </div>
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950">
                  <div className="text-[11px] text-zinc-500">Signature / Extension</div>
                  <div className="text-xs font-semibold mt-0.5">{fileAnalysis.detectedSignature}</div>
                  <div className={`text-[11px] mt-0.5 font-medium ${fileAnalysis.extensionMismatch ? 'text-red-600 dark:text-red-400' : 'text-emerald-600 dark:text-emerald-400'}`}>
                    {fileAnalysis.extensionMismatch ? `MASQUERADE ALERT (.${fileAnalysis.declaredExtension})` : `Extension .${fileAnalysis.declaredExtension} matches`}
                  </div>
                </div>
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950">
                  <div className="text-[11px] text-zinc-500">Shannon Entropy (0–8)</div>
                  <div className="text-base font-bold font-mono tabular-nums mt-0.5">{fileAnalysis.entropy}</div>
                  <div className={`text-[11px] mt-0.5 ${fileAnalysis.entropy >= 7.2 ? 'text-amber-600 dark:text-amber-400' : 'text-zinc-500'}`}>
                    {fileAnalysis.entropyAssessment}
                  </div>
                </div>
                <div className="p-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 flex flex-col justify-between">
                  <div className="text-[11px] text-zinc-500">External Hash Check</div>
                  <button
                    type="button"
                    onClick={() => onLookupIoc(fileAnalysis.sha256)}
                    className="mt-1 py-1.5 px-2.5 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium"
                  >
                    Query SHA-256 on VirusTotal ↗
                  </button>
                </div>
              </div>

              <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 p-3 space-y-1.5 font-mono text-[11px]">
                <div><span className="text-zinc-500">SHA-256:</span> <span className="break-all select-all">{fileAnalysis.sha256}</span></div>
                <div><span className="text-zinc-500">SHA-1:  </span> <span className="break-all select-all">{fileAnalysis.sha1}</span></div>
                <div><span className="text-zinc-500">MD5:    </span> <span className="break-all select-all">{fileAnalysis.md5}</span></div>
                <div><span className="text-zinc-500">Hex[48]:</span> <span className="text-zinc-600 dark:text-zinc-400 break-all">{fileAnalysis.hexHeader}</span></div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 p-3 space-y-2">
                  <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                    Suspicious Indicators & Strings ({fileAnalysis.suspiciousStrings.length})
                  </div>
                  {fileAnalysis.suspiciousStrings.length === 0 ? (
                    <p className="text-xs text-zinc-500">No high-risk command strings extracted.</p>
                  ) : (
                    <div className="max-h-40 overflow-y-auto space-y-1 font-mono text-[11px] text-red-700 dark:text-red-300">
                      {fileAnalysis.suspiciousStrings.map((s, idx) => (
                        <div key={idx} className="truncate bg-red-50 dark:bg-red-950/30 px-2 py-0.5 rounded">{s}</div>
                      ))}
                    </div>
                  )}
                </div>
                <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 p-3 space-y-2">
                  <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                    Extracted Network Artifacts (IPs: {fileAnalysis.extractedIps.length}, URLs: {fileAnalysis.extractedUrls.length})
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {fileAnalysis.extractedIps.map((ip) => (
                      <button
                        key={ip}
                        type="button"
                        onClick={() => onLookupIp(ip)}
                        className="font-mono text-[11px] px-2 py-0.5 rounded border border-zinc-300 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800"
                      >
                        {ip} ↗
                      </button>
                    ))}
                    {fileAnalysis.extractedUrls.slice(0, 6).map((url) => (
                      <button
                        key={url}
                        type="button"
                        onClick={() => onLookupIoc(url)}
                        className="font-mono text-[11px] px-2 py-0.5 rounded border border-zinc-300 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 max-w-xs truncate"
                      >
                        {url} ↗
                      </button>
                    ))}
                    {fileAnalysis.extractedIps.length === 0 && fileAnalysis.extractedUrls.length === 0 && (
                      <span className="text-xs text-zinc-500">No IPs or URLs carved from binary strings.</span>
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* 4. VOLATILITY MEMORY FORENSICS */}
      {subTab === 'volatility' && (
        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-[#0D0D10] p-4 sm:p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                Memory Forensics Analyzer (Volatility pslist / netscan / cmdline)
              </h3>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                Paste or load Volatility 2/3 <code className="font-mono">windows.pslist</code> or <code className="font-mono">windows.netscan</code> output to detect anomalous process trees and hunt C2 sockets.
              </p>
            </div>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium cursor-pointer hover:opacity-90">
              <Upload className="w-3.5 h-3.5" />
              <span>Load Volatility Dump</span>
              <input type="file" accept=".txt,.log,.csv" onChange={handleVolatilityFile} className="hidden" />
            </label>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-4 gap-3">
            <textarea
              value={volRawInput}
              onChange={(e) => setVolRawInput(e.target.value)}
              rows={4}
              placeholder="Paste Volatility pslist / netscan output..."
              className="lg:col-span-3 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 px-3 py-2 text-xs font-mono text-zinc-900 dark:text-zinc-100"
            />
            <button
              type="button"
              onClick={handleParseVolatility}
              disabled={!volRawInput.trim()}
              className="py-2 px-3 rounded-lg bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-xs font-medium disabled:opacity-40"
            >
              Audit Memory Artifacts
            </button>
          </div>

          {volParsed && (
            <div className="space-y-4 border-t border-zinc-200 dark:border-zinc-800 pt-3">
              {volParsed.publicIps.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5 text-xs">
                  <span className="text-zinc-500">External Memory Sockets:</span>
                  {volParsed.publicIps.map((ip) => (
                    <button
                      key={ip}
                      type="button"
                      onClick={() => onLookupIp(ip)}
                      className="font-mono text-[11px] px-2 py-0.5 rounded border border-zinc-300 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800"
                    >
                      {ip} ↗
                    </button>
                  ))}
                </div>
              )}

              {volParsed.processes.length > 0 && (
                <div className="overflow-x-auto max-h-64 border border-zinc-200 dark:border-zinc-800 rounded-lg">
                  <table className="w-full text-left border-collapse text-xs font-mono">
                    <thead className="bg-zinc-50 dark:bg-zinc-900 sticky top-0 text-[11px] uppercase text-zinc-500">
                      <tr>
                        <th className="py-2 px-3">PID</th>
                        <th className="py-2 px-3">PPID</th>
                        <th className="py-2 px-3">Process</th>
                        <th className="py-2 px-3">Heuristic Findings</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800/80">
                      {volParsed.processes.map((proc, idx) => (
                        <tr key={`${proc.pid}-${idx}`}>
                          <td className="py-1.5 px-3 tabular-nums">{proc.pid}</td>
                          <td className="py-1.5 px-3 tabular-nums">{proc.ppid}</td>
                          <td className="py-1.5 px-3 font-semibold">{proc.name}</td>
                          <td className="py-1.5 px-3 font-sans">
                            {proc.anomalies.length > 0 ? (
                              <span className="inline-flex items-center gap-1 text-red-600 dark:text-red-400 font-medium">
                                <ShieldAlert className="w-3.5 h-3.5" />
                                {proc.anomalies.join(' · ')}
                              </span>
                            ) : (
                              <span className="text-zinc-500">Normal parent/path</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {volParsed.connections.length > 0 && (
                <div className="overflow-x-auto max-h-56 border border-zinc-200 dark:border-zinc-800 rounded-lg">
                  <table className="w-full text-left border-collapse text-xs font-mono">
                    <thead className="bg-zinc-50 dark:bg-zinc-900 sticky top-0 text-[11px] uppercase text-zinc-500">
                      <tr>
                        <th className="py-2 px-3">Proto</th>
                        <th className="py-2 px-3">Local</th>
                        <th className="py-2 px-3">Foreign</th>
                        <th className="py-2 px-3">State</th>
                        <th className="py-2 px-3">PID / Owner</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800/80">
                      {volParsed.connections.map((conn, idx) => (
                        <tr key={idx}>
                          <td className="py-1.5 px-3">{conn.proto}</td>
                          <td className="py-1.5 px-3">{conn.localAddr}</td>
                          <td className="py-1.5 px-3">
                            {isPublicIpv4Client(conn.foreignIp) ? (
                              <button type="button" onClick={() => onLookupIp(conn.foreignIp)} className="underline">
                                {conn.foreignAddr}
                              </button>
                            ) : (
                              conn.foreignAddr
                            )}
                          </td>
                          <td className="py-1.5 px-3">{conn.state}</td>
                          <td className="py-1.5 px-3">{conn.pid} {conn.owner}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
