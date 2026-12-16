// Pure client-side forensic, packet, log, memory, Nmap, and Nessus parsers.
// Runs 100% locally in browser memory so sensitive evidence files never leave the endpoint.

export interface PcapPacket {
  id: number;
  timestamp: string;
  relSec: number;
  srcIp: string;
  dstIp: string;
  srcPort: number | null;
  dstPort: number | null;
  protocol: string;
  length: number;
  flags: string[];
  info: string;
  hexPreview: string;
}

export interface PcapParseResult {
  format: string;
  packets: PcapPacket[];
  uniquePublicIps: string[];
  protocolCounts: Record<string, number>;
  warnings: string[];
}

export interface SiemEvent {
  id: number;
  timestamp: string;
  level: 'CRITICAL' | 'ERROR' | 'WARN' | 'INFO';
  source: string;
  srcIp: string | null;
  dstIp: string | null;
  status: number | null;
  message: string;
  raw: string;
  fields: Record<string, string>;
}

export interface FileForensicAnalysis {
  fileName: string;
  sizeBytes: number;
  declaredExtension: string;
  detectedSignature: string;
  extensionMismatch: boolean;
  md5: string;
  sha1: string;
  sha256: string;
  entropy: number;
  entropyAssessment: 'Packed / Encrypted Risk' | 'Compressed / Binary' | 'Structured / Text';
  hexHeader: string;
  extractedIps: string[];
  extractedUrls: string[];
  extractedEmails: string[];
  suspiciousStrings: string[];
  asciiStringsSample: string[];
}

export interface VolatilityProcessRow {
  pid: string;
  ppid: string;
  name: string;
  threads?: string;
  handles?: string;
  createTime?: string;
  cmdline?: string;
  anomalies: string[];
}

export interface VolatilityNetRow {
  proto: string;
  localAddr: string;
  foreignAddr: string;
  foreignIp: string;
  state: string;
  pid: string;
  owner: string;
}

export interface NmapParsedHost {
  ip: string;
  hostname: string | null;
  state: string;
  os: string | null;
  ports: Array<{
    port: number;
    protocol: string;
    state: string;
    service: string;
    version: string;
  }>;
}

export interface NessusFinding {
  pluginId: string;
  pluginName: string;
  host: string;
  port: string;
  protocol: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
  cvss: number | null;
  cves: string[];
  synopsis: string;
}

const IPV4_EXTRACT_RE =
  /\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b/g;

export function isPublicIpv4Client(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0 && (parts[2] === 0 || parts[2] === 2)) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && parts[2] === 100) return false;
  if (a === 203 && b === 0 && parts[2] === 113) return false;
  return true;
}

function bytesToHex(bytes: Uint8Array, limit = bytes.length): string {
  const len = Math.min(bytes.length, limit);
  const out: string[] = [];
  for (let i = 0; i < len; i += 1) {
    out.push(bytes[i].toString(16).padStart(2, '0'));
  }
  return out.join(' ');
}

function formatIpv4(bytes: Uint8Array, offset: number): string {
  return `${bytes[offset]}.${bytes[offset + 1]}.${bytes[offset + 2]}.${bytes[offset + 3]}`;
}

function extractDnsQname(payload: Uint8Array): string | null {
  if (payload.length < 17) return null;
  let idx = 12;
  const labels: string[] = [];
  while (idx < payload.length) {
    const len = payload[idx];
    if (len === 0) break;
    if ((len & 0xc0) === 0xc0 || len > 63 || idx + 1 + len > payload.length) break;
    let label = '';
    for (let j = 0; j < len; j += 1) {
      const ch = payload[idx + 1 + j];
      if (ch >= 32 && ch <= 126) label += String.fromCharCode(ch);
    }
    if (label) labels.push(label);
    idx += 1 + len;
  }
  return labels.length > 0 ? labels.join('.') : null;
}

function extractTlsSni(payload: Uint8Array): string | null {
  // TLS Handshake (0x16), ClientHello (0x01)
  if (payload.length < 44 || payload[0] !== 0x16 || payload[5] !== 0x01) return null;
  try {
    let pos = 43; // skip record header(5) + handshake(4) + ver(2) + random(32)
    if (pos >= payload.length) return null;
    const sessIdLen = payload[pos];
    pos += 1 + sessIdLen;
    if (pos + 2 > payload.length) return null;
    const cipherLen = (payload[pos] << 8) | payload[pos + 1];
    pos += 2 + cipherLen;
    if (pos + 1 > payload.length) return null;
    const compLen = payload[pos];
    pos += 1 + compLen;
    if (pos + 2 > payload.length) return null;
    const extTotalLen = (payload[pos] << 8) | payload[pos + 1];
    pos += 2;
    const extEnd = Math.min(payload.length, pos + extTotalLen);
    while (pos + 4 <= extEnd) {
      const extType = (payload[pos] << 8) | payload[pos + 1];
      const extLen = (payload[pos + 2] << 8) | payload[pos + 3];
      pos += 4;
      if (extType === 0x0000 && pos + 5 <= extEnd) {
        const nameLen = (payload[pos + 3] << 8) | payload[pos + 4];
        if (pos + 5 + nameLen <= extEnd) {
          return new TextDecoder().decode(payload.slice(pos + 5, pos + 5 + nameLen));
        }
      }
      pos += extLen;
    }
  } catch {
    return null;
  }
  return null;
}

function dissectPacketFrame(
  rawFrame: Uint8Array,
  linkType: number,
  id: number,
  tsSec: number,
  tsSubSec: number,
  firstTs: number
): PcapPacket {
  let l3Offset = 0;
  let etherType = 0x0800;

  if (linkType === 1 && rawFrame.length >= 14) {
    etherType = (rawFrame[12] << 8) | rawFrame[13];
    l3Offset = 14;
    if (etherType === 0x8100 && rawFrame.length >= 18) {
      etherType = (rawFrame[16] << 8) | rawFrame[17];
      l3Offset = 18;
    }
  } else if (linkType === 113 && rawFrame.length >= 16) {
    etherType = (rawFrame[14] << 8) | rawFrame[15];
    l3Offset = 16;
  } else if (linkType === 101 && rawFrame.length >= 1) {
    const ver = rawFrame[0] >> 4;
    etherType = ver === 6 ? 0x86dd : 0x0800;
    l3Offset = 0;
  }

  let srcIp = '—';
  let dstIp = '—';
  let srcPort: number | null = null;
  let dstPort: number | null = null;
  let protocol = etherType === 0x0806 ? 'ARP' : `ETH 0x${etherType.toString(16)}`;
  const flags: string[] = [];
  let info = `Frame ${rawFrame.length} bytes`;

  if (etherType === 0x0800 && rawFrame.length >= l3Offset + 20) {
    const ihl = (rawFrame[l3Offset] & 0x0f) * 4;
    const protoNum = rawFrame[l3Offset + 9];
    srcIp = formatIpv4(rawFrame, l3Offset + 12);
    dstIp = formatIpv4(rawFrame, l3Offset + 16);
    const l4Offset = l3Offset + Math.max(20, ihl);

    if (protoNum === 6 && rawFrame.length >= l4Offset + 20) {
      srcPort = (rawFrame[l4Offset] << 8) | rawFrame[l4Offset + 1];
      dstPort = (rawFrame[l4Offset + 2] << 8) | rawFrame[l4Offset + 3];
      const dataOff = ((rawFrame[l4Offset + 12] >> 4) & 0x0f) * 4;
      const tcpFlags = rawFrame[l4Offset + 13];
      if (tcpFlags & 0x02) flags.push('SYN');
      if (tcpFlags & 0x10) flags.push('ACK');
      if (tcpFlags & 0x08) flags.push('PSH');
      if (tcpFlags & 0x04) flags.push('RST');
      if (tcpFlags & 0x01) flags.push('FIN');
      protocol =
        srcPort === 443 || dstPort === 443
          ? 'TLS'
          : srcPort === 80 || dstPort === 80
          ? 'HTTP'
          : srcPort === 22 || dstPort === 22
          ? 'SSH'
          : 'TCP';
      const payloadOffset = l4Offset + Math.max(20, dataOff);
      const appPayload = rawFrame.slice(payloadOffset);
      const sni = extractTlsSni(appPayload);
      if (sni) {
        protocol = 'TLS';
        info = `ClientHello SNI=${sni}`;
      } else if (appPayload.length > 0 && protocol === 'HTTP') {
        const firstLine = new TextDecoder()
          .decode(appPayload.slice(0, 96))
          .split(/\r?\n/)[0]
          .replace(/[^\x20-\x7e]/g, '');
        info = firstLine || `${srcPort} -> ${dstPort} [${flags.join(',')}]`;
      } else {
        info = `${srcPort} -> ${dstPort} [${flags.join(', ') || 'DATA'}] len=${appPayload.length}`;
      }
    } else if (protoNum === 17 && rawFrame.length >= l4Offset + 8) {
      srcPort = (rawFrame[l4Offset] << 8) | rawFrame[l4Offset + 1];
      dstPort = (rawFrame[l4Offset + 2] << 8) | rawFrame[l4Offset + 3];
      protocol = srcPort === 53 || dstPort === 53 ? 'DNS' : 'UDP';
      const appPayload = rawFrame.slice(l4Offset + 8);
      if (protocol === 'DNS') {
        const qname = extractDnsQname(appPayload);
        info = qname ? `DNS Query ${qname}` : `DNS ${srcPort} -> ${dstPort}`;
      } else {
        info = `${srcPort} -> ${dstPort} len=${appPayload.length}`;
      }
    } else if (protoNum === 1 && rawFrame.length >= l4Offset + 4) {
      protocol = 'ICMP';
      const icmpType = rawFrame[l4Offset];
      info = icmpType === 8 ? 'Echo (ping) request' : icmpType === 0 ? 'Echo (ping) reply' : `ICMP type=${icmpType}`;
    } else {
      protocol = `IP/${protoNum}`;
      info = `IPv4 protocol=${protoNum}`;
    }
  } else if (etherType === 0x0806 && rawFrame.length >= l3Offset + 28) {
    srcIp = formatIpv4(rawFrame, l3Offset + 14);
    dstIp = formatIpv4(rawFrame, l3Offset + 24);
    const op = (rawFrame[l3Offset + 6] << 8) | rawFrame[l3Offset + 7];
    info = op === 1 ? `Who has ${dstIp}? Tell ${srcIp}` : `${srcIp} is-at ARP Reply`;
  } else if (etherType === 0x86dd) {
    protocol = 'IPv6';
    info = `IPv6 packet (${rawFrame.length} bytes)`;
  }

  const tsMs = tsSec * 1000 + Math.floor(tsSubSec / 1000);
  return {
    id,
    timestamp: new Date(tsMs || Date.now()).toISOString(),
    relSec: Math.max(0, Number((tsSec - firstTs + tsSubSec / 1e6).toFixed(4))),
    srcIp,
    dstIp,
    srcPort,
    dstPort,
    protocol,
    length: rawFrame.length,
    flags,
    info,
    hexPreview: bytesToHex(rawFrame, 64),
  };
}

export function parsePcapOrFlowBuffer(buffer: ArrayBuffer, fileName = 'capture'): PcapParseResult {
  const bytes = new Uint8Array(buffer);
  const warnings: string[] = [];
  const packets: PcapPacket[] = [];

  if (bytes.length >= 24) {
    const view = new DataView(buffer);
    const magicBE = view.getUint32(0, false);
    const magicLE = view.getUint32(0, true);
    let littleEndian: boolean | null = null;
    if (magicLE === 0xa1b2c3d4 || magicLE === 0xa1b23c4d) littleEndian = true;
    else if (magicBE === 0xa1b2c3d4 || magicBE === 0xa1b23c4d) littleEndian = false;

    if (littleEndian !== null) {
      const linkType = view.getUint32(20, littleEndian);
      let offset = 24;
      let count = 0;
      let firstTs = -1;
      while (offset + 16 <= bytes.length && count < 1500) {
        const tsSec = view.getUint32(offset, littleEndian);
        const tsSub = view.getUint32(offset + 4, littleEndian);
        const inclLen = view.getUint32(offset + 8, littleEndian);
        offset += 16;
        if (inclLen > 65535 || offset + inclLen > bytes.length) {
          warnings.push('Truncated frame reached at end of capture.');
          break;
        }
        if (firstTs < 0) firstTs = tsSec;
        const frame = bytes.slice(offset, offset + inclLen);
        packets.push(dissectPacketFrame(frame, linkType, count + 1, tsSec, tsSub, firstTs));
        offset += inclLen;
        count += 1;
      }

      const publicIpSet = new Set<string>();
      const protocolCounts: Record<string, number> = {};
      for (const pkt of packets) {
        protocolCounts[pkt.protocol] = (protocolCounts[pkt.protocol] ?? 0) + 1;
        if (isPublicIpv4Client(pkt.srcIp)) publicIpSet.add(pkt.srcIp);
        if (isPublicIpv4Client(pkt.dstIp)) publicIpSet.add(pkt.dstIp);
      }
      return {
        format: `Libpcap Binary (${fileName})`,
        packets,
        uniquePublicIps: Array.from(publicIpSet),
        protocolCounts,
        warnings,
      };
    }
  }

  // Fallback: JSON or text packet flow capture
  const text = new TextDecoder().decode(bytes);
  return parsePcapTextOrJson(text, fileName);
}

export function parsePcapTextOrJson(text: string, label = 'flow-text'): PcapParseResult {
  const packets: PcapPacket[] = [];
  const warnings: string[] = [];
  const trimmed = text.trim();
  if (!trimmed) {
    return { format: 'Empty', packets: [], uniquePublicIps: [], protocolCounts: {}, warnings: [] };
  }

  try {
    const parsed = JSON.parse(trimmed) as unknown;
    const arr = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === 'object' && Array.isArray((parsed as Record<string, unknown>).packets)
      ? ((parsed as Record<string, unknown>).packets as unknown[])
      : null;

    if (arr) {
      arr.slice(0, 1500).forEach((item, idx) => {
        if (!item || typeof item !== 'object') return;
        const obj = item as Record<string, unknown>;
        packets.push({
          id: idx + 1,
          timestamp: String(obj.timestamp ?? obj.time ?? new Date().toISOString()),
          relSec: typeof obj.relSec === 'number' ? obj.relSec : idx * 0.015,
          srcIp: String(obj.srcIp ?? obj.src ?? obj.source ?? '—'),
          dstIp: String(obj.dstIp ?? obj.dst ?? obj.dest ?? '—'),
          srcPort: typeof obj.srcPort === 'number' ? obj.srcPort : null,
          dstPort: typeof obj.dstPort === 'number' ? obj.dstPort : null,
          protocol: String(obj.protocol ?? obj.proto ?? 'TCP').toUpperCase(),
          length: typeof obj.length === 'number' ? obj.length : 64,
          flags: Array.isArray(obj.flags) ? obj.flags.map(String) : [],
          info: String(obj.info ?? obj.summary ?? 'Parsed packet flow'),
          hexPreview: String(obj.hex ?? ''),
        });
      });
    }
  } catch {
    // Parse line-based tcpdump / tshark / flow text
    const lines = trimmed.split(/\r?\n/).slice(0, 1500);
    lines.forEach((line, idx) => {
      const clean = line.trim();
      if (!clean) return;
      const ips = clean.match(IPV4_EXTRACT_RE) ?? [];
      const protoMatch = /\b(TCP|UDP|TLS|HTTP|HTTPS|DNS|ICMP|SSH|SMB|ARP)\b/i.exec(clean);
      const portMatches = [...clean.matchAll(/\.(\d{1,5})\b|:(\d{1,5})\b/g)]
        .map((m) => Number(m[1] || m[2]))
        .filter((n) => n > 0 && n <= 65535);
      packets.push({
        id: idx + 1,
        timestamp: new Date().toISOString(),
        relSec: Number((idx * 0.02).toFixed(3)),
        srcIp: ips[0] ?? '—',
        dstIp: ips[1] ?? '—',
        srcPort: portMatches[0] ?? null,
        dstPort: portMatches[1] ?? null,
        protocol: protoMatch ? protoMatch[1].toUpperCase() : 'IP',
        length: clean.length,
        flags: /SYN|ACK|RST|FIN|PSH/.test(clean) ? ['TCP'] : [],
        info: clean.slice(0, 180),
        hexPreview: '',
      });
    });
  }

  if (packets.length === 0) {
    warnings.push('No valid .pcap binary header or JSON/text packet frames recognized.');
  }

  const publicIpSet = new Set<string>();
  const protocolCounts: Record<string, number> = {};
  for (const pkt of packets) {
    protocolCounts[pkt.protocol] = (protocolCounts[pkt.protocol] ?? 0) + 1;
    if (isPublicIpv4Client(pkt.srcIp)) publicIpSet.add(pkt.srcIp);
    if (isPublicIpv4Client(pkt.dstIp)) publicIpSet.add(pkt.dstIp);
  }

  return {
    format: `Packet / Flow Log (${label})`,
    packets,
    uniquePublicIps: Array.from(publicIpSet),
    protocolCounts,
    warnings,
  };
}

export function parseSiemLogs(rawText: string): SiemEvent[] {
  const lines = rawText.split(/\r?\n/).slice(0, 3000);
  const events: SiemEvent[] = [];

  lines.forEach((rawLine, idx) => {
    const line = rawLine.trim();
    if (!line) return;

    let level: SiemEvent['level'] = 'INFO';
    if (/\b(crit|critical|emerg|alert|malware|blocked|ransomware)\b/i.test(line)) {
      level = 'CRITICAL';
    } else if (/\b(err|error|fail|failed|denied|unauthorized|4\d\d|5\d\d)\b/i.test(line)) {
      level = 'ERROR';
    } else if (/\b(warn|warning|retry|timeout|suspicious)\b/i.test(line)) {
      level = 'WARN';
    }

    let source = 'syslog';
    let timestamp = '';
    let srcIp: string | null = null;
    let dstIp: string | null = null;
    let status: number | null = null;
    const fields: Record<string, string> = {};

    if (line.startsWith('{') && line.endsWith('}')) {
      try {
        const obj = JSON.parse(line) as Record<string, unknown>;
        for (const [k, v] of Object.entries(obj)) {
          if (v !== null && v !== undefined) fields[k] = String(v);
        }
        timestamp = String(obj.timestamp ?? obj.time ?? obj['@timestamp'] ?? '');
        source = String(obj.source ?? obj.sourcetype ?? obj.service ?? 'json');
        srcIp = typeof obj.src_ip === 'string' ? obj.src_ip : typeof obj.ip === 'string' ? obj.ip : null;
        dstIp = typeof obj.dst_ip === 'string' ? obj.dst_ip : null;
        status = typeof obj.status === 'number' ? obj.status : null;
        if (typeof obj.level === 'string') {
          const lv = obj.level.toUpperCase();
          if (lv.includes('CRIT')) level = 'CRITICAL';
          else if (lv.includes('ERR')) level = 'ERROR';
          else if (lv.includes('WARN')) level = 'WARN';
        }
      } catch {
        // fallback regex
      }
    }

    const ips = line.match(IPV4_EXTRACT_RE) ?? [];
    if (!srcIp && ips[0]) srcIp = ips[0];
    if (!dstIp && ips[1]) dstIp = ips[1];

    if (!timestamp) {
      const tsMatch =
        /(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})/.exec(
          line
        );
      timestamp = tsMatch ? tsMatch[1] : `Line ${idx + 1}`;
    }

    if (status === null) {
      const stMatch = /\b(?:status[=:\s]+|" )\s*([1-5]\d{2})\b/i.exec(line);
      if (stMatch) status = Number(stMatch[1]);
    }

    if (srcIp) fields.src_ip = srcIp;
    if (dstIp) fields.dst_ip = dstIp;
    if (status !== null) fields.status = String(status);
    fields.level = level;
    fields.source = source;

    events.push({
      id: idx + 1,
      timestamp,
      level,
      source,
      srcIp,
      dstIp,
      status,
      message: line.slice(0, 260),
      raw: line,
      fields,
    });
  });

  return events;
}

export function evaluateSplunkQuery(
  events: SiemEvent[],
  queryStr: string
): {
  filtered: SiemEvent[];
  statsRows: Array<{ key: string; count: number }> | null;
  statsField: string | null;
} {
  const parts = queryStr.split('|').map((s) => s.trim());
  const searchPart = parts[0] ?? '';
  const pipePart = parts[1] ?? '';

  const tokens = searchPart
    .split(/\s+/)
    .map((t) => t.trim())
    .filter(Boolean);

  const filtered = events.filter((ev) => {
    for (const tok of tokens) {
      const geMatch = /^([a-zA-Z0-9_]+)>=(\d+)$/.exec(tok);
      if (geMatch) {
        const val = Number(ev.fields[geMatch[1]] ?? ev.status ?? NaN);
        if (!Number.isFinite(val) || val < Number(geMatch[2])) return false;
        continue;
      }
      const eqMatch = /^([a-zA-Z0-9_]+)=([^\s]+)$/.exec(tok);
      if (eqMatch) {
        const key = eqMatch[1];
        const expected = eqMatch[2].replace(/^["']|["']$/g, '').toLowerCase();
        const actual = String(ev.fields[key] ?? (key === 'ip' ? `${ev.srcIp ?? ''} ${ev.dstIp ?? ''}` : '')).toLowerCase();
        if (!actual.includes(expected)) return false;
        continue;
      }
      if (!ev.raw.toLowerCase().includes(tok.toLowerCase())) return false;
    }
    return true;
  });

  if (pipePart) {
    const statsMatch = /^stats\s+count\s+by\s+([a-zA-Z0-9_]+)$/i.exec(pipePart);
    if (statsMatch) {
      const field = statsMatch[1];
      const counts = new Map<string, number>();
      for (const ev of filtered) {
        const k = ev.fields[field] ?? (field === 'ip' ? ev.srcIp : null) ?? '(none)';
        counts.set(k, (counts.get(k) ?? 0) + 1);
      }
      const statsRows = Array.from(counts.entries())
        .map(([key, count]) => ({ key, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 25);
      return { filtered, statsRows, statsField: field };
    }
  }

  return { filtered, statsRows: null, statsField: null };
}

// Pure TS MD5 (RFC 1321) for client-side Autopsy/FTK/VT local file hashing
function computeMd5Hex(bytes: Uint8Array): string {
  function cmn(q: number, a: number, b: number, x: number, s: number, t: number) {
    a = (a + q + x + t) | 0;
    return (((a << s) | (a >>> (32 - s))) + b) | 0;
  }
  function ff(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
    return cmn((b & c) | (~b & d), a, b, x, s, t);
  }
  function gg(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
    return cmn((b & d) | (c & ~d), a, b, x, s, t);
  }
  function hh(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
    return cmn(b ^ c ^ d, a, b, x, s, t);
  }
  function ii(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
    return cmn(c ^ (b | ~d), a, b, x, s, t);
  }

  const origLenBits = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const lenView = new DataView(padded.buffer);
  lenView.setUint32(paddedLen - 8, origLenBits >>> 0, true);
  lenView.setUint32(paddedLen - 4, Math.floor(bytes.length / 0x20000000), true);

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;

  for (let i = 0; i < paddedLen; i += 64) {
    const M = new Int32Array(16);
    for (let j = 0; j < 16; j += 1) {
      M[j] = lenView.getInt32(i + j * 4, true);
    }
    let a = a0;
    let b = b0;
    let c = c0;
    let d = d0;

    a = ff(a, b, c, d, M[0], 7, -680876936); d = ff(d, a, b, c, M[1], 12, -389564586); c = ff(c, d, a, b, M[2], 17, 606105819); b = ff(b, c, d, a, M[3], 22, -1044525330);
    a = ff(a, b, c, d, M[4], 7, -176418897); d = ff(d, a, b, c, M[5], 12, 1200080426); c = ff(c, d, a, b, M[6], 17, -1473231341); b = ff(b, c, d, a, M[7], 22, -45705983);
    a = ff(a, b, c, d, M[8], 7, 1770035416); d = ff(d, a, b, c, M[9], 12, -1958414417); c = ff(c, d, a, b, M[10], 17, -42063); b = ff(b, c, d, a, M[11], 22, -1990404162);
    a = ff(a, b, c, d, M[12], 7, 1804603682); d = ff(d, a, b, c, M[13], 12, -40341101); c = ff(c, d, a, b, M[14], 17, -1502002290); b = ff(b, c, d, a, M[15], 22, 1236535329);

    a = gg(a, b, c, d, M[1], 5, -165796510); d = gg(d, a, b, c, M[6], 9, -1069501632); c = gg(c, d, a, b, M[11], 14, 643717713); b = gg(b, c, d, a, M[0], 20, -373897302);
    a = gg(a, b, c, d, M[5], 5, -701558691); d = gg(d, a, b, c, M[10], 9, 38016083); c = gg(c, d, a, b, M[15], 14, -660478335); b = gg(b, c, d, a, M[4], 20, -405537848);
    a = gg(a, b, c, d, M[9], 5, 568446438); d = gg(d, a, b, c, M[14], 9, -1019803690); c = gg(c, d, a, b, M[3], 14, -187363961); b = gg(b, c, d, a, M[8], 20, 1163531501);
    a = gg(a, b, c, d, M[13], 5, -1444681467); d = gg(d, a, b, c, M[2], 9, -51403784); c = gg(c, d, a, b, M[7], 14, 1735328473); b = gg(b, c, d, a, M[12], 20, -1926607734);

    a = hh(a, b, c, d, M[5], 4, -378558); d = hh(d, a, b, c, M[8], 11, -2022574463); c = hh(c, d, a, b, M[11], 16, 1839030562); b = hh(b, c, d, a, M[14], 23, -35309556);
    a = hh(a, b, c, d, M[1], 4, -1530992060); d = hh(d, a, b, c, M[4], 11, 1272893353); c = hh(c, d, a, b, M[7], 16, -155497632); b = hh(b, c, d, a, M[10], 23, -1094730640);
    a = hh(a, b, c, d, M[13], 4, 681279174); d = hh(d, a, b, c, M[0], 11, -358537222); c = hh(c, d, a, b, M[3], 16, -722521979); b = hh(b, c, d, a, M[6], 23, 76029189);
    a = hh(a, b, c, d, M[9], 4, -640364487); d = hh(d, a, b, c, M[12], 11, -421815835); c = hh(c, d, a, b, M[15], 16, 530742520); b = hh(b, c, d, a, M[2], 23, -995338651);

    a = ii(a, b, c, d, M[0], 6, -198630844); d = ii(d, a, b, c, M[7], 10, 1126891415); c = ii(c, d, a, b, M[14], 15, -1416354905); b = ii(b, c, d, a, M[5], 21, -57434055);
    a = ii(a, b, c, d, M[12], 6, 1700485571); d = ii(d, a, b, c, M[3], 10, -1894986606); c = ii(c, d, a, b, M[10], 15, -1051523); b = ii(b, c, d, a, M[1], 21, -2054922799);
    a = ii(a, b, c, d, M[8], 6, 1873313359); d = ii(d, a, b, c, M[15], 10, -30611744); c = ii(c, d, a, b, M[6], 15, -1560198380); b = ii(b, c, d, a, M[13], 21, 1309151649);
    a = ii(a, b, c, d, M[4], 6, -145523070); d = ii(d, a, b, c, M[11], 10, -1120210379); c = ii(c, d, a, b, M[2], 15, 718787259); b = ii(b, c, d, a, M[9], 21, -343485551);

    a0 = (a0 + a) | 0;
    b0 = (b0 + b) | 0;
    c0 = (c0 + c) | 0;
    d0 = (d0 + d) | 0;
  }

  return [a0, b0, c0, d0]
    .map((n) => {
      let s = '';
      for (let i = 0; i < 4; i += 1) {
        s += ((n >>> (i * 8)) & 0xff).toString(16).padStart(2, '0');
      }
      return s;
    })
    .join('');
}

async function digestHex(algo: 'SHA-1' | 'SHA-256', buffer: ArrayBuffer): Promise<string> {
  const hashBuf = await crypto.subtle.digest(algo, buffer);
  return Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function detectMagicSignature(bytes: Uint8Array): { label: string; expectedExts: string[] } {
  if (bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    return { label: 'Windows PE Executable (MZ)', expectedExts: ['exe', 'dll', 'sys', 'scr'] };
  }
  if (bytes.length >= 4 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) {
    return { label: 'Linux/UNIX ELF Binary', expectedExts: ['elf', 'so', 'bin', 'out', ''] };
  }
  if (bytes.length >= 4 && bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) {
    return { label: 'PDF Document (%PDF)', expectedExts: ['pdf'] };
  }
  if (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) {
    return { label: 'ZIP / OOXML / JAR Archive', expectedExts: ['zip', 'docx', 'xlsx', 'pptx', 'jar', 'apk'] };
  }
  if (bytes.length >= 4 && ((bytes[0] === 0xd4 && bytes[1] === 0xc3) || (bytes[0] === 0xa1 && bytes[1] === 0xb2))) {
    return { label: 'Libpcap Packet Capture', expectedExts: ['pcap', 'cap'] };
  }
  if (bytes.length >= 8 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
    return { label: 'PNG Image', expectedExts: ['png'] };
  }
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return { label: 'JPEG Image', expectedExts: ['jpg', 'jpeg'] };
  }
  if (bytes.length >= 15 && new TextDecoder().decode(bytes.slice(0, 15)) === 'SQLite format 3') {
    return { label: 'SQLite 3 Database', expectedExts: ['sqlite', 'db', 'sqlite3'] };
  }
  const asciiCount = bytes.slice(0, Math.min(bytes.length, 256)).filter(
    (b) => (b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13
  ).length;
  if (asciiCount > Math.min(bytes.length, 256) * 0.9) {
    return {
      label: 'Plaintext / Script / Log',
      expectedExts: ['txt', 'log', 'json', 'csv', 'xml', 'ps1', 'sh', 'py', 'js', 'eml', 'nessus'],
    };
  }
  return { label: 'Opaque Binary Data', expectedExts: [] };
}

export async function analyzeFileForensically(file: File): Promise<FileForensicAnalysis> {
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  const [sha256, sha1] = await Promise.all([
    digestHex('SHA-256', buffer),
    digestHex('SHA-1', buffer),
  ]);
  const md5 = computeMd5Hex(bytes);

  // Shannon Entropy
  const freq = new Uint32Array(256);
  const sampleLen = Math.min(bytes.length, 2 * 1024 * 1024);
  for (let i = 0; i < sampleLen; i += 1) {
    freq[bytes[i]] += 1;
  }
  let entropy = 0;
  for (let i = 0; i < 256; i += 1) {
    if (freq[i] === 0) continue;
    const p = freq[i] / sampleLen;
    entropy -= p * Math.log2(p);
  }
  entropy = Number(entropy.toFixed(3));
  const entropyAssessment =
    entropy >= 7.2
      ? 'Packed / Encrypted Risk'
      : entropy >= 5.5
      ? 'Compressed / Binary'
      : 'Structured / Text';

  const ext = file.name.includes('.') ? file.name.split('.').pop()!.toLowerCase() : '';
  const sig = detectMagicSignature(bytes);
  const extensionMismatch =
    sig.expectedExts.length > 0 && Boolean(ext) && !sig.expectedExts.includes(ext);

  // Printable ASCII strings >= 5 chars (cap sample at 512KB for UI speed)
  const scanSlice = bytes.slice(0, Math.min(bytes.length, 512 * 1024));
  const strings: string[] = [];
  let cur = '';
  for (let i = 0; i < scanSlice.length; i += 1) {
    const ch = scanSlice[i];
    if (ch >= 32 && ch <= 126) {
      cur += String.fromCharCode(ch);
      if (cur.length > 240) {
        strings.push(cur);
        cur = '';
      }
    } else {
      if (cur.length >= 5) strings.push(cur);
      cur = '';
    }
  }
  if (cur.length >= 5) strings.push(cur);

  const joined = strings.join('\n');
  const extractedIps = Array.from(new Set(joined.match(IPV4_EXTRACT_RE) ?? [])).slice(0, 30);
  const extractedUrls = Array.from(
    new Set(joined.match(/https?:\/\/[^\s"'<>]{4,120}/gi) ?? [])
  ).slice(0, 20);
  const extractedEmails = Array.from(
    new Set(joined.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) ?? [])
  ).slice(0, 15);

  const suspiciousRe =
    /(powershell|cmd\.exe|certutil|vssadmin|mimikatz|encodedcommand|-enc\b|virtualalloc|createremotethread|hkcu\\|hklm\\|wscript|mshta|regsvr32|curl\s+|wget\s+)/i;
  const suspiciousStrings = Array.from(
    new Set(strings.filter((s) => suspiciousRe.test(s)))
  ).slice(0, 20);

  return {
    fileName: file.name,
    sizeBytes: file.size,
    declaredExtension: ext || '(none)',
    detectedSignature: sig.label,
    extensionMismatch,
    md5,
    sha1,
    sha256,
    entropy,
    entropyAssessment,
    hexHeader: bytesToHex(bytes, 48),
    extractedIps,
    extractedUrls,
    extractedEmails,
    suspiciousStrings,
    asciiStringsSample: strings.slice(0, 60),
  };
}

export function parseVolatilityDump(raw: string): {
  processes: VolatilityProcessRow[];
  connections: VolatilityNetRow[];
  publicIps: string[];
} {
  const processes: VolatilityProcessRow[] = [];
  const connections: VolatilityNetRow[] = [];
  const publicIpSet = new Set<string>();
  const lines = raw.split(/\r?\n/);
  const pidNameMap = new Map<string, string>();

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('---') || line.startsWith('Offset') || line.startsWith('PID')) {
      continue;
    }

    // Netscan pattern: proto local foreign state pid owner
    const netMatch =
      /\b(TCPv4|TCPv6|UDPv4|UDPv6|TCP|UDP)\s+(\S+:\d+|\S+)\s+(\S+:\d+|\*:\*|\S+)\s+(ESTABLISHED|LISTENING|SYN_SENT|CLOSE_WAIT|CLOSED|TIME_WAIT)?\s*(\d+)?\s*(\S+)?/i.exec(
        line
      );
    if (netMatch && (line.includes(':') || /ESTABLISHED|LISTENING|TCP|UDP/i.test(line))) {
      const foreignAddr = netMatch[3];
      const ipOnly = foreignAddr.split(':')[0];
      if (isPublicIpv4Client(ipOnly)) publicIpSet.add(ipOnly);
      connections.push({
        proto: netMatch[1],
        localAddr: netMatch[2],
        foreignAddr,
        foreignIp: ipOnly,
        state: netMatch[4] ?? 'ACTIVE',
        pid: netMatch[5] ?? '—',
        owner: netMatch[6] ?? '—',
      });
      continue;
    }

    // pslist/pstree pattern: offset/name pid ppid threads handles ...
    const cols = line.split(/\s+/);
    if (cols.length >= 3 && /^\d+$/.test(cols[1]) && /^\d+$/.test(cols[2])) {
      pidNameMap.set(cols[1], cols[0].toLowerCase());
      processes.push({
        pid: cols[1],
        ppid: cols[2],
        name: cols[0],
        threads: cols[3],
        handles: cols[4],
        createTime: cols.slice(5).join(' '),
        anomalies: [],
      });
    } else if (cols.length >= 4 && /^\d+$/.test(cols[0]) && /^\d+$/.test(cols[1])) {
      pidNameMap.set(cols[0], cols[2].toLowerCase());
      processes.push({
        pid: cols[0],
        ppid: cols[1],
        name: cols[2],
        threads: cols[3],
        cmdline: cols.slice(4).join(' '),
        anomalies: [],
      });
    }
  }

  // Flag heuristic parent/child & LOLBin memory anomalies
  for (const proc of processes) {
    const lower = proc.name.toLowerCase();
    const parent = pidNameMap.get(proc.ppid) ?? '';
    if (lower === 'svchost.exe' && parent && parent !== 'services.exe') {
      proc.anomalies.push(`Unexpected parent (${parent}) for svchost.exe`);
    }
    if (
      (lower === 'powershell.exe' || lower === 'cmd.exe' || lower === 'wscript.exe') &&
      /winword|excel|outlook|acrord32|mshta/.test(parent)
    ) {
      proc.anomalies.push(`Office/Browser (${parent}) spawned ${proc.name}`);
    }
    if (lower === 'lsass.exe' && parent && parent !== 'wininit.exe') {
      proc.anomalies.push(`Anomalous lsass.exe parent (${parent})`);
    }
    if (proc.cmdline && /-enc|-encodedcommand|bypass|downloadstring/i.test(proc.cmdline)) {
      proc.anomalies.push('Obfuscated / encoded execution flags');
    }
  }

  return { processes, connections, publicIps: Array.from(publicIpSet) };
}

export function parseNmapOutput(raw: string): NmapParsedHost[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];

  if (trimmed.startsWith('<')) {
    try {
      const parser = new DOMParser();
      const doc = parser.parseFromString(trimmed, 'application/xml');
      const hostNodes = Array.from(doc.querySelectorAll('host'));
      return hostNodes.map((hostEl) => {
        const addrEl = hostEl.querySelector('address[addrtype="ipv4"], address[addrtype="ipv6"], address');
        const hostNameEl = hostEl.querySelector('hostnames hostname');
        const statusEl = hostEl.querySelector('status');
        const osEl = hostEl.querySelector('os osmatch');
        const ports = Array.from(hostEl.querySelectorAll('ports port')).map((p) => {
          const stateEl = p.querySelector('state');
          const svcEl = p.querySelector('service');
          return {
            port: Number(p.getAttribute('portid') ?? 0),
            protocol: p.getAttribute('protocol') ?? 'tcp',
            state: stateEl?.getAttribute('state') ?? 'open',
            service: svcEl?.getAttribute('name') ?? 'unknown',
            version: [svcEl?.getAttribute('product'), svcEl?.getAttribute('version')]
              .filter(Boolean)
              .join(' '),
          };
        });
        return {
          ip: addrEl?.getAttribute('addr') ?? 'unknown',
          hostname: hostNameEl?.getAttribute('name') ?? null,
          state: statusEl?.getAttribute('state') ?? 'up',
          os: osEl?.getAttribute('name') ?? null,
          ports,
        };
      });
    } catch {
      return [];
    }
  }

  // Fallback grepable (-oG) or standard nmap text
  const hosts: NmapParsedHost[] = [];
  let current: NmapParsedHost | null = null;
  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.trim();
    const reportMatch = /Nmap scan report for\s+(?:([^\s(]+)\s+\()?([0-9a-fA-F:.]+)\)?/i.exec(line);
    if (reportMatch) {
      if (current) hosts.push(current);
      current = {
        ip: reportMatch[2],
        hostname: reportMatch[1] ?? null,
        state: 'up',
        os: null,
        ports: [],
      };
      continue;
    }
    const portMatch = /^(\d{1,5})\/(tcp|udp)\s+(\S+)\s+(\S+)(?:\s+(.*))?$/i.exec(line);
    if (portMatch && current) {
      current.ports.push({
        port: Number(portMatch[1]),
        protocol: portMatch[2].toUpperCase(),
        state: portMatch[3],
        service: portMatch[4],
        version: (portMatch[5] ?? '').trim(),
      });
    }
  }
  if (current) hosts.push(current);
  return hosts;
}

export function parseNessusReport(raw: string): NessusFinding[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const findings: NessusFinding[] = [];

  if (trimmed.startsWith('<')) {
    try {
      const parser = new DOMParser();
      const doc = parser.parseFromString(trimmed, 'application/xml');
      const reportHosts = Array.from(doc.querySelectorAll('ReportHost'));
      for (const hostEl of reportHosts) {
        const hostName = hostEl.getAttribute('name') ?? 'unknown';
        const items = Array.from(hostEl.querySelectorAll('ReportItem'));
        for (const item of items.slice(0, 300)) {
          const sevNum = Number(item.getAttribute('severity') ?? 0);
          const severity: NessusFinding['severity'] =
            sevNum >= 4 ? 'Critical' : sevNum === 3 ? 'High' : sevNum === 2 ? 'Medium' : sevNum === 1 ? 'Low' : 'Info';
          const cves = Array.from(item.querySelectorAll('cve'))
            .map((c) => c.textContent?.trim() ?? '')
            .filter(Boolean);
          const cvssText =
            item.querySelector('cvss3_base_score')?.textContent ??
            item.querySelector('cvss_base_score')?.textContent ??
            '';
          const cvss = cvssText && Number.isFinite(Number(cvssText)) ? Number(cvssText) : null;
          findings.push({
            pluginId: item.getAttribute('pluginID') ?? '0',
            pluginName: item.getAttribute('pluginName') ?? 'Finding',
            host: hostName,
            port: item.getAttribute('port') ?? '0',
            protocol: (item.getAttribute('protocol') ?? 'tcp').toUpperCase(),
            severity,
            cvss,
            cves,
            synopsis: item.querySelector('synopsis')?.textContent?.trim().slice(0, 220) ?? '',
          });
        }
      }
      return findings;
    } catch {
      return [];
    }
  }

  // Fallback CSV or CVE text extraction
  const cves = Array.from(new Set(trimmed.match(/CVE-\d{4}-\d{4,7}/gi) ?? [])).slice(0, 40);
  cves.forEach((cve, i) => {
    findings.push({
      pluginId: String(100000 + i),
      pluginName: `${cve.toUpperCase()} Vulnerability Reference`,
      host: 'Imported Targets',
      port: '—',
      protocol: 'ANY',
      severity: 'High',
      cvss: null,
      cves: [cve.toUpperCase()],
      synopsis: 'Extracted CVE identifier queued for live CVEDB + EPSS enrichment.',
    });
  });
  return findings;
}
