import type {
  BatchLookupItemResult,
  BatchLookupResponse,
  CommunityFeedHit,
  DnsblCheck,
  DomainWhoisInfo,
  GeolocationInfo,
  GreyNoiseReport,
  IpIntelligenceReport,
  NetworkInfo,
  OpenPortEntry,
  OtxPulseReport,
  OtxValidation,
  ParsedCpe,
  PortExposure,
  PrivacyDetection,
  ProviderEngineResult,
  ReputationSummary,
  SourceStatus,
  ThreatVerdict,
  VpnOperatorInfo,
  VulnerabilityEntry,
} from '../src/types/threatIntel.ts';
import { queryAdditionalProviders } from './providers.ts';
import { checkLocalThreatFeeds } from './threatFeeds.ts';
import {
  getProviderCooldown,
  recordLookupEvent,
  recordProviderCall,
  setProviderCooldown,
} from './apiUsage.ts';
import {
  evaluateIocRulesForTarget,
  getAppliedNonSecretCustomFields,
  getTeamCacheTtlMs,
  runCustomProvidersForIp,
} from './adminState.ts';
import { getRuntimeEnv } from './runtimeEnv.ts';

const USER_AGENT = 'MY-TI-Workbench/1.0';
const FETCH_TIMEOUT_MS = 4800;
const MAX_CACHE_ENTRIES = 500;

const isCloudflareWorker =
  typeof navigator !== 'undefined' && navigator.userAgent === 'Cloudflare-Workers';
const isNodeRuntime =
  !isCloudflareWorker && typeof process !== 'undefined' && Boolean(process.versions?.node);

let cachedNodeDns: typeof import('node:dns/promises') | null | undefined;

async function getNodeDns(): Promise<typeof import('node:dns/promises') | null> {
  if (!isNodeRuntime) return null;
  if (cachedNodeDns !== undefined) return cachedNodeDns;
  try {
    cachedNodeDns = await import('node:dns/promises');
  } catch {
    cachedNodeDns = null;
  }
  return cachedNodeDns;
}

const IPV4_REGEX =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6_REGEX =
  /^(([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))$/;

export function detectIpVersion(value: string): 0 | 4 | 6 {
  if (IPV4_REGEX.test(value)) return 4;
  if (IPV6_REGEX.test(value)) return 6;
  return 0;
}

async function resolveDnsOverHttps(
  name: string,
  type: 'A' | 'AAAA' | 'PTR'
): Promise<{ status: number; answers: Array<{ type: number; data: string }> } | null> {
  const startedAt = Date.now();
  try {
    const res = await fetch(
      `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`,
      {
        signal: AbortSignal.timeout(3500),
        headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
      }
    );
    recordProviderCall({
      providerId: 'doh_dns',
      ok: res.ok,
      status: res.status,
      latencyMs: Date.now() - startedAt,
    });
    if (!res.ok) return null;
    const json = (await res.json()) as {
      Status?: number;
      Answer?: Array<{ type?: number; data?: string }>;
    };
    const answers = Array.isArray(json.Answer)
      ? json.Answer.filter(
          (a): a is { type: number; data: string } =>
            typeof a?.type === 'number' && typeof a?.data === 'string'
        )
      : [];
    return { status: typeof json.Status === 'number' ? json.Status : 0, answers };
  } catch {
    recordProviderCall({
      providerId: 'doh_dns',
      ok: false,
      status: 0,
      latencyMs: Date.now() - startedAt,
      errorMessage: 'DNS over HTTPS lookup failed',
    });
    return null;
  }
}

function sanitizeHttpsUrl(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || /[\u0000-\u001F\u007F]/.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

interface CacheEntry {
  report: IpIntelligenceReport;
  expiresAt: number;
}

const reportCache = new Map<string, CacheEntry>();

export function clearLookupCache(): number {
  const cleared = reportCache.size;
  reportCache.clear();
  return cleared;
}

export function getActiveCacheEntryCount(): number {
  const now = Date.now();
  let count = 0;
  for (const [key, entry] of reportCache.entries()) {
    if (entry.expiresAt > now) {
      count += 1;
    } else {
      reportCache.delete(key);
    }
  }
  return count;
}

const PORT_CATALOG: Record<
  number,
  { protocol: string; service: string; category: string; exposure: PortExposure; note: string }
> = {
  20: { protocol: 'TCP', service: 'FTP-Data', category: 'File Transfer', exposure: 'elevated', note: 'Cleartext file transfer data channel' },
  21: { protocol: 'TCP', service: 'FTP', category: 'File Transfer', exposure: 'elevated', note: 'Unencrypted file transfer control; verify anonymous access disabled' },
  22: { protocol: 'TCP', service: 'SSH', category: 'Remote Access', exposure: 'elevated', note: 'Remote shell access; frequent target for credential stuffing' },
  23: { protocol: 'TCP', service: 'Telnet', category: 'Remote Access', exposure: 'high', note: 'Legacy unencrypted remote terminal; high compromise risk' },
  25: { protocol: 'TCP', service: 'SMTP', category: 'Mail', exposure: 'standard', note: 'Mail transfer agent; verify open-relay protections' },
  53: { protocol: 'TCP/UDP', service: 'DNS', category: 'Infrastructure', exposure: 'standard', note: 'Domain name resolution; verify recursion restrictions' },
  67: { protocol: 'UDP', service: 'DHCP', category: 'Infrastructure', exposure: 'elevated', note: 'Dynamic host configuration normally restricted to LAN' },
  69: { protocol: 'UDP', service: 'TFTP', category: 'File Transfer', exposure: 'high', note: 'Unauthenticated trivial file transfer protocol' },
  80: { protocol: 'TCP', service: 'HTTP', category: 'Web', exposure: 'standard', note: 'Unencrypted web service' },
  88: { protocol: 'TCP/UDP', service: 'Kerberos', category: 'Identity', exposure: 'high', note: 'Active Directory authentication service exposed externally' },
  110: { protocol: 'TCP', service: 'POP3', category: 'Mail', exposure: 'elevated', note: 'Cleartext mailbox retrieval protocol' },
  111: { protocol: 'TCP/UDP', service: 'RPCbind', category: 'System', exposure: 'high', note: 'Unix RPC portmapper; commonly abused for DDoS reflection & enumeration' },
  123: { protocol: 'UDP', service: 'NTP', category: 'Infrastructure', exposure: 'standard', note: 'Network time sync; check monlist amplification hardening' },
  135: { protocol: 'TCP', service: 'MS-RPC', category: 'Windows', exposure: 'high', note: 'Microsoft RPC endpoint mapper exposed to public internet' },
  137: { protocol: 'UDP', service: 'NetBIOS-NS', category: 'Windows', exposure: 'high', note: 'NetBIOS name service leaks internal host metadata' },
  139: { protocol: 'TCP', service: 'NetBIOS-SSN', category: 'Windows', exposure: 'high', note: 'Legacy Windows file sharing session service' },
  143: { protocol: 'TCP', service: 'IMAP', category: 'Mail', exposure: 'elevated', note: 'Unencrypted mail access; prefer IMAPS 993' },
  161: { protocol: 'UDP', service: 'SNMP', category: 'Management', exposure: 'high', note: 'Network management protocol; DDoS amplification & community string risk' },
  179: { protocol: 'TCP', service: 'BGP', category: 'Routing', exposure: 'standard', note: 'Border Gateway Protocol routing peer' },
  389: { protocol: 'TCP', service: 'LDAP', category: 'Identity', exposure: 'high', note: 'Directory service exposed externally; check anonymous binds' },
  443: { protocol: 'TCP', service: 'HTTPS', category: 'Web', exposure: 'standard', note: 'TLS-encrypted web service' },
  445: { protocol: 'TCP', service: 'SMB', category: 'File Sharing', exposure: 'high', note: 'Server Message Block; primary vector for ransomware & worm propagation' },
  465: { protocol: 'TCP', service: 'SMTPS', category: 'Mail', exposure: 'standard', note: 'TLS-wrapped mail submission' },
  500: { protocol: 'UDP', service: 'IKE / IPsec', category: 'VPN', exposure: 'standard', note: 'IPsec VPN key exchange endpoint' },
  514: { protocol: 'UDP', service: 'Syslog', category: 'Logging', exposure: 'elevated', note: 'Remote log collector exposed to external senders' },
  587: { protocol: 'TCP', service: 'SMTP-Sub', category: 'Mail', exposure: 'standard', note: 'Authenticated mail submission port' },
  636: { protocol: 'TCP', service: 'LDAPS', category: 'Identity', exposure: 'elevated', note: 'TLS-encrypted directory service' },
  873: { protocol: 'TCP', service: 'Rsync', category: 'File Transfer', exposure: 'high', note: 'File synchronization daemon; check unauthenticated module exposure' },
  993: { protocol: 'TCP', service: 'IMAPS', category: 'Mail', exposure: 'standard', note: 'TLS-encrypted IMAP mailbox access' },
  995: { protocol: 'TCP', service: 'POP3S', category: 'Mail', exposure: 'standard', note: 'TLS-encrypted POP3 mailbox access' },
  1194: { protocol: 'UDP', service: 'OpenVPN', category: 'VPN', exposure: 'standard', note: 'OpenVPN remote access endpoint' },
  1433: { protocol: 'TCP', service: 'MSSQL', category: 'Database', exposure: 'high', note: 'Microsoft SQL Server directly reachable from internet' },
  1521: { protocol: 'TCP', service: 'Oracle DB', category: 'Database', exposure: 'high', note: 'Oracle database listener exposed publicly' },
  1723: { protocol: 'TCP', service: 'PPTP', category: 'VPN', exposure: 'high', note: 'Deprecated VPN protocol with known cryptographic weaknesses' },
  1883: { protocol: 'TCP', service: 'MQTT', category: 'IoT', exposure: 'elevated', note: 'Unencrypted IoT message broker' },
  2049: { protocol: 'TCP/UDP', service: 'NFS', category: 'File Sharing', exposure: 'high', note: 'Network File System export reachable externally' },
  2222: { protocol: 'TCP', service: 'SSH-Alt', category: 'Remote Access', exposure: 'elevated', note: 'Alternate SSH or DirectAdmin management port' },
  2375: { protocol: 'TCP', service: 'Docker API', category: 'Container', exposure: 'high', note: 'Unauthenticated Docker daemon API; critical remote takeover risk' },
  2376: { protocol: 'TCP', service: 'Docker TLS', category: 'Container', exposure: 'elevated', note: 'TLS-enabled Docker daemon API' },
  3000: { protocol: 'TCP', service: 'Web/Dev', category: 'Application', exposure: 'elevated', note: 'Common web application or Grafana dashboard port' },
  3306: { protocol: 'TCP', service: 'MySQL', category: 'Database', exposure: 'high', note: 'MySQL / MariaDB database exposed to public internet' },
  3389: { protocol: 'TCP', service: 'RDP', category: 'Remote Access', exposure: 'high', note: 'Windows Remote Desktop; high-value target for brute-force & exploits' },
  4443: { protocol: 'TCP', service: 'HTTPS-Alt', category: 'Web', exposure: 'standard', note: 'Alternate TLS web management or proxy port' },
  4500: { protocol: 'UDP', service: 'IPsec NAT-T', category: 'VPN', exposure: 'standard', note: 'IPsec VPN NAT traversal' },
  5060: { protocol: 'TCP/UDP', service: 'SIP', category: 'VoIP', exposure: 'elevated', note: 'VoIP signaling; frequently targeted for toll fraud' },
  5432: { protocol: 'TCP', service: 'PostgreSQL', category: 'Database', exposure: 'high', note: 'PostgreSQL database exposed externally' },
  5672: { protocol: 'TCP', service: 'AMQP', category: 'Messaging', exposure: 'elevated', note: 'RabbitMQ / AMQP message broker' },
  5900: { protocol: 'TCP', service: 'VNC', category: 'Remote Access', exposure: 'high', note: 'Virtual Network Computing remote desktop service' },
  5985: { protocol: 'TCP', service: 'WinRM-HTTP', category: 'Remote Access', exposure: 'high', note: 'Windows Remote Management over HTTP' },
  5986: { protocol: 'TCP', service: 'WinRM-HTTPS', category: 'Remote Access', exposure: 'elevated', note: 'Windows Remote Management over HTTPS' },
  6379: { protocol: 'TCP', service: 'Redis', category: 'Database', exposure: 'high', note: 'In-memory datastore; critical risk if unauthenticated' },
  6443: { protocol: 'TCP', service: 'Kubernetes API', category: 'Container', exposure: 'elevated', note: 'Kubernetes control-plane API server' },
  8000: { protocol: 'TCP', service: 'HTTP-Alt', category: 'Web', exposure: 'standard', note: 'Alternate HTTP application service' },
  8080: { protocol: 'TCP', service: 'HTTP-Proxy', category: 'Web', exposure: 'standard', note: 'Alternate HTTP web server or proxy' },
  8081: { protocol: 'TCP', service: 'HTTP-Alt', category: 'Web', exposure: 'standard', note: 'Alternate HTTP application port' },
  8443: { protocol: 'TCP', service: 'HTTPS-Alt', category: 'Web', exposure: 'standard', note: 'Alternate HTTPS web or admin console' },
  8888: { protocol: 'TCP', service: 'HTTP-Alt', category: 'Application', exposure: 'elevated', note: 'Common proxy or Jupyter/admin interface' },
  9000: { protocol: 'TCP', service: 'App/Admin', category: 'Application', exposure: 'elevated', note: 'Common Portainer, SonarQube, or PHP-FPM port' },
  9001: { protocol: 'TCP', service: 'Tor ORPort', category: 'Anonymizer', exposure: 'elevated', note: 'Common Tor relay onion routing port or Supervisord' },
  9030: { protocol: 'TCP', service: 'Tor DirPort', category: 'Anonymizer', exposure: 'elevated', note: 'Common Tor directory service port' },
  9090: { protocol: 'TCP', service: 'Web/Metrics', category: 'Monitoring', exposure: 'elevated', note: 'Common Prometheus, Cockpit, or admin web console' },
  9200: { protocol: 'TCP', service: 'Elasticsearch', category: 'Database', exposure: 'high', note: 'Elasticsearch HTTP API; high data exposure risk' },
  9929: { protocol: 'TCP', service: 'Nping-Echo', category: 'Diagnostic', exposure: 'standard', note: 'Nmap Nping echo diagnostic service' },
  11211: { protocol: 'TCP/UDP', service: 'Memcached', category: 'Database', exposure: 'high', note: 'Caching server; severe DDoS amplification & data leak vector' },
  27017: { protocol: 'TCP', service: 'MongoDB', category: 'Database', exposure: 'high', note: 'MongoDB datastore directly exposed to internet' },
  31337: { protocol: 'TCP', service: 'Elite / Custom', category: 'Diagnostic', exposure: 'elevated', note: 'Non-standard high port (historically Back Orifice or Nmap test service)' },
  51820: { protocol: 'UDP', service: 'WireGuard', category: 'VPN', exposure: 'standard', note: 'WireGuard VPN tunnel endpoint' },
};

const BASE_DNSBL_ZONES: Array<{ zone: string; provider: string; category: string }> = [
  { zone: 'bl.spamcop.net', provider: 'SpamCop', category: 'Spam & Abuse Reports' },
  { zone: 'b.barracudacentral.org', provider: 'Barracuda Central', category: 'Reputation Blocklist' },
  { zone: 'dnsbl.dronebl.org', provider: 'DroneBL', category: 'Botnet & Compromised Hosts' },
  { zone: 'cbl.abuseat.org', provider: 'Abuseat CBL', category: 'Malware & Open Proxies' },
  { zone: 'tor.dan.me.uk', provider: 'Tor Exit List', category: 'Tor Anonymizer Node' },
  { zone: 'psbl.surriel.com', provider: 'PSBL', category: 'Passive Spam Blocklist' },
];

const HOSTNAME_REGEX =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

function inIpv4Cidr(ip: string, cidrBase: string, prefixLen: number): boolean {
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(cidrBase) & mask);
}

export function classifyReservedIp(ip: string): {
  isReserved: boolean;
  range: string | null;
  reason: string | null;
} {
  const ver = detectIpVersion(ip);
  if (ver === 4) {
    const reservedRanges: Array<[string, number, string]> = [
      ['0.0.0.0', 8, 'RFC 1122 — Current network / Unspecified address space'],
      ['10.0.0.0', 8, 'RFC 1918 — Private internal network (Class A)'],
      ['100.64.0.0', 10, 'RFC 6598 — Shared Carrier-Grade NAT (CGNAT) address space'],
      ['127.0.0.0', 8, 'RFC 1122 — Loopback interface (localhost)'],
      ['169.254.0.0', 16, 'RFC 3927 — Link-local / Cloud instance metadata range'],
      ['172.16.0.0', 12, 'RFC 1918 — Private internal network (Class B)'],
      ['192.0.0.0', 24, 'RFC 6890 — IETF Protocol Assignments'],
      ['192.0.2.0', 24, 'RFC 5737 — TEST-NET-1 documentation range'],
      ['192.168.0.0', 16, 'RFC 1918 — Private internal network (Class C)'],
      ['198.18.0.0', 15, 'RFC 2544 — Network benchmark testing'],
      ['198.51.100.0', 24, 'RFC 5737 — TEST-NET-2 documentation range'],
      ['203.0.113.0', 24, 'RFC 5737 — TEST-NET-3 documentation range'],
      ['224.0.0.0', 4, 'RFC 5771 — IPv4 Multicast address block'],
      ['240.0.0.0', 4, 'RFC 1112 — Reserved for future use / Broadcast'],
    ];
    for (const [base, bits, reason] of reservedRanges) {
      if (inIpv4Cidr(ip, base, bits)) {
        return { isReserved: true, range: `${base}/${bits}`, reason };
      }
    }
    return { isReserved: false, range: null, reason: null };
  }

  if (ver === 6) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '0:0:0:0:0:0:0:1') {
      return { isReserved: true, range: '::1/128', reason: 'RFC 4291 — IPv6 Loopback address' };
    }
    if (lower === '::' || lower === '0:0:0:0:0:0:0:0') {
      return { isReserved: true, range: '::/128', reason: 'RFC 4291 — IPv6 Unspecified address' };
    }
    if (/^fe[89ab][0-9a-f]:/i.test(lower)) {
      return { isReserved: true, range: 'fe80::/10', reason: 'RFC 4291 — IPv6 Link-local unicast' };
    }
    if (/^f[cd][0-9a-f]{2}:/i.test(lower)) {
      return { isReserved: true, range: 'fc00::/7', reason: 'RFC 4193 — IPv6 Unique Local Address (private)' };
    }
    if (/^ff[0-9a-f]{2}:/i.test(lower)) {
      return { isReserved: true, range: 'ff00::/8', reason: 'RFC 4291 — IPv6 Multicast address' };
    }
    if (lower.startsWith('2001:db8:')) {
      return { isReserved: true, range: '2001:db8::/32', reason: 'RFC 3849 — IPv6 Documentation range' };
    }
    if (lower.startsWith('::ffff:') || lower.startsWith('0:0:0:0:0:ffff:')) {
      const mapped = lower.replace(/^(?:0:0:0:0:0|::)ffff:/, '');
      if (detectIpVersion(mapped) === 4) return classifyReservedIp(mapped);
      const hexParts = mapped.split(':');
      if (hexParts.length === 2 && /^[0-9a-f]{1,4}$/.test(hexParts[0]) && /^[0-9a-f]{1,4}$/.test(hexParts[1])) {
        const hi = Number.parseInt(hexParts[0], 16);
        const lo = Number.parseInt(hexParts[1], 16);
        const dotted = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
        return classifyReservedIp(dotted);
      }
      return { isReserved: true, range: '::ffff:0:0/96', reason: 'RFC 4291 — IPv4-mapped IPv6 address' };
    }
    return { isReserved: false, range: null, reason: null };
  }

  return { isReserved: true, range: null, reason: 'Invalid IP syntax' };
}

export async function resolveTargetInput(rawInput: string): Promise<{
  ip: string;
  ipVersion: 4 | 6;
  resolvedFromHostname: string | null;
}> {
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > 512 || /[\u0000-\u001F\u007F\s@?#]/.test(trimmed)) {
    throw new Error('Enter a valid IPv4 address, IPv6 address, or domain hostname.');
  }

  let candidate = trimmed;
  if (/^https?:\/\//i.test(candidate)) {
    try {
      const parsed = new URL(candidate);
      if (parsed.username || parsed.password || parsed.port) {
        throw new Error('Provide an IP address or hostname without credentials or port.');
      }
      candidate = parsed.hostname;
    } catch (err) {
      if (err instanceof Error && /without credentials/i.test(err.message)) {
        throw err;
      }
      throw new Error('Enter a valid IPv4 address, IPv6 address, or domain hostname.');
    }
  } else {
    candidate = candidate.split('/')[0].trim();
  }

  if (!candidate || candidate.length > 253 || candidate.includes('%')) {
    throw new Error('Enter a valid IPv4 address, IPv6 address, or domain hostname.');
  }

  const unwrapped =
    candidate.startsWith('[') && candidate.endsWith(']') ? candidate.slice(1, -1) : candidate;

  const ipVer = detectIpVersion(unwrapped);
  if (ipVer === 4 || ipVer === 6) {
    return { ip: unwrapped, ipVersion: ipVer, resolvedFromHostname: null };
  }

  if (unwrapped.toLowerCase() === 'localhost') {
    return { ip: '127.0.0.1', ipVersion: 4, resolvedFromHostname: 'localhost' };
  }

  if (!HOSTNAME_REGEX.test(unwrapped)) {
    throw new Error(
      'Invalid format. Provide a valid IPv4 (e.g. 193.32.126.66), IPv6, or public domain name.'
    );
  }

  try {
    const nodeDns = await getNodeDns();
    if (nodeDns) {
      const records = await nodeDns.lookup(unwrapped, { all: true, verbatim: false });
      if (Array.isArray(records) && records.length > 0) {
        const reservedRecord = records.find((r) => classifyReservedIp(r.address).isReserved);
        const chosen = reservedRecord ?? records[0];
        const family = chosen.family === 6 ? 6 : 4;
        return { ip: chosen.address, ipVersion: family, resolvedFromHostname: unwrapped };
      }
    }

    const aRes = await resolveDnsOverHttps(unwrapped, 'A');
    const aRecords = (aRes?.answers ?? []).filter((a) => a.type === 1 && IPV4_REGEX.test(a.data));
    if (aRecords.length > 0) {
      const reservedA = aRecords.find((a) => classifyReservedIp(a.data).isReserved);
      return { ip: (reservedA ?? aRecords[0]).data, ipVersion: 4, resolvedFromHostname: unwrapped };
    }

    const aaaaRes = await resolveDnsOverHttps(unwrapped, 'AAAA');
    const aaaaRecords = (aaaaRes?.answers ?? []).filter(
      (a) => a.type === 28 && IPV6_REGEX.test(a.data)
    );
    if (aaaaRecords.length > 0) {
      const reservedAaaa = aaaaRecords.find((a) => classifyReservedIp(a.data).isReserved);
      return {
        ip: (reservedAaaa ?? aaaaRecords[0]).data,
        ipVersion: 6,
        resolvedFromHostname: unwrapped,
      };
    }

    throw new Error('No DNS records returned');
  } catch {
    throw new Error(`Could not resolve hostname "${unwrapped}" to an IP address.`);
  }
}

function parseRetryAfterMs(headers: Headers): number {
  const retryAfter = headers.get('retry-after');
  if (retryAfter) {
    const secs = Number(retryAfter);
    if (Number.isFinite(secs) && secs > 0) {
      return Math.min(300_000, Math.max(15_000, secs * 1000));
    }
  }
  return 60_000;
}

async function fetchJsonSafe<T>(
  providerId: string,
  url: string,
  extraHeaders?: Record<string, string>
): Promise<{
  ok: boolean;
  status: number;
  data: T | null;
  skippedByCooldown?: boolean;
}> {
  const activeCooldown = getProviderCooldown(providerId);
  if (activeCooldown) {
    return { ok: false, status: activeCooldown.status, data: null, skippedByCooldown: true };
  }

  const startedAt = Date.now();
  try {
    const res = await fetch(url, {
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'application/json',
        ...extraHeaders,
      },
    });
    const latencyMs = Date.now() - startedAt;
    const text = await res.text();
    let parsed: T | null = null;
    try {
      parsed = JSON.parse(text) as T;
    } catch {
      parsed = null;
    }

    const obj = parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
    let errorMessage: string | null = null;
    if (!res.ok) {
      if (typeof obj?.error === 'string') {
        errorMessage = obj.error;
      } else if (typeof obj?.message === 'string') {
        errorMessage = obj.message;
      }
    }

    // 404 is a normal "not observed / not indexed" response for Shodan & GreyNoise Community
    const effectiveOk =
      res.ok ||
      ((providerId === 'shodan_idb' || providerId === 'shodan_api' || providerId === 'greynoise') &&
        res.status === 404);

    if (effectiveOk && res.status === 404) {
      errorMessage = null;
    }

    if (res.status === 429) {
      setProviderCooldown(
        providerId,
        parseRetryAfterMs(res.headers),
        'Rate limited (HTTP 429)',
        429
      );
    }

    recordProviderCall({
      providerId,
      ok: effectiveOk,
      status: res.status,
      latencyMs,
      headers: res.headers,
      errorMessage,
    });

    return { ok: res.ok, status: res.status, data: parsed };
  } catch {
    recordProviderCall({
      providerId,
      ok: false,
      status: 0,
      latencyMs: Date.now() - startedAt,
      errorMessage: 'Request timed out or failed',
    });
    return { ok: false, status: 0, data: null };
  }
}

function formatIdentifier(val: string): string {
  return val.replace(/[_-]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

function parseCpeString(raw: string): ParsedCpe {
  const partMap: Record<string, string> = {
    a: 'Application',
    o: 'Operating System',
    h: 'Hardware',
  };

  if (raw.startsWith('cpe:2.3:')) {
    const segs = raw.split(':');
    return {
      raw,
      part: partMap[segs[2]] ?? 'Software',
      vendor: formatIdentifier(segs[3] || 'Unknown'),
      product: formatIdentifier(segs[4] || 'Unknown'),
      version: segs[5] && segs[5] !== '*' && segs[5] !== '-' ? segs[5] : null,
    };
  }

  const trimmed = raw.replace(/^cpe:\//, '');
  const segs = trimmed.split(':');
  return {
    raw,
    part: partMap[segs[0]] ?? 'Software',
    vendor: formatIdentifier(segs[1] || 'Unknown'),
    product: formatIdentifier(segs[2] || 'Unknown'),
    version: segs[3] && segs[3] !== '*' && segs[3] !== '-' ? segs[3] : null,
  };
}

function mapPort(port: number): OpenPortEntry {
  const known = PORT_CATALOG[port];
  if (known) return { port, ...known };
  return {
    port,
    protocol: 'TCP',
    service: `Port ${port}`,
    category: 'Unassigned / Custom',
    exposure: port >= 1024 ? 'standard' : 'elevated',
    note: 'Custom or non-standard listening service observed by internet scanners',
  };
}

function mapVulnerabilities(vulns: string[]): VulnerabilityEntry[] {
  return vulns
    .filter((v) => /^CVE-\d{4}-\d{4,}$/i.test(v))
    .map((cve) => {
      const upper = cve.toUpperCase();
      const yearMatch = /^CVE-(\d{4})-/.exec(upper);
      return {
        cveId: upper,
        year: yearMatch ? Number.parseInt(yearMatch[1], 10) : null,
        nvdUrl: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(upper)}`,
      };
    })
    .sort((a, b) => {
      if ((b.year ?? 0) !== (a.year ?? 0)) return (b.year ?? 0) - (a.year ?? 0);
      return b.cveId.localeCompare(a.cveId);
    });
}

async function queryPtrRecords(ip: string, ipVersion: 4 | 6): Promise<string[]> {
  const nodeDns = await getNodeDns();
  if (nodeDns) {
    const startedAt = Date.now();
    try {
      const records = await nodeDns.reverse(ip);
      recordProviderCall({
        providerId: 'doh_dns',
        ok: true,
        status: 200,
        latencyMs: Date.now() - startedAt,
      });
      return records;
    } catch (err: unknown) {
      const code = (err as { code?: string })?.code;
      const isNxOrEmpty = code === 'ENOTFOUND' || code === 'ENODATA';
      recordProviderCall({
        providerId: 'doh_dns',
        ok: isNxOrEmpty,
        status: isNxOrEmpty ? 200 : 0,
        latencyMs: Date.now() - startedAt,
        errorMessage: isNxOrEmpty ? null : 'PTR lookup failed',
      });
      return [];
    }
  }
  if (ipVersion !== 4) return [];
  const reversed = ip.split('.').reverse().join('.');
  const res = await resolveDnsOverHttps(`${reversed}.in-addr.arpa`, 'PTR');
  if (!res) return [];
  return res.answers.filter((a) => a.type === 12).map((a) => a.data.replace(/\.$/, ''));
}

async function queryDnsbl(ip: string, ipVersion: 4 | 6): Promise<DnsblCheck[]> {
  if (ipVersion !== 4) {
    return BASE_DNSBL_ZONES.map((z) => ({ ...z, status: 'unavailable', responseCodes: [] }));
  }

  const startedAt = Date.now();
  const reversed = ip.split('.').reverse().join('.');
  const nodeDns = await getNodeDns();

  const results = await Promise.all(
    BASE_DNSBL_ZONES.map(async (item): Promise<DnsblCheck> => {
      const queryHost = `${reversed}.${item.zone}`;
      if (nodeDns) {
        try {
          const records = await Promise.race([
            nodeDns.resolve4(queryHost),
            new Promise<never>((_, reject) =>
              setTimeout(() => reject(new Error('ETIMEOUT')), 3500)
            ),
          ]);
          const validListings = records.filter(
            (code) => code.startsWith('127.') && !code.startsWith('127.255.255.')
          );
          if (validListings.length === 0) {
            return { ...item, status: 'unavailable', responseCodes: [] };
          }
          return { ...item, status: 'listed', responseCodes: validListings };
        } catch (err: unknown) {
          const code = (err as { code?: string })?.code;
          if (code === 'ENOTFOUND' || code === 'ENODATA') {
            return { ...item, status: 'clean', responseCodes: [] };
          }
          return { ...item, status: 'unavailable', responseCodes: [] };
        }
      }

      const doh = await resolveDnsOverHttps(queryHost, 'A');
      if (!doh) {
        return { ...item, status: 'unavailable', responseCodes: [] };
      }
      if (doh.status === 3 || doh.answers.length === 0) {
        return { ...item, status: 'clean', responseCodes: [] };
      }
      const validListings = doh.answers
        .filter((a) => a.type === 1)
        .map((a) => a.data)
        .filter((code) => code.startsWith('127.') && !code.startsWith('127.255.255.'));
      if (validListings.length === 0) {
        return { ...item, status: 'unavailable', responseCodes: [] };
      }
      return { ...item, status: 'listed', responseCodes: validListings };
    })
  );

  const workingCount = results.filter((r) => r.status !== 'unavailable').length;
  const listedCount = results.filter((r) => r.status === 'listed').length;
  recordProviderCall({
    providerId: 'dnsbl',
    ok: workingCount > 0,
    status: workingCount > 0 ? 200 : 0,
    latencyMs: Date.now() - startedAt,
    errorMessage: workingCount === 0 ? 'All DNSBL zones timed out or unreachable' : null,
    quotaOverride: {
      note: `${listedCount}/${workingCount} DNSBL zones listed (${BASE_DNSBL_ZONES.length} checked)`,
    },
  });

  return results;
}

function formatVcardAddress(field: unknown): string | null {
  if (!Array.isArray(field)) return null;
  const params = field[1] as Record<string, unknown> | undefined;
  if (params && typeof params.label === 'string' && params.label.trim()) {
    return params.label
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean)
      .join(', ');
  }
  if (Array.isArray(field[3])) {
    const parts = (field[3] as Array<unknown>)
      .filter((p): p is string => typeof p === 'string' && p.trim().length > 0)
      .map((p) => p.trim());
    if (parts.length > 0) return parts.join(', ');
  }
  return null;
}

function extractRdapDetails(rdap: Record<string, unknown> | null, ip: string) {
  const defaultUrl = `https://rdap.arin.net/registry/ip/${encodeURIComponent(ip)}`;
  if (!rdap) {
    return {
      rir: null,
      whoisServer: null,
      handle: null,
      parentHandle: null,
      name: null,
      type: null,
      country: null,
      org: null,
      address: null,
      registeredAt: null,
      updatedAt: null,
      remarks: [] as string[],
      url: defaultUrl,
      range: null,
      cidrs: [] as string[],
      status: [] as string[],
      abuseEmail: null,
    };
  }

  const handle = typeof rdap.handle === 'string' ? rdap.handle : null;
  const parentHandle = typeof rdap.parentHandle === 'string' ? rdap.parentHandle : null;
  const name = typeof rdap.name === 'string' ? rdap.name : null;
  const type = typeof rdap.type === 'string' ? rdap.type : null;
  const country = typeof rdap.country === 'string' ? rdap.country : null;
  const start = typeof rdap.startAddress === 'string' ? rdap.startAddress : null;
  const end = typeof rdap.endAddress === 'string' ? rdap.endAddress : null;
  const range = start && end ? `${start} – ${end}` : null;

  const cidrs: string[] = [];
  if (Array.isArray(rdap.cidr0_cidrs)) {
    for (const entry of rdap.cidr0_cidrs as Array<Record<string, unknown>>) {
      if (typeof entry.v4prefix === 'string' && typeof entry.length === 'number') {
        cidrs.push(`${entry.v4prefix}/${entry.length}`);
      } else if (typeof entry.v6prefix === 'string' && typeof entry.length === 'number') {
        cidrs.push(`${entry.v6prefix}/${entry.length}`);
      }
    }
  }

  const status = Array.isArray(rdap.status)
    ? rdap.status.filter((s): s is string => typeof s === 'string')
    : [];

  const port43Raw = typeof rdap.port43 === 'string' && rdap.port43.trim() ? rdap.port43.trim() : null;
  const port43 = (port43Raw ?? '').toLowerCase();
  let rir: string | null = null;
  if (port43.includes('arin')) rir = 'ARIN';
  else if (port43.includes('ripe')) rir = 'RIPE NCC';
  else if (port43.includes('apnic')) rir = 'APNIC';
  else if (port43.includes('lacnic')) rir = 'LACNIC';
  else if (port43.includes('afrinic')) rir = 'AFRINIC';

  let registeredAt: string | null = null;
  let updatedAt: string | null = null;
  if (Array.isArray(rdap.events)) {
    for (const ev of rdap.events as Array<Record<string, unknown>>) {
      const action = typeof ev.eventAction === 'string' ? ev.eventAction.toLowerCase() : '';
      const date = typeof ev.eventDate === 'string' ? ev.eventDate : null;
      if (!date) continue;
      if (action === 'registration' && !registeredAt) registeredAt = date;
      if ((action === 'last changed' || action === 'last update') && !updatedAt) updatedAt = date;
    }
  }

  const remarks: string[] = [];
  if (Array.isArray(rdap.remarks)) {
    for (const rem of rdap.remarks as Array<Record<string, unknown>>) {
      if (Array.isArray(rem.description)) {
        for (const line of rem.description) {
          if (
            typeof line === 'string' &&
            line.trim() &&
            !/^geofeed\s/i.test(line.trim()) &&
            line.trim().length <= 200
          ) {
            remarks.push(line.trim());
          }
        }
      }
    }
  }

  let rdapUrl: string | null = defaultUrl;
  if (Array.isArray(rdap.links)) {
    const selfLink = (rdap.links as Array<Record<string, unknown>>).find(
      (l) => l.rel === 'self' && sanitizeHttpsUrl(l.href) !== null
    );
    if (selfLink) {
      rdapUrl = sanitizeHttpsUrl(selfLink.href) ?? defaultUrl;
    }
  }

  let abuseEmail: string | null = null;
  let orgName: string | null = null;
  let orgFallback: string | null = null;
  let orgAddress: string | null = null;

  const walkEntities = (entities: unknown) => {
    if (!Array.isArray(entities)) return;
    for (const ent of entities as Array<Record<string, unknown>>) {
      const roles = Array.isArray(ent.roles)
        ? ent.roles.filter((r): r is string => typeof r === 'string')
        : [];
      const vcard = ent.vcardArray;
      const fields = Array.isArray(vcard) && Array.isArray(vcard[1]) ? (vcard[1] as Array<unknown>) : [];

      let fn: string | null = null;
      let kind: string | null = null;
      let adr: string | null = null;

      for (const field of fields) {
        if (!Array.isArray(field)) continue;
        if (field[0] === 'fn' && typeof field[3] === 'string' && field[3].trim()) {
          fn = field[3].trim();
        } else if (field[0] === 'kind' && typeof field[3] === 'string') {
          kind = field[3].trim().toLowerCase();
        } else if (field[0] === 'adr' && !adr) {
          adr = formatVcardAddress(field);
        } else if (field[0] === 'email' && typeof field[3] === 'string' && !abuseEmail) {
          const emailParams = field[1] as Record<string, unknown> | undefined;
          const isAbuseTyped =
            typeof emailParams?.type === 'string' && emailParams.type.toLowerCase() === 'abuse';
          if (roles.includes('abuse') || isAbuseTyped) {
            abuseEmail = field[3].trim();
          }
        }
      }

      if (roles.includes('registrant') && fn) {
        if (kind === 'org' && !orgName) {
          orgName = fn;
          if (adr) orgAddress = adr;
        } else if (!orgFallback) {
          orgFallback = fn;
          if (adr && !orgAddress) orgAddress = adr;
        }
      }

      if (ent.entities) walkEntities(ent.entities);
    }
  };
  walkEntities(rdap.entities);

  return {
    rir,
    whoisServer: port43Raw,
    handle,
    parentHandle,
    name,
    type,
    country,
    org: orgName ?? orgFallback,
    address: orgAddress,
    registeredAt,
    updatedAt,
    remarks: Array.from(new Set(remarks)).slice(0, 4),
    url: rdapUrl,
    range,
    cidrs,
    status,
    abuseEmail,
  };
}

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&#x27;/gi, "'")
    .replace(/&nbsp;/gi, ' ');
}

function cleanWhoisHtmlFragment(html: string): string {
  return decodeHtmlEntities(
    html
      .replace(/<img[^>]*>/gi, '[protected]')
      .replace(/<br\s*\/?>/gi, '\n')
      .replace(/<[^>]+>/g, '')
  );
}

interface WhoisComIpParsed {
  ok: boolean;
  whoisComUrl: string;
  rawRecord: string | null;
  descr: string[];
  maintainer: string | null;
  techContacts: string[];
  geofeedUrl: string | null;
  rir: string | null;
  whoisServer: string | null;
  range: string | null;
  cidrs: string[];
  name: string | null;
  handle: string | null;
  parentHandle: string | null;
  type: string | null;
  country: string | null;
  org: string | null;
  address: string | null;
  registeredAt: string | null;
  updatedAt: string | null;
}

async function fetchWhoisComIp(ip: string): Promise<WhoisComIpParsed> {
  const whoisComUrl = `https://www.whois.com/whois/${encodeURIComponent(ip)}`;
  const startedAt = Date.now();
  const empty: WhoisComIpParsed = {
    ok: false,
    whoisComUrl,
    rawRecord: null,
    descr: [],
    maintainer: null,
    techContacts: [],
    geofeedUrl: null,
    rir: null,
    whoisServer: null,
    range: null,
    cidrs: [],
    name: null,
    handle: null,
    parentHandle: null,
    type: null,
    country: null,
    org: null,
    address: null,
    registeredAt: null,
    updatedAt: null,
  };

  try {
    const res = await fetch(whoisComUrl, {
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; IP-TI/1.0)',
        Accept: 'text/html,application/xhtml+xml',
      },
    });
    const latencyMs = Date.now() - startedAt;
    const html = await res.text();
    const match =
      /<pre[^>]*id="registryData"[^>]*>([\s\S]*?)<\/pre>/i.exec(html) ??
      /<pre[^>]*class="df-raw"[^>]*>([\s\S]*?)<\/pre>/i.exec(html);

    const rawText = match ? cleanWhoisHtmlFragment(match[1]).trim() : '';
    const ok = res.ok && rawText.length > 40;

    recordProviderCall({
      providerId: 'whois_com',
      ok,
      status: res.status,
      latencyMs,
      headers: res.headers,
    });

    if (!ok) return empty;

    const lines = rawText.split(/\r?\n/);
    const descr: string[] = [];
    const techContacts: string[] = [];
    const addressLines: string[] = [];
    const cidrs: string[] = [];
    let maintainer: string | null = null;
    let geofeedUrl: string | null = null;
    let rir: string | null = null;
    let whoisServer: string | null = null;
    let range: string | null = null;
    let name: string | null = null;
    let handle: string | null = null;
    let parentHandle: string | null = null;
    let type: string | null = null;
    let country: string | null = null;
    let org: string | null = null;
    let registeredAt: string | null = null;
    let updatedAt: string | null = null;
    let arinStreet: string | null = null;
    let arinCity: string | null = null;
    let arinState: string | null = null;
    let arinPostal: string | null = null;
    let arinCountry: string | null = null;

    const lowerRaw = rawText.toLowerCase();
    if (lowerRaw.includes('arin')) {
      rir = 'ARIN';
      whoisServer = 'whois.arin.net';
    } else if (lowerRaw.includes('ripe')) {
      rir = 'RIPE NCC';
      whoisServer = 'whois.ripe.net';
    } else if (lowerRaw.includes('apnic')) {
      rir = 'APNIC';
      whoisServer = 'whois.apnic.net';
    } else if (lowerRaw.includes('lacnic')) {
      rir = 'LACNIC';
      whoisServer = 'whois.lacnic.net';
    } else if (lowerRaw.includes('afrinic')) {
      rir = 'AFRINIC';
      whoisServer = 'whois.afrinic.net';
    }

    for (const rawLine of lines) {
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith('%') || trimmed.startsWith('#')) continue;
      const kv = /^([a-zA-Z0-9_-]+):\s*(.+)$/.exec(trimmed);
      if (!kv) continue;
      const key = kv[1].toLowerCase();
      const val = kv[2].trim();
      if (!val) continue;

      if (key === 'geofeed' && !geofeedUrl) {
        geofeedUrl = sanitizeHttpsUrl(val);
      } else if (key === 'comment') {
        const gf = /\bGeofeed\s+(https:\/\/\S+)/i.exec(val);
        if (gf && !geofeedUrl) {
          geofeedUrl = sanitizeHttpsUrl(gf[1]);
        } else if (!/^geofeed\b/i.test(val) && val.length <= 200) {
          descr.push(val);
        }
      } else if (key === 'descr' && val.length <= 200) {
        descr.push(val);
      } else if ((key === 'mnt-by' || key === 'orgid') && !maintainer) {
        maintainer = val;
      } else if (
        key === 'admin-c' ||
        key === 'tech-c' ||
        key === 'abuse-c' ||
        key === 'orgtechhandle' ||
        key === 'orgabusehandle' ||
        key === 'orgtechphone' ||
        key === 'orgabusephone'
      ) {
        if (!val.includes('[protected]')) techContacts.push(val);
      } else if ((key === 'inetnum' || key === 'netrange') && !range) {
        range = val.replace(/\s+-\s+/, ' – ');
      } else if (key === 'cidr') {
        for (const item of val.split(/[\s,]+/)) {
          if (item.includes('/')) cidrs.push(item);
        }
      } else if ((key === 'netname') && !name) {
        name = val;
      } else if (key === 'nethandle' && !handle) {
        handle = val;
      } else if (key === 'parent' && !parentHandle) {
        parentHandle = val;
      } else if ((key === 'status' || key === 'nettype') && !type) {
        type = val;
      } else if (key === 'country' && !country) {
        country = val;
        if (!arinCountry) arinCountry = val;
      } else if ((key === 'org-name' || key === 'orgname' || key === 'organization') && !org) {
        org = val;
      } else if ((key === 'created' || key === 'regdate') && !registeredAt) {
        registeredAt = val;
      } else if ((key === 'last-modified' || key === 'updated') && !updatedAt) {
        updatedAt = val;
      } else if (key === 'address') {
        if (kv[1] === 'Address' && !arinStreet) {
          arinStreet = val;
        } else if (addressLines.length < 5) {
          addressLines.push(val);
        }
      } else if (key === 'city' && !arinCity) {
        arinCity = val;
      } else if (key === 'stateprov' && !arinState) {
        arinState = val;
      } else if (key === 'postalcode' && !arinPostal) {
        arinPostal = val;
      }
    }

    const arinAddr = [arinStreet, arinCity, arinState, arinPostal, arinCountry]
      .filter(Boolean)
      .join(', ');
    const address =
      addressLines.length > 0 ? addressLines.join(', ') : arinAddr || null;

    return {
      ok: true,
      whoisComUrl,
      rawRecord: rawText.slice(0, 8000),
      descr: Array.from(new Set(descr)).slice(0, 4),
      maintainer,
      techContacts: Array.from(new Set(techContacts)).slice(0, 6),
      geofeedUrl,
      rir,
      whoisServer,
      range,
      cidrs: Array.from(new Set(cidrs)).slice(0, 6),
      name,
      handle,
      parentHandle,
      type,
      country,
      org,
      address,
      registeredAt,
      updatedAt,
    };
  } catch {
    recordProviderCall({
      providerId: 'whois_com',
      ok: false,
      status: 0,
      latencyMs: Date.now() - startedAt,
      errorMessage: 'Request timed out or failed',
    });
    return empty;
  }
}

async function fetchWhoisComDomain(hostname: string): Promise<DomainWhoisInfo | null> {
  const whoisComUrl = `https://www.whois.com/whois/${encodeURIComponent(hostname)}`;
  const startedAt = Date.now();
  try {
    const res = await fetch(whoisComUrl, {
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; IP-TI/1.0)',
        Accept: 'text/html,application/xhtml+xml',
      },
    });
    const latencyMs = Date.now() - startedAt;
    const html = await res.text();
    const blocks = html.split(/<div class="df-block">/i).slice(1);
    const kv = new Map<string, string>();
    let registrantState: string | null = null;
    let registrantCountry: string | null = null;

    for (const block of blocks) {
      const heading = ((/<div class="df-heading">([\s\S]*?)<\/div>/i.exec(block) ?? [])[1] ?? '')
        .replace(/<[^>]+>/g, '')
        .trim()
        .toLowerCase();
      const rows = [
        ...block.matchAll(
          /<div class="df-label">([\s\S]*?)<\/div>\s*<div class="df-value">([\s\S]*?)<\/div>/gi
        ),
      ];
      for (const r of rows) {
        const label = decodeHtmlEntities(r[1].replace(/<[^>]+>/g, ''))
          .replace(/:$/, '')
          .trim()
          .toLowerCase();
        const value = decodeHtmlEntities(
          r[2]
            .replace(/<img[^>]*>/gi, '[protected]')
            .replace(/<br\s*\/?>/gi, ', ')
            .replace(/<[^>]+>/g, ' ')
        )
          .replace(/\s+/g, ' ')
          .trim();
        if (!value) continue;
        if (heading.includes('registrant') && label === 'state') {
          registrantState = value;
        } else if (heading.includes('registrant') && label === 'country') {
          registrantCountry = value;
        } else if (!kv.has(label)) {
          kv.set(label, value);
        }
      }
    }

    const domain = kv.get('domain') ?? null;
    const registrar = kv.get('registrar') ?? null;
    const registeredOn = kv.get('registered on') ?? null;
    const ok = res.ok && Boolean(domain && (registrar || registeredOn));

    recordProviderCall({
      providerId: 'whois_com',
      ok,
      status: res.status,
      latencyMs,
      headers: res.headers,
    });

    if (!ok || !domain) return null;

    const status = (kv.get('status') ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 8);
    const nameServers = Array.from(
      new Set(
        (kv.get('name servers') ?? '')
          .split(/[\s,]+/)
          .map((ns) => ns.trim().toLowerCase())
          .filter((ns) => ns.includes('.'))
      )
    ).slice(0, 8);

    const rawAbuseEmail = kv.get('abuse email') ?? null;
    const abuseEmail =
      rawAbuseEmail && rawAbuseEmail.includes('@') && !rawAbuseEmail.includes('[protected]')
        ? rawAbuseEmail
        : null;

    return {
      domain,
      whoisComUrl: `https://www.whois.com/whois/${encodeURIComponent(domain)}`,
      registrar,
      ianaId: kv.get('iana id') ?? null,
      registeredOn,
      expiresOn: kv.get('expires on') ?? null,
      updatedOn: kv.get('updated on') ?? null,
      status,
      nameServers,
      abuseEmail,
      abusePhone: kv.get('abuse phone') ?? null,
      registrantState,
      registrantCountry,
    };
  } catch {
    recordProviderCall({
      providerId: 'whois_com',
      ok: false,
      status: 0,
      latencyMs: Date.now() - startedAt,
      errorMessage: 'Request timed out or failed',
    });
    return null;
  }
}

function parseIpinfoOrg(orgStr: string | undefined): { asn: string | null; orgName: string | null } {
  if (!orgStr) return { asn: null, orgName: null };
  const match = /^(AS\d+)\s+(.*)$/i.exec(orgStr.trim());
  if (match) return { asn: match[1].toUpperCase(), orgName: match[2].trim() || null };
  return { asn: null, orgName: orgStr.trim() || null };
}

function parseLocCoords(loc: string | undefined): { lat: number | null; lon: number | null } {
  if (!loc) return { lat: null, lon: null };
  const [latStr, lonStr] = loc.split(',');
  const lat = Number.parseFloat(latStr);
  const lon = Number.parseFloat(lonStr);
  if (Number.isFinite(lat) && Number.isFinite(lon)) return { lat, lon };
  return { lat: null, lon: null };
}

function buildVerdict(params: {
  privacy: PrivacyDetection;
  reputation: ReputationSummary;
  greynoise: GreyNoiseReport;
  pulsediveRisk: string | null;
  dnsblListed: DnsblCheck[];
  communityHits: CommunityFeedHit[];
  otxPulseCount: number;
  otxMalwareCount: number;
  otxValidatedBenign: boolean;
  shodanTags: string[];
  vulnCount: number;
  highExposurePorts: OpenPortEntry[];
  vtMalicious: number | null;
  abuseScore: number | null;
}): ThreatVerdict {
  const reasons: string[] = [];
  const lowerTags = params.shodanTags.map((t) => t.toLowerCase());
  const riskyTags = lowerTags.filter((t) =>
    ['compromised', 'malware', 'c2', 'botnet', 'ransomware', 'doublepulsar', 'honeypot'].includes(t)
  );

  const isMaliciousGreyNoise = params.greynoise.classification === 'malicious';
  const isRiotBenign = params.greynoise.riot || params.greynoise.classification === 'benign';
  const pdRiskLower = (params.pulsediveRisk ?? '').toLowerCase();

  for (const hit of params.communityHits.filter((c) => c.listed)) {
    reasons.push(`Flagged in ${hit.feed}: ${hit.detail}`);
  }
  if (params.vtMalicious !== null && params.vtMalicious > 0) {
    reasons.push(`Flagged malicious by ${params.vtMalicious} VirusTotal security vendor${params.vtMalicious === 1 ? '' : 's'}`);
  }
  if (params.abuseScore !== null && params.abuseScore >= 25) {
    reasons.push(`AbuseIPDB abuse confidence score ${params.abuseScore}%`);
  }
  if (pdRiskLower === 'critical' || pdRiskLower === 'high' || pdRiskLower === 'medium') {
    reasons.push(`Pulsedive threat intelligence risk rated ${pdRiskLower.toUpperCase()}`);
  }
  if (params.privacy.isTor) {
    reasons.push('Identified as an active Tor anonymizer / exit node');
  }
  if (params.privacy.isVpn) {
    reasons.push(
      params.privacy.vpnOperator?.name
        ? `Commercial VPN endpoint detected (${params.privacy.vpnOperator.name})`
        : 'VPN anonymization service detected'
    );
  }
  if (params.privacy.isProxy && !params.privacy.isVpn && !params.privacy.isTor) {
    reasons.push(
      params.privacy.usageType
        ? `Proxy / anonymizer detected (${params.privacy.usageType})`
        : 'Active proxy service detected'
    );
  }
  if (isMaliciousGreyNoise) {
    reasons.push('Classified as malicious internet scanner by GreyNoise');
  }
  if (params.reputation.isCompromised) {
    reasons.push('Flagged as compromised host in threat intelligence');
  }
  if (params.dnsblListed.length > 0) {
    const names = params.dnsblListed.map((d) => d.provider).join(', ');
    reasons.push(`Listed on ${params.dnsblListed.length} live DNSBL blocklist${params.dnsblListed.length > 1 ? 's' : ''} (${names})`);
  }
  if (riskyTags.length > 0) {
    reasons.push(`Flagged with Shodan risk tags: ${riskyTags.join(', ')}`);
  }
  if (params.otxPulseCount > 0) {
    reasons.push(`Referenced in ${params.otxPulseCount} AlienVault OTX threat pulse${params.otxPulseCount > 1 ? 's' : ''}`);
  }
  if (params.otxMalwareCount > 0) {
    reasons.push(`Linked to ${params.otxMalwareCount} malware sample${params.otxMalwareCount === 1 ? '' : 's'} in AlienVault OTX`);
  }
  if (params.vulnCount > 0) {
    reasons.push(`${params.vulnCount} associated CVE${params.vulnCount > 1 ? 's' : ''} mapped to observed service banners`);
  }
  if (params.highExposurePorts.length > 0) {
    const portList = params.highExposurePorts
      .slice(0, 4)
      .map((p) => `${p.port}/${p.service}`)
      .join(', ');
    reasons.push(`Sensitive service ports exposed publicly (${portList})`);
  }
  if (isRiotBenign) {
    reasons.push(
      params.greynoise.name
        ? `Verified benign service in GreyNoise RIOT (${params.greynoise.name})`
        : 'Verified benign infrastructure by GreyNoise'
    );
  }
  if (params.otxValidatedBenign) {
    reasons.push('Present on AlienVault OTX trusted/allowlisted infrastructure lists');
  }

  const activeFeedHits = params.communityHits.filter((c) => c.listed).length;
  const hasTrustedValidation = isRiotBenign || params.otxValidatedBenign;
  const hasCleanTrustedProfile =
    hasTrustedValidation &&
    activeFeedHits === 0 &&
    !isMaliciousGreyNoise &&
    !params.reputation.isCompromised &&
    pdRiskLower !== 'critical' &&
    pdRiskLower !== 'high' &&
    pdRiskLower !== 'medium' &&
    (params.vtMalicious === null || params.vtMalicious === 0) &&
    (params.abuseScore === null || params.abuseScore < 25) &&
    params.dnsblListed.length === 0 &&
    params.otxMalwareCount === 0 &&
    riskyTags.length === 0 &&
    (params.reputation.riskScore === null || params.reputation.riskScore < 30);

  if (
    activeFeedHits > 0 ||
    isMaliciousGreyNoise ||
    params.reputation.isCompromised ||
    pdRiskLower === 'critical' ||
    pdRiskLower === 'high' ||
    (params.vtMalicious !== null && params.vtMalicious >= 3) ||
    (params.abuseScore !== null && params.abuseScore >= 60) ||
    params.dnsblListed.length >= 2 ||
    riskyTags.length > 0 ||
    params.otxMalwareCount > 0 ||
    (params.reputation.riskScore !== null && params.reputation.riskScore >= 85)
  ) {
    return {
      level: 'high_risk',
      label: 'High Risk',
      summary: 'High-confidence threat indicators, blocklists, or malicious telemetry detected across intelligence engines.',
      reasons,
    };
  }

  if (hasCleanTrustedProfile && !params.privacy.isVpn && !params.privacy.isTor) {
    return {
      level: 'benign_service',
      label: 'Verified Infrastructure',
      summary: 'Associated with recognized public infrastructure with clean reputation telemetry.',
      reasons: reasons.length > 0 ? reasons : ['Clean reputation across queried threat intelligence engines'],
    };
  }

  if (params.privacy.isVpn || params.privacy.isTor || params.privacy.isProxy) {
    return {
      level: 'anonymizer',
      label: params.privacy.isVpn
        ? 'VPN / Anonymizer'
        : params.privacy.isTor
        ? 'Tor Exit Node'
        : 'Proxy / Anonymizer',
      summary: params.privacy.vpnOperator?.name
        ? `Traffic originates from ${params.privacy.vpnOperator.name} anonymizing infrastructure.`
        : 'IP belongs to a detected VPN, Tor, or proxy anonymization network.',
      reasons,
    };
  }

  if (
    params.dnsblListed.length === 1 ||
    pdRiskLower === 'medium' ||
    (params.otxPulseCount > 0 && !hasTrustedValidation) ||
    params.vulnCount >= 5 ||
    params.highExposurePorts.length > 0 ||
    params.greynoise.noise ||
    (params.reputation.riskScore !== null && params.reputation.riskScore >= 40)
  ) {
    return {
      level: 'elevated',
      label: 'Elevated Exposure',
      summary: 'Exposed services, CVEs, or moderate threat intelligence mentions observed.',
      reasons: reasons.length > 0 ? reasons : ['Elevated service or reputation exposure detected'],
    };
  }

  if (isRiotBenign || params.otxValidatedBenign || params.privacy.isAnycast) {
    return {
      level: 'benign_service',
      label: 'Verified Infrastructure',
      summary: 'Associated with recognized public infrastructure with clean reputation telemetry.',
      reasons: reasons.length > 0 ? reasons : ['Clean reputation across queried threat intelligence engines'],
    };
  }

  return {
    level: 'clean',
    label: 'Clean Reputation',
    summary: 'No VPN/proxy flags, DNSBL hits, Pulsedive threats, or malicious activity detected.',
    reasons:
      reasons.length > 0
        ? reasons
        : ['Clean across Pulsedive, GreyNoise, AlienVault OTX, DNSBLs, and proxycheck.io'],
  };
}

export interface LookupAuthContext {
  isVerifiedAdmin: boolean;
}

async function attachAdminSocEnrichment(
  report: IpIntelligenceReport,
  authContext?: LookupAuthContext
): Promise<IpIntelligenceReport> {
  if (!authContext?.isVerifiedAdmin) {
    return report;
  }

  const [customProviderResults, iocMatches] = await Promise.all([
    report.isPrivateOrReserved ? Promise.resolve([]) : runCustomProvidersForIp(report.ip),
    Promise.resolve(
      evaluateIocRulesForTarget({
        ip: report.ip,
        hostname: report.resolvedFromHostname ?? report.network.domain ?? report.network.hostnames[0] ?? null,
        asn: report.network.asn,
      })
    ),
  ]);
  const customFieldsApplied = getAppliedNonSecretCustomFields();

  return {
    ...report,
    iocMatches,
    customProviderResults,
    customFieldsApplied,
  };
}

export async function lookupIpIntelligence(
  rawInput: string,
  bypassCache = false,
  authContext?: LookupAuthContext
): Promise<IpIntelligenceReport> {
  const lookupStartedAt = Date.now();
  const { ip, ipVersion, resolvedFromHostname } = await resolveTargetInput(rawInput);

  // Check private/reserved ranges BEFORE any outbound network request
  const reserved = classifyReservedIp(ip);
  if (reserved.isReserved) {
    const reservedReport: IpIntelligenceReport = {
      ip,
      ipVersion,
      queriedInput: rawInput.trim(),
      resolvedFromHostname,
      isPrivateOrReserved: true,
      reservedRange: reserved.range,
      reservedReason: reserved.reason,
      queriedAt: new Date().toISOString(),
      cached: false,
      verdict: {
        level: 'reserved',
        label: 'Private / Reserved',
        summary: 'Non-routable internal or reserved IP range. External threat lookups are skipped.',
        reasons: [reserved.reason ?? 'Reserved address space'],
      },
      privacy: {
        isAnonymous: false,
        isVpn: false,
        isProxy: false,
        isTor: false,
        isRelay: false,
        isHosting: false,
        isMobile: false,
        isAnycast: false,
        usageType: 'Reserved / Internal',
        serviceName: null,
        vpnOperator: null,
      },
      reputation: {
        riskScore: null,
        riskSource: null,
        riskLevel: 'unknown',
        isAbuser: false,
        isScanner: false,
        isCompromised: false,
        subnetDevices: null,
      },
      geolocation: {
        continent: null,
        continentCode: null,
        country: null,
        countryCode: null,
        region: null,
        regionCode: null,
        city: null,
        postal: null,
        latitude: null,
        longitude: null,
        isEu: null,
        callingCode: null,
        currencyCode: null,
        currencyName: null,
        timezoneId: null,
        timezoneAbbr: null,
        timezoneUtcOffset: null,
      },
      network: {
        asn: null,
        asName: null,
        org: 'Local / Reserved Scope',
        isp: null,
        domain: null,
        announcedPrefix: reserved.range,
        abuseEmail: null,
        rir: 'IANA Special-Purpose Registry',
        whoisServer: null,
        whoisComUrl: null,
        whoisDescr: [],
        whoisMaintainer: null,
        whoisTechContacts: [],
        whoisGeofeedUrl: null,
        whoisRawRecord: null,
        domainWhois: null,
        rdapHandle: null,
        rdapParentHandle: null,
        rdapName: reserved.range,
        rdapType: 'Special-Purpose Range',
        rdapCountry: null,
        rdapOrg: null,
        rdapAddress: null,
        rdapRegisteredAt: null,
        rdapUpdatedAt: null,
        rdapRemarks: reserved.reason ? [reserved.reason] : [],
        rdapUrl: null,
        rdapRange: reserved.range,
        rdapCidrs: reserved.range ? [reserved.range] : [],
        rdapStatus: ['reserved'],
        ptrRecords: [],
        hostnames: [],
        tags: [],
      },
      openPorts: [],
      cpes: [],
      vulnerabilities: [],
      threatReports: {
        providers: [],
        pulsedive: {
          available: false,
          risk: null,
          riskRecommended: null,
          lastSeen: null,
          threats: [],
          feeds: [],
          riskFactors: [],
          url: 'https://pulsedive.com/',
        },
        communityFeeds: [],
        greynoise: {
          available: false,
          noise: false,
          riot: false,
          classification: 'unknown',
          name: null,
          lastSeen: null,
          message: 'Not applicable to private or reserved IP ranges.',
          link: null,
        },
        dnsbl: { checked: 0, listedCount: 0, checks: [] },
        otx: {
          available: false,
          pulseCount: 0,
          malwareCount: 0,
          reputation: null,
          validations: [],
          pulses: [],
          otxUrl: '',
        },
      },
      sources: [
        { name: 'RFC Address Classifier', ok: true, note: reserved.range ?? 'Reserved range' },
      ],
    };
    return attachAdminSocEnrichment(reservedReport, authContext);
  }

  const cacheKey = resolvedFromHostname
    ? `${ip}|${resolvedFromHostname.toLowerCase()}`
    : ip;

  if (!bypassCache) {
    const cached = reportCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      recordLookupEvent({
        ip,
        cached: true,
        upstreamCalls: 0,
        durationMs: Date.now() - lookupStartedAt,
      });
      const baseCached: IpIntelligenceReport = {
        ...cached.report,
        queriedInput: rawInput.trim(),
        resolvedFromHostname,
        cached: true,
      };
      return attachAdminSocEnrichment(baseCached, authContext);
    }
  }

  const encodedIp = encodeURIComponent(ip);
  const otxSection = ipVersion === 6 ? 'IPv6' : 'IPv4';

  const shodanKey = getRuntimeEnv('SHODAN_API_KEY');
  const greynoiseKey = getRuntimeEnv('GREYNOISE_API_KEY');
  const otxKey = getRuntimeEnv('OTX_API_KEY');

  // Execute all allowlisted authoritative feeds & 11 TI engines concurrently
  const [
    ipinfoRes,
    proxycheckRes,
    ipApiComRes,
    ipwhoisRes,
    shodanIdbRes,
    shodanFullRes,
    greynoiseRes,
    otxRes,
    otxMalwareRes,
    ripeNetRes,
    ripeAbuseRes,
    rdapRes,
    whoisComIpRes,
    whoisComDomainRes,
    ptrRecords,
    dnsblChecks,
    localFeeds,
    extraProviders,
  ] = await Promise.all([
    fetchJsonSafe<{
      ip?: string;
      hostname?: string;
      city?: string;
      region?: string;
      country?: string;
      loc?: string;
      org?: string;
      postal?: string;
      timezone?: string;
      anycast?: boolean;
    }>('ipinfo', `https://ipinfo.io/${encodedIp}/json`),
    fetchJsonSafe<Record<string, unknown>>(
      'proxycheck',
      `https://proxycheck.io/v2/${encodedIp}?vpn=1&asn=1&risk=1`
    ),
    fetchJsonSafe<{
      status?: string;
      continent?: string;
      continentCode?: string;
      country?: string;
      countryCode?: string;
      region?: string;
      regionName?: string;
      city?: string;
      zip?: string;
      lat?: number;
      lon?: number;
      timezone?: string;
      currency?: string;
      isp?: string;
      org?: string;
      as?: string;
      asname?: string;
      reverse?: string;
      mobile?: boolean;
      proxy?: boolean;
      hosting?: boolean;
    }>(
      'ipapi',
      `http://ip-api.com/json/${encodedIp}?fields=status,continent,continentCode,country,countryCode,region,regionName,city,zip,lat,lon,timezone,currency,isp,org,as,asname,reverse,mobile,proxy,hosting`
    ),
    fetchJsonSafe<Record<string, unknown>>('ipwhois', `https://ipwho.is/${encodedIp}`),
    ipVersion === 4
      ? fetchJsonSafe<{
          ports?: number[];
          cpes?: string[];
          hostnames?: string[];
          tags?: string[];
          vulns?: string[];
        }>('shodan_idb', `https://internetdb.shodan.io/${encodedIp}`)
      : Promise.resolve({ ok: false, status: 404, data: null }),
    shodanKey && ipVersion === 4
      ? fetchJsonSafe<{
          ports?: number[];
          vulns?: string[];
          tags?: string[];
          hostnames?: string[];
          os?: string;
        }>('shodan_api', `https://api.shodan.io/shodan/host/${encodedIp}?key=${encodeURIComponent(shodanKey)}`)
      : Promise.resolve({ ok: false, status: 0, data: null }),
    ipVersion === 4
      ? fetchJsonSafe<{
          ip?: string;
          noise?: boolean;
          riot?: boolean;
          classification?: string;
          name?: string;
          link?: string;
          last_seen?: string;
          message?: string;
        }>(
          'greynoise',
          `https://api.greynoise.io/v3/community/${encodedIp}`,
          greynoiseKey ? { key: greynoiseKey } : undefined
        )
      : Promise.resolve({ ok: false, status: 404, data: null }),
    fetchJsonSafe<{
      reputation?: number;
      validation?: Array<{ source?: string; name?: string; message?: string }>;
      pulse_info?: {
        count?: number;
        pulses?: Array<{
          id?: string;
          name?: string;
          description?: string;
          author?: { username?: string };
          TLP?: string;
          created?: string;
          modified?: string;
          tags?: string[];
          adversary?: string;
          malware_families?: Array<string | { display_name?: string }>;
          attack_ids?: Array<string | { id?: string; display_name?: string }>;
          targeted_countries?: string[];
          industries?: string[];
          indicator_count?: number;
        }>;
      };
    }>(
      'otx',
      `https://otx.alienvault.com/api/v1/indicators/${otxSection}/${encodedIp}/general`,
      otxKey ? { 'X-OTX-API-KEY': otxKey } : undefined
    ),
    fetchJsonSafe<{ count?: number }>(
      'otx',
      `https://otx.alienvault.com/api/v1/indicators/${otxSection}/${encodedIp}/malware`,
      otxKey ? { 'X-OTX-API-KEY': otxKey } : undefined
    ),
    fetchJsonSafe<{ data?: { asns?: string[]; prefix?: string } }>(
      'ripestat',
      `https://stat.ripe.net/data/network-info/data.json?resource=${encodedIp}`
    ),
    fetchJsonSafe<{ data?: { abuse_contacts?: string[] } }>(
      'ripestat',
      `https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${encodedIp}`
    ),
    fetchJsonSafe<Record<string, unknown>>(
      'rdap',
      `https://rdap.arin.net/registry/ip/${encodedIp}`,
      { Accept: 'application/rdap+json, application/json' }
    ),
    fetchWhoisComIp(ip),
    resolvedFromHostname ? fetchWhoisComDomain(resolvedFromHostname) : Promise.resolve(null),
    queryPtrRecords(ip, ipVersion),
    queryDnsbl(ip, ipVersion),
    checkLocalThreatFeeds(ip, ipVersion),
    queryAdditionalProviders(ip, ipVersion),
  ]);

  // 1. Authoritative Geolocation Consensus (IPinfo > proxycheck > ip-api.com > ipwho.is)
  const ii = ipinfoRes.ok && ipinfoRes.data?.ip ? ipinfoRes.data : null;
  const pcRaw =
    proxycheckRes.ok && proxycheckRes.data?.status === 'ok'
      ? (proxycheckRes.data[ip] as Record<string, unknown> | undefined) ?? null
      : null;
  const ia = ipApiComRes.ok && ipApiComRes.data?.status === 'success' ? ipApiComRes.data : null;
  const iw = ipwhoisRes.ok && ipwhoisRes.data?.success !== false ? ipwhoisRes.data : null;
  const iwConn = (iw?.connection as Record<string, unknown> | undefined) ?? {};
  const iwTz = (iw?.timezone as Record<string, unknown> | undefined) ?? {};
  const iiCoords = parseLocCoords(ii?.loc);
  const pcCurrency = (pcRaw?.currency as Record<string, unknown> | undefined) ?? {};

  // 1. Merge Geolocation coherently so region/regionCode/postal/timezone never mix across conflicting providers
  const normLoc = (v: unknown): string =>
    typeof v === 'string' ? v.trim().toLowerCase() : '';

  const geoCandidates = [
    {
      country: typeof ii?.country === 'string' && ii.country.length > 2 ? ii.country : null,
      countryCode: ii?.country ?? null,
      region: ii?.region ?? null,
      regionCode: null as string | null,
      city: ii?.city ?? null,
      postal: ii?.postal ?? null,
      latitude: iiCoords.lat,
      longitude: iiCoords.lon,
      timezoneId: ii?.timezone ?? null,
      timezoneAbbr: null as string | null,
      timezoneUtcOffset: null as string | null,
      continent: null as string | null,
      continentCode: null as string | null,
    },
    {
      country: typeof pcRaw?.country === 'string' ? pcRaw.country : null,
      countryCode: typeof pcRaw?.isocode === 'string' ? pcRaw.isocode : null,
      region: typeof pcRaw?.region === 'string' ? pcRaw.region : null,
      regionCode: typeof pcRaw?.regioncode === 'string' ? pcRaw.regioncode : null,
      city: typeof pcRaw?.city === 'string' ? pcRaw.city : null,
      postal: typeof pcRaw?.postcode === 'string' ? pcRaw.postcode : null,
      latitude: typeof pcRaw?.latitude === 'number' ? pcRaw.latitude : null,
      longitude: typeof pcRaw?.longitude === 'number' ? pcRaw.longitude : null,
      timezoneId: typeof pcRaw?.timezone === 'string' ? pcRaw.timezone : null,
      timezoneAbbr: null as string | null,
      timezoneUtcOffset: null as string | null,
      continent: typeof pcRaw?.continent === 'string' ? pcRaw.continent : null,
      continentCode: typeof pcRaw?.continentcode === 'string' ? pcRaw.continentcode : null,
    },
    {
      country: ia?.country ?? null,
      countryCode: ia?.countryCode ?? null,
      region: ia?.regionName ?? null,
      regionCode: ia?.region ?? null,
      city: ia?.city ?? null,
      postal: ia?.zip || null,
      latitude: typeof ia?.lat === 'number' ? ia.lat : null,
      longitude: typeof ia?.lon === 'number' ? ia.lon : null,
      timezoneId: ia?.timezone ?? null,
      timezoneAbbr: null as string | null,
      timezoneUtcOffset: null as string | null,
      continent: ia?.continent ?? null,
      continentCode: ia?.continentCode ?? null,
    },
    {
      country: typeof iw?.country === 'string' ? iw.country : null,
      countryCode: typeof iw?.country_code === 'string' ? iw.country_code : null,
      region: typeof iw?.region === 'string' ? iw.region : null,
      regionCode: typeof iw?.region_code === 'string' ? iw.region_code : null,
      city: typeof iw?.city === 'string' ? iw.city : null,
      postal: typeof iw?.postal === 'string' && iw.postal ? iw.postal : null,
      latitude: typeof iw?.latitude === 'number' ? iw.latitude : null,
      longitude: typeof iw?.longitude === 'number' ? iw.longitude : null,
      timezoneId: typeof iwTz?.id === 'string' ? iwTz.id : null,
      timezoneAbbr: typeof iwTz?.abbr === 'string' ? iwTz.abbr : null,
      timezoneUtcOffset: typeof iwTz?.utc === 'string' ? iwTz.utc : null,
      continent: typeof iw?.continent === 'string' ? iw.continent : null,
      continentCode: typeof iw?.continent_code === 'string' ? iw.continent_code : null,
    },
  ];

  const primaryGeo =
    geoCandidates.find((c) => c.city && c.region && c.countryCode) ??
    geoCandidates.find((c) => c.countryCode) ??
    geoCandidates[0];

  const finalCountryCode =
    primaryGeo.countryCode ??
    geoCandidates.find((c) => c.countryCode)?.countryCode ??
    null;
  const sameCountry = (c: (typeof geoCandidates)[number]) =>
    !finalCountryCode || !c.countryCode || normLoc(c.countryCode) === normLoc(finalCountryCode);
  const finalRegion =
    primaryGeo.region ??
    geoCandidates.find((c) => sameCountry(c) && c.region)?.region ??
    null;
  const sameRegion = (c: (typeof geoCandidates)[number]) =>
    sameCountry(c) &&
    (!finalRegion || !c.region || normLoc(c.region) === normLoc(finalRegion));
  const finalCity =
    primaryGeo.city ??
    geoCandidates.find((c) => sameRegion(c) && c.city)?.city ??
    null;
  const sameCity = (c: (typeof geoCandidates)[number]) =>
    sameRegion(c) &&
    (!finalCity || !c.city || normLoc(c.city) === normLoc(finalCity));
  const finalTimezoneId =
    primaryGeo.timezoneId ??
    geoCandidates.find((c) => sameCountry(c) && c.timezoneId)?.timezoneId ??
    null;

  const matchedTzAbbr =
    geoCandidates.find(
      (c) => c.timezoneAbbr && (!finalTimezoneId || !c.timezoneId || normLoc(c.timezoneId) === normLoc(finalTimezoneId))
    )?.timezoneAbbr ?? null;
  const matchedTzOffset =
    geoCandidates.find(
      (c) => c.timezoneUtcOffset && (!finalTimezoneId || !c.timezoneId || normLoc(c.timezoneId) === normLoc(finalTimezoneId))
    )?.timezoneUtcOffset ?? null;

  let computedTzAbbr = matchedTzAbbr;
  let computedTzOffset = matchedTzOffset;
  if (finalTimezoneId && (!computedTzAbbr || !computedTzOffset)) {
    try {
      const now = new Date();
      if (!computedTzAbbr) {
        const abbrPart = new Intl.DateTimeFormat('en-US', {
          timeZone: finalTimezoneId,
          timeZoneName: 'short',
        })
          .formatToParts(now)
          .find((p) => p.type === 'timeZoneName')?.value;
        if (abbrPart) computedTzAbbr = abbrPart;
      }
      if (!computedTzOffset) {
        const offsetPart = new Intl.DateTimeFormat('en-US', {
          timeZone: finalTimezoneId,
          timeZoneName: 'shortOffset',
        })
          .formatToParts(now)
          .find((p) => p.type === 'timeZoneName')?.value;
        if (offsetPart) {
          computedTzOffset = offsetPart.replace(/^GMT/i, '') || '+00:00';
        }
      }
    } catch {
      // Ignore invalid IANA timezone identifiers
    }
  }

  const geolocation: GeolocationInfo = {
    continent: geoCandidates.find((c) => sameCountry(c) && c.continent)?.continent ?? null,
    continentCode: geoCandidates.find((c) => sameCountry(c) && c.continentCode)?.continentCode ?? null,
    country: geoCandidates.find((c) => sameCountry(c) && c.country)?.country ?? null,
    countryCode: finalCountryCode,
    region: finalRegion,
    regionCode:
      primaryGeo.regionCode ??
      geoCandidates.find((c) => sameRegion(c) && c.regionCode && c.region && normLoc(c.region) === normLoc(finalRegion))?.regionCode ??
      null,
    city: finalCity,
    postal:
      primaryGeo.postal ??
      geoCandidates.find((c) => sameCity(c) && c.postal)?.postal ??
      null,
    latitude:
      primaryGeo.latitude ??
      geoCandidates.find((c) => sameCity(c) && typeof c.latitude === 'number')?.latitude ??
      null,
    longitude:
      primaryGeo.longitude ??
      geoCandidates.find((c) => sameCity(c) && typeof c.longitude === 'number')?.longitude ??
      null,
    isEu: typeof iw?.is_eu === 'boolean' && sameCountry(geoCandidates[3]) ? iw.is_eu : null,
    callingCode: typeof iw?.calling_code === 'string' && sameCountry(geoCandidates[3]) ? iw.calling_code : null,
    currencyCode:
      (typeof pcCurrency.code === 'string' && sameCountry(geoCandidates[1]) ? pcCurrency.code : null) ??
      (sameCountry(geoCandidates[2]) ? ia?.currency ?? null : null),
    currencyName: typeof pcCurrency.name === 'string' && sameCountry(geoCandidates[1]) ? pcCurrency.name : null,
    timezoneId: finalTimezoneId,
    timezoneAbbr: computedTzAbbr,
    timezoneUtcOffset: computedTzOffset,
  };

  // 2. Merge Open Ports, CPEs, CVEs across Shodan InternetDB + Full Shodan + Censys + Criminal IP
  const shodanIdb = shodanIdbRes.ok ? shodanIdbRes.data : null;
  const shodanFull = shodanFullRes.ok ? shodanFullRes.data : null;
  const mergedPortNums = Array.from(
    new Set([
      ...(Array.isArray(shodanIdb?.ports) ? shodanIdb.ports : []),
      ...(Array.isArray(shodanFull?.ports) ? shodanFull.ports : []),
      ...extraProviders.extraPorts,
    ])
  ).sort((a, b) => a - b);

  const openPorts: OpenPortEntry[] = mergedPortNums.map(mapPort);
  const cpes: ParsedCpe[] = Array.isArray(shodanIdb?.cpes)
    ? shodanIdb.cpes.map(parseCpeString)
    : [];
  const mergedVulnIds = Array.from(
    new Set([
      ...(Array.isArray(shodanIdb?.vulns) ? shodanIdb.vulns : []),
      ...(Array.isArray(shodanFull?.vulns) ? shodanFull.vulns : []),
    ])
  );
  const vulnerabilities: VulnerabilityEntry[] = mapVulnerabilities(mergedVulnIds);
  const shodanHostnames = Array.from(
    new Set([
      ...(Array.isArray(shodanIdb?.hostnames) ? shodanIdb.hostnames : []),
      ...(Array.isArray(shodanFull?.hostnames) ? shodanFull.hostnames : []),
    ])
  );
  const shodanTags = Array.from(
    new Set([
      ...(Array.isArray(shodanIdb?.tags) ? shodanIdb.tags : []),
      ...(Array.isArray(shodanFull?.tags) ? shodanFull.tags : []),
    ])
  );

  // 3. Fused Privacy / VPN / Proxy / Tor / Relay / Hosting / Mobile / Anycast Detection
  const pcType = typeof pcRaw?.type === 'string' ? pcRaw.type : null;
  const pcTypeLower = (pcType ?? '').toLowerCase();
  const pcProxyFlag = pcRaw?.proxy === 'yes';
  const pcOperatorRaw = (pcRaw?.operator as Record<string, unknown> | undefined) ?? null;
  const pcPolicies = (pcOperatorRaw?.policies as Record<string, unknown> | undefined) ?? {};
  const torDnsblHit = dnsblChecks.some((c) => c.zone === 'tor.dan.me.uk' && c.status === 'listed');
  const lowerShodanTags = shodanTags.map((t) => t.toLowerCase());

  const vpnOperator: VpnOperatorInfo | null =
    pcOperatorRaw && typeof pcOperatorRaw.name === 'string'
      ? {
          name: pcOperatorRaw.name,
          url: sanitizeHttpsUrl(pcOperatorRaw.url),
          anonymity: typeof pcOperatorRaw.anonymity === 'string' ? pcOperatorRaw.anonymity : null,
          popularity:
            typeof pcOperatorRaw.popularity === 'string' ? pcOperatorRaw.popularity : null,
          protocols: Array.isArray(pcOperatorRaw.protocols)
            ? pcOperatorRaw.protocols.filter((p): p is string => typeof p === 'string')
            : [],
          loggingPolicy: typeof pcPolicies.logging === 'string' ? pcPolicies.logging : null,
          adFiltering: typeof pcPolicies.ad_filtering === 'string' ? pcPolicies.ad_filtering : null,
          anonymousPayments:
            typeof pcPolicies.anonymous_payments === 'string'
              ? pcPolicies.anonymous_payments
              : null,
        }
      : null;

  const isTor =
    pcTypeLower === 'tor' ||
    torDnsblHit ||
    extraProviders.isTor ||
    lowerShodanTags.includes('tor') ||
    (ii?.hostname ?? '').toLowerCase().includes('tor-exit');
  const isVpn =
    pcTypeLower === 'vpn' ||
    Boolean(vpnOperator) ||
    extraProviders.isVpn ||
    lowerShodanTags.includes('vpn');
  const isRelay =
    pcTypeLower.includes('relay') ||
    (ia?.org ?? '').toLowerCase().includes('private relay') ||
    (ii?.hostname ?? '').toLowerCase().includes('icloud-content');
  const isProxy =
    pcProxyFlag ||
    Boolean(ia?.proxy) ||
    extraProviders.isProxy ||
    lowerShodanTags.includes('proxy') ||
    isVpn ||
    isTor;
  const isHosting =
    Boolean(ia?.hosting) ||
    extraProviders.isHosting ||
    pcTypeLower === 'hosting' ||
    pcTypeLower === 'datacenter' ||
    lowerShodanTags.includes('cloud');
  const isMobile = Boolean(ia?.mobile) || extraProviders.isMobile || pcTypeLower === 'wireless';
  const isAnycast = Boolean(ii?.anycast);
  const isAnonymous = isVpn || isProxy || isTor || isRelay;

  const privacy: PrivacyDetection = {
    isAnonymous,
    isVpn,
    isProxy,
    isTor,
    isRelay,
    isHosting,
    isMobile,
    isAnycast,
    usageType:
      pcType ??
      (isTor
        ? 'Tor Exit Node'
        : isVpn
        ? 'VPN'
        : isHosting
        ? 'Hosting / Datacenter'
        : isMobile
        ? 'Mobile / Cellular'
        : 'Residential / ISP'),
    serviceName: vpnOperator?.name ?? (isTor ? 'Tor Network' : null),
    vpnOperator,
  };

  // 4. Network, BGP, RIPEstat, RDAP / WHOIS
  const rdapInfo = extractRdapDetails(rdapRes.ok ? rdapRes.data : null, ip);
  const ripeAsns = ripeNetRes.ok ? ripeNetRes.data?.data?.asns ?? [] : [];
  const ripePrefix = ripeNetRes.ok ? ripeNetRes.data?.data?.prefix ?? null : null;
  const ripeAbuse = ripeAbuseRes.ok ? ripeAbuseRes.data?.data?.abuse_contacts?.[0] ?? null : null;
  const iiOrg = parseIpinfoOrg(ii?.org);

  const rawAsn =
    iiOrg.asn ??
    (typeof pcRaw?.asn === 'string' ? pcRaw.asn : null) ??
    (typeof iwConn.asn === 'number' && iwConn.asn > 0 ? `AS${iwConn.asn}` : null) ??
    (ripeAsns[0] ? `AS${ripeAsns[0]}` : null);

  const allHostnames = Array.from(
    new Set(
      [
        ...ptrRecords,
        ...(ii?.hostname ? [ii.hostname] : []),
        ...(ia?.reverse ? [ia.reverse] : []),
        ...(typeof pcRaw?.hostname === 'string' ? [pcRaw.hostname] : []),
        ...shodanHostnames,
      ].filter(Boolean)
    )
  );

  const network: NetworkInfo = {
    asn: rawAsn,
    asName: ia?.asname ?? null,
    org:
      iiOrg.orgName ??
      ia?.org ??
      (typeof iwConn.org === 'string' && iwConn.org ? iwConn.org : null) ??
      rdapInfo.org ??
      (typeof pcRaw?.organisation === 'string' ? pcRaw.organisation : null) ??
      whoisComIpRes.org ??
      rdapInfo.name,
    isp:
      iiOrg.orgName ??
      ia?.isp ??
      (typeof iwConn.isp === 'string' && iwConn.isp ? iwConn.isp : null) ??
      (typeof pcRaw?.provider === 'string' ? pcRaw.provider : null),
    domain: typeof iwConn.domain === 'string' && iwConn.domain ? iwConn.domain : null,
    announcedPrefix:
      ripePrefix ??
      (typeof pcRaw?.range === 'string' ? pcRaw.range : null) ??
      rdapInfo.cidrs[0] ??
      whoisComIpRes.cidrs[0] ??
      null,
    abuseEmail: ripeAbuse ?? rdapInfo.abuseEmail ?? whoisComDomainRes?.abuseEmail ?? null,
    rir: rdapInfo.rir ?? whoisComIpRes.rir,
    whoisServer: rdapInfo.whoisServer ?? whoisComIpRes.whoisServer,
    whoisComUrl: whoisComIpRes.whoisComUrl,
    whoisDescr: whoisComIpRes.descr,
    whoisMaintainer: whoisComIpRes.maintainer,
    whoisTechContacts: whoisComIpRes.techContacts,
    whoisGeofeedUrl: whoisComIpRes.geofeedUrl,
    whoisRawRecord: whoisComIpRes.rawRecord,
    domainWhois: whoisComDomainRes,
    rdapHandle: rdapInfo.handle ?? whoisComIpRes.handle,
    rdapParentHandle: rdapInfo.parentHandle ?? whoisComIpRes.parentHandle,
    rdapName: rdapInfo.name ?? whoisComIpRes.name,
    rdapType: rdapInfo.type ?? whoisComIpRes.type,
    rdapCountry: rdapInfo.country ?? whoisComIpRes.country,
    rdapOrg: rdapInfo.org ?? whoisComIpRes.org,
    rdapAddress: rdapInfo.address ?? whoisComIpRes.address,
    rdapRegisteredAt: rdapInfo.registeredAt ?? whoisComIpRes.registeredAt,
    rdapUpdatedAt: rdapInfo.updatedAt ?? whoisComIpRes.updatedAt,
    rdapRemarks: rdapInfo.remarks.length > 0 ? rdapInfo.remarks : whoisComIpRes.descr,
    rdapUrl: rdapInfo.url,
    rdapRange: rdapInfo.range ?? whoisComIpRes.range,
    rdapCidrs: rdapInfo.cidrs.length > 0 ? rdapInfo.cidrs : whoisComIpRes.cidrs,
    rdapStatus: rdapInfo.status,
    ptrRecords:
      ptrRecords.length > 0
        ? ptrRecords
        : ii?.hostname
        ? [ii.hostname]
        : ia?.reverse
        ? [ia.reverse]
        : [],
    hostnames: allHostnames,
    tags: shodanTags,
  };

  // 5. GreyNoise Community
  const gnData = greynoiseRes.data;
  const gnAvailable =
    ipVersion === 4 && (greynoiseRes.status === 200 || greynoiseRes.status === 404) && gnData !== null;
  const gnClass =
    gnData?.classification === 'benign' || gnData?.classification === 'malicious'
      ? gnData.classification
      : 'unknown';
  const safeGnLink = sanitizeHttpsUrl(gnData?.link);

  const greynoise: GreyNoiseReport = {
    available: gnAvailable,
    noise: Boolean(gnData?.noise),
    riot: Boolean(gnData?.riot),
    classification: gnClass,
    name: typeof gnData?.name === 'string' && gnData.name ? gnData.name : null,
    lastSeen: typeof gnData?.last_seen === 'string' ? gnData.last_seen : null,
    message:
      typeof gnData?.message === 'string'
        ? gnData.message
        : ipVersion === 6
        ? 'GreyNoise Community currently indexes IPv4 addresses only.'
        : 'GreyNoise Community rate-limited or temporarily unavailable.',
    link: safeGnLink ?? (ipVersion === 4 ? `https://viz.greynoise.io/ip/${encodedIp}` : null),
  };

  // 6. AlienVault OTX
  const otxData = otxRes.ok ? otxRes.data : null;
  const otxValidations: OtxValidation[] = Array.isArray(otxData?.validation)
    ? otxData.validation
        .filter((v) => v && typeof v.name === 'string')
        .map((v) => ({
          source: v.source ?? 'OTX',
          name: v.name ?? '',
          message: v.message ?? '',
        }))
    : [];

  const rawPulses = Array.isArray(otxData?.pulse_info?.pulses) ? otxData.pulse_info.pulses : [];
  const otxPulses: OtxPulseReport[] = rawPulses.slice(0, 40).map((p) => ({
    id: p.id ?? '',
    name: p.name ?? 'Untitled Threat Pulse',
    description: p.description ?? '',
    author: p.author?.username ?? 'Community Researcher',
    tlp: (p.TLP ?? 'white').toUpperCase(),
    created: p.created ?? '',
    modified: p.modified ?? '',
    tags: Array.isArray(p.tags) ? p.tags.slice(0, 12) : [],
    adversary: p.adversary && p.adversary.trim() ? p.adversary.trim() : null,
    malwareFamilies: Array.isArray(p.malware_families)
      ? p.malware_families
          .map((m) => (typeof m === 'string' ? m : m?.display_name ?? ''))
          .filter(Boolean)
      : [],
    attackIds: Array.isArray(p.attack_ids)
      ? p.attack_ids
          .map((a) => (typeof a === 'string' ? a : a?.display_name || a?.id || ''))
          .filter(Boolean)
      : [],
    targetedCountries: Array.isArray(p.targeted_countries) ? p.targeted_countries : [],
    industries: Array.isArray(p.industries) ? p.industries : [],
    indicatorCount: typeof p.indicator_count === 'number' ? p.indicator_count : 0,
    url: p.id
      ? `https://otx.alienvault.com/pulse/${encodeURIComponent(p.id)}`
      : `https://otx.alienvault.com/indicator/ip/${encodedIp}`,
  }));

  const otxPulseCount =
    typeof otxData?.pulse_info?.count === 'number' ? otxData.pulse_info.count : otxPulses.length;
  const otxMalwareCount =
    otxMalwareRes.ok && typeof otxMalwareRes.data?.count === 'number'
      ? otxMalwareRes.data.count
      : 0;
  const otxValidatedBenign = otxValidations.some((v) =>
    /whitelist|akamai|cloudflare|google|rfc|false/i.test(`${v.source} ${v.name} ${v.message}`)
  );

  // Reconcile lone heuristic proxy flags on verified, clean Anycast public infrastructure (e.g., 8.8.8.8, 1.1.1.1)
  if (
    privacy.isProxy &&
    privacy.isAnycast &&
    !privacy.isTor &&
    !privacy.isVpn &&
    !privacy.vpnOperator &&
    !torDnsblHit &&
    !lowerShodanTags.includes('proxy') &&
    (greynoise.riot || greynoise.classification === 'benign' || otxValidatedBenign) &&
    (extraProviders.vtMalicious === null || extraProviders.vtMalicious === 0) &&
    (extraProviders.abuseConfidenceScore === null || extraProviders.abuseConfidenceScore < 15) &&
    !dnsblChecks.some((c) => c.status === 'listed') &&
    !localFeeds.feodoTracker.listed &&
    !localFeeds.cinsArmy.listed &&
    otxMalwareCount === 0
  ) {
    privacy.isProxy = false;
    privacy.isAnonymous = privacy.isVpn || privacy.isProxy || privacy.isTor || privacy.isRelay;
  }

  // 7. Community feeds (CINS Army + Feodo Tracker) — ignore feeds that failed to load
  const communityFeeds: CommunityFeedHit[] = [
    ...(localFeeds.feodoTracker.feedLoaded
      ? [
          {
            feed: 'Abuse.ch Feodo Tracker (Botnet C2)',
            listed: localFeeds.feodoTracker.listed,
            detail: localFeeds.feodoTracker.listed
              ? `${localFeeds.feodoTracker.malware ?? 'Botnet C2'} (${localFeeds.feodoTracker.status ?? 'active'})`
              : 'Not listed in active C2 feed',
          },
        ]
      : []),
    ...(localFeeds.cinsArmy.feedLoaded
      ? [
          {
            feed: 'CINS Army Active Malicious IPs',
            listed: localFeeds.cinsArmy.listed,
            detail: localFeeds.cinsArmy.listed
              ? 'Listed in CINS active hostile scanner/attacker blocklist'
              : 'Not listed in CINS blocklist',
          },
        ]
      : []),
  ];

  // 8. Assemble Complete 11-Provider Intelligence Matrix (exact order requested)
  const greynoiseProvider: ProviderEngineResult = {
    id: 'greynoise',
    name: 'GreyNoise',
    website: 'https://www.greynoise.io/',
    lookupUrl: `https://viz.greynoise.io/ip/${encodedIp}`,
    status: gnAvailable ? 'live' : 'unavailable',
    verdict: !gnAvailable
      ? 'unobserved'
      : greynoise.classification === 'malicious'
      ? 'malicious'
      : greynoise.riot || greynoise.classification === 'benign'
      ? 'benign'
      : greynoise.noise
      ? 'suspicious'
      : 'clean',
    score: gnAvailable
      ? greynoise.classification === 'malicious'
        ? 'Malicious'
        : greynoise.riot
        ? 'RIOT Benign'
        : greynoise.noise
        ? 'Scanner Noise'
        : 'Not Observed'
      : null,
    summary:
      !gnAvailable
        ? greynoise.message
        : greynoise.message && greynoise.message.toLowerCase() !== 'success'
        ? greynoise.message
        : greynoise.classification === 'malicious'
        ? `Observed malicious internet activity${greynoise.name ? ` (${greynoise.name})` : ''}.`
        : greynoise.riot
        ? `Verified benign business service${greynoise.name ? ` (${greynoise.name})` : ''}.`
        : greynoise.noise
        ? `Observed mass internet scanning${greynoise.name ? ` (${greynoise.name})` : ''}.`
        : 'IP not observed scanning the internet.',
    highlights: [
      ...(greynoise.name ? [greynoise.name] : []),
      ...(greynoise.noise ? ['Mass Internet Scanner'] : []),
      ...(greynoise.riot ? ['Verified Common Service'] : []),
    ],
    secretName: greynoiseKey ? undefined : 'GREYNOISE_API_KEY',
  };

  const shodanProvider: ProviderEngineResult = {
    id: 'shodan',
    name: 'Shodan',
    website: 'https://www.shodan.io/',
    lookupUrl: `https://www.shodan.io/host/${encodedIp}`,
    status: shodanIdbRes.ok || shodanIdbRes.status === 404 || shodanFullRes.ok ? 'live' : 'unavailable',
    verdict: lowerShodanTags.some((t) => ['compromised', 'malware', 'c2'].includes(t))
      ? 'malicious'
      : vulnerabilities.length >= 5 || openPorts.some((p) => p.exposure === 'high')
      ? 'suspicious'
      : openPorts.length > 0
      ? 'benign'
      : 'unobserved',
    score: `${openPorts.length} ports · ${vulnerabilities.length} CVEs`,
    summary:
      openPorts.length > 0
        ? `Open: ${openPorts.slice(0, 6).map((p) => p.port).join(', ')}${openPorts.length > 6 ? '…' : ''}`
        : 'No open ports indexed in Shodan InternetDB',
    highlights: [
      ...shodanTags.slice(0, 4),
      ...(cpes.length > 0 ? [`${cpes.length} CPE fingerprints`] : []),
    ],
  };

  const otxProvider: ProviderEngineResult = {
    id: 'otx',
    name: 'AlienVault OTX',
    website: 'https://otx.alienvault.com/',
    lookupUrl: `https://otx.alienvault.com/indicator/ip/${encodedIp}`,
    status: otxRes.ok ? 'live' : 'unavailable',
    verdict: !otxRes.ok
      ? 'unobserved'
      : otxMalwareCount > 0 || (otxPulseCount >= 5 && !otxValidatedBenign)
      ? 'malicious'
      : otxPulseCount > 0 && !otxValidatedBenign
      ? 'suspicious'
      : otxValidatedBenign
      ? 'benign'
      : 'clean',
    score: !otxRes.ok ? 'Unavailable' : `${otxPulseCount} pulses`,
    summary: !otxRes.ok
      ? 'AlienVault OTX API unavailable or rate-limited; open portal directly.'
      : otxPulseCount > 0
      ? `Referenced in ${otxPulseCount} threat pulse${otxPulseCount === 1 ? '' : 's'}${otxMalwareCount > 0 ? ` · ${otxMalwareCount} malware samples` : ''}`
      : '0 threat pulses found in AlienVault OTX',
    highlights: [
      ...(otxValidatedBenign ? ['Allowlisted / Validated'] : []),
      ...(otxPulses[0]?.name ? [`Latest: ${otxPulses[0].name}`] : []),
    ],
  };

  const allProviders: ProviderEngineResult[] = [
    extraProviders.providers.abuseipdb,
    extraProviders.providers.virustotal,
    greynoiseProvider,
    extraProviders.providers.talos,
    extraProviders.providers.criminalip,
    shodanProvider,
    otxProvider,
    extraProviders.providers.ipqs,
    extraProviders.providers.pulsedive,
    extraProviders.providers.censys,
  ];
  const providers: ProviderEngineResult[] = allProviders;

  // 9. Multi-Engine Composite Reputation Risk Score (0-100)
  // Core reputation engines: VirusTotal, AbuseIPDB, GreyNoise, AlienVault OTX
  const dnsblListed = dnsblChecks.filter((c) => c.status === 'listed');
  const highExposurePorts = openPorts.filter((p) => p.exposure === 'high');
  const pcRiskScore = typeof pcRaw?.risk === 'number' ? pcRaw.risk : null;
  const pcDevices = (pcRaw?.devices as Record<string, unknown> | undefined) ?? {};

  const coreEngineScores: Array<{ score: number; label: string }> = [];

  // VirusTotal
  if (extraProviders.vtMalicious !== null) {
    const mal = extraProviders.vtMalicious;
    const susp = extraProviders.vtSuspicious ?? 0;
    let vtScore = 0;
    if (mal > 0) {
      if (mal <= 2) {
        vtScore = 25 + mal * 15 + Math.min(10, susp * 3);
      } else if (mal <= 5) {
        vtScore = 55 + (mal - 2) * 10 + Math.min(10, susp * 2);
      } else {
        vtScore = Math.min(100, 85 + (mal - 5) * 3 + Math.min(5, susp));
      }
    } else if (susp > 0) {
      vtScore = Math.min(45, susp * 15);
    }
    coreEngineScores.push({ score: Math.min(100, vtScore), label: 'VirusTotal' });
  }

  // AbuseIPDB
  if (extraProviders.abuseConfidenceScore !== null) {
    coreEngineScores.push({
      score: Math.max(0, Math.min(100, Math.round(extraProviders.abuseConfidenceScore))),
      label: 'AbuseIPDB',
    });
  }

  // GreyNoise
  if (gnAvailable) {
    const gnScore =
      greynoise.classification === 'malicious'
        ? 90
        : greynoise.riot || greynoise.classification === 'benign'
        ? 0
        : greynoise.noise
        ? 45
        : 0;
    coreEngineScores.push({ score: gnScore, label: 'GreyNoise' });
  }

  // AlienVault OTX
  if (otxRes.ok) {
    let otxScore = 0;
    if (otxMalwareCount > 0) {
      otxScore = Math.min(100, 70 + otxMalwareCount * 10);
    } else if (otxPulseCount > 0 && !otxValidatedBenign) {
      otxScore = Math.min(90, 10 + otxPulseCount * 10);
    }
    coreEngineScores.push({ score: otxScore, label: 'AlienVault OTX' });
  }

  let compositeRisk: number | null = null;
  let compositeSource: string | null = null;

  if (coreEngineScores.length > 0) {
    const maxScore = Math.max(...coreEngineScores.map((c) => c.score));
    const avgScore =
      coreEngineScores.reduce((sum, c) => sum + c.score, 0) / coreEngineScores.length;
    let blended = Math.round(maxScore * 0.6 + avgScore * 0.4);

    if (localFeeds.feodoTracker.listed || localFeeds.cinsArmy.listed) {
      blended = Math.max(blended, 90);
    } else if (dnsblListed.length >= 2) {
      blended = Math.max(blended, 75);
    }

    compositeRisk = Math.max(0, Math.min(100, blended));
    compositeSource = coreEngineScores.map((c) => c.label).join(' · ');
  } else {
    const fallbackCandidates: Array<{ score: number; label: string }> = [];
    if (localFeeds.feodoTracker.listed || localFeeds.cinsArmy.listed) {
      fallbackCandidates.push({ score: 92, label: 'Threat Feeds' });
    }
    if (dnsblListed.length > 0) {
      fallbackCandidates.push({
        score: Math.min(95, 45 + dnsblListed.length * 20),
        label: 'DNSBL',
      });
    }
    if (pcRiskScore !== null) {
      fallbackCandidates.push({ score: pcRiskScore, label: 'proxycheck.io' });
    }
    if (fallbackCandidates.length > 0) {
      const top = fallbackCandidates.reduce((a, b) => (b.score > a.score ? b : a));
      compositeRisk = top.score;
      compositeSource = Array.from(new Set(fallbackCandidates.map((c) => c.label))).join(' · ');
    }
  }

  const isCompromised =
    pcTypeLower.includes('compromised') ||
    lowerShodanTags.includes('compromised') ||
    localFeeds.feodoTracker.listed;
  const isAbuser =
    dnsblListed.length > 0 ||
    localFeeds.cinsArmy.listed ||
    localFeeds.feodoTracker.listed ||
    greynoise.classification === 'malicious' ||
    (extraProviders.abuseConfidenceScore !== null && extraProviders.abuseConfidenceScore >= 25) ||
    (extraProviders.vtMalicious !== null && extraProviders.vtMalicious >= 3) ||
    isCompromised;

  const riskLevel: ReputationSummary['riskLevel'] =
    compositeRisk === null
      ? isAbuser
        ? 'high'
        : 'unknown'
      : compositeRisk >= 80
      ? 'critical'
      : compositeRisk >= 60
      ? 'high'
      : compositeRisk >= 30
      ? 'moderate'
      : 'low';

  const reputation: ReputationSummary = {
    riskScore: compositeRisk,
    riskSource: compositeSource,
    riskLevel,
    isAbuser,
    isScanner: greynoise.noise || extraProviders.isScanner,
    isCompromised,
    subnetDevices: typeof pcDevices.subnet === 'number' ? pcDevices.subnet : null,
  };

  const verdict = buildVerdict({
    privacy,
    reputation,
    greynoise,
    pulsediveRisk: extraProviders.pulsediveRisk,
    dnsblListed,
    communityHits: communityFeeds,
    otxPulseCount,
    otxMalwareCount,
    otxValidatedBenign,
    shodanTags,
    vulnCount: vulnerabilities.length,
    highExposurePorts,
    vtMalicious: extraProviders.vtMalicious,
    abuseScore: extraProviders.abuseConfidenceScore,
  });

  const workingDnsblChecks = dnsblChecks.filter((c) => c.status !== 'unavailable');

  const sources: SourceStatus[] = [
    { name: 'IPinfo', ok: ii !== null, note: ii ? `${ii.city ?? ii.country ?? 'Geo'}${ii.anycast ? ' · Anycast' : ''}` : 'Unavailable' },
    { name: 'proxycheck.io', ok: pcRaw !== null, note: pcRaw !== null ? `Risk ${pcRiskScore ?? 0}/100 · ${pcType ?? 'Checked'}` : 'Unavailable' },
    { name: 'Pulsedive', ok: extraProviders.pulsedive.available, note: extraProviders.pulsediveRisk ? `Risk: ${extraProviders.pulsediveRisk}` : extraProviders.pulsedive.available ? 'Checked' : 'Rate limited / Unavailable' },
    { name: 'Shodan', ok: shodanIdbRes.ok || shodanIdbRes.status === 404 || shodanFullRes.ok, note: shodanIdbRes.ok || shodanIdbRes.status === 404 || shodanFullRes.ok ? `${openPorts.length} ports · ${vulnerabilities.length} CVEs` : 'Unavailable' },
    { name: 'AlienVault OTX', ok: otxRes.ok, note: otxRes.ok ? `${otxPulseCount} pulses` : 'Unavailable' },
    { name: 'GreyNoise', ok: gnAvailable, note: gnAvailable ? (greynoise.noise ? 'Scanner' : greynoise.riot ? 'RIOT' : 'Not observed') : 'Rate limited' },
    { name: 'RIPEstat & RDAP', ok: ripeNetRes.ok || rdapRes.ok, note: ripeNetRes.ok || rdapRes.ok ? (ripePrefix ?? rdapInfo.handle ?? 'Registry') : 'Unavailable' },
    {
      name: 'Whois.com',
      ok: whoisComIpRes.ok || whoisComDomainRes !== null,
      note: whoisComDomainRes
        ? `${whoisComDomainRes.domain} · ${whoisComDomainRes.registrar ?? 'Domain WHOIS'}`
        : whoisComIpRes.ok
        ? whoisComIpRes.rir ?? whoisComIpRes.maintainer ?? 'WHOIS Registry'
        : 'Unavailable',
    },
  ];

  const report: IpIntelligenceReport = {
    ip,
    ipVersion,
    queriedInput: rawInput.trim(),
    resolvedFromHostname,
    isPrivateOrReserved: false,
    reservedRange: null,
    reservedReason: null,
    queriedAt: new Date().toISOString(),
    cached: false,
    verdict,
    privacy,
    reputation,
    geolocation,
    network,
    openPorts,
    cpes,
    vulnerabilities,
    threatReports: {
      providers,
      pulsedive: extraProviders.pulsedive,
      communityFeeds,
      greynoise,
      dnsbl: {
        checked: workingDnsblChecks.length,
        listedCount: dnsblListed.length,
        checks: workingDnsblChecks,
      },
      otx: {
        available: otxRes.ok,
        pulseCount: otxPulseCount,
        malwareCount: otxMalwareCount,
        reputation: typeof otxData?.reputation === 'number' ? otxData.reputation : null,
        validations: otxValidations,
        pulses: otxPulses,
        otxUrl: `https://otx.alienvault.com/indicator/ip/${encodedIp}`,
      },
    },
    sources,
  };

  if (reportCache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = reportCache.keys().next().value;
    if (oldestKey) reportCache.delete(oldestKey);
  }
  reportCache.set(cacheKey, { report, expiresAt: Date.now() + getTeamCacheTtlMs() });

  const jsonFetchCount = (res: unknown, executedCondition = true) =>
    executedCondition &&
    !(res as { skippedByCooldown?: boolean } | null | undefined)?.skippedByCooldown
      ? 1
      : 0;

  const actualUpstreamCalls =
    jsonFetchCount(ipinfoRes) +
    jsonFetchCount(proxycheckRes) +
    jsonFetchCount(ipApiComRes) +
    jsonFetchCount(ipwhoisRes) +
    jsonFetchCount(shodanIdbRes, ipVersion === 4) +
    jsonFetchCount(shodanFullRes, Boolean(shodanKey) && ipVersion === 4) +
    jsonFetchCount(greynoiseRes, ipVersion === 4) +
    jsonFetchCount(otxRes) +
    jsonFetchCount(otxMalwareRes) +
    jsonFetchCount(ripeNetRes) +
    jsonFetchCount(ripeAbuseRes) +
    jsonFetchCount(rdapRes) +
    1 + // whoisComIp
    (resolvedFromHostname ? 1 : 0) + // whoisComDomain
    (ipVersion === 4 ? 1 : 0) + // dnsbl sweep tracked as 1 aggregated call
    localFeeds.feedsFetchedCount +
    extraProviders.outboundCalls;

  recordLookupEvent({
    ip,
    cached: false,
    upstreamCalls: actualUpstreamCalls,
    durationMs: Date.now() - lookupStartedAt,
  });

  return attachAdminSocEnrichment(report, authContext);
}

export async function lookupIpIntelligenceBatch(
  rawTargets: string[],
  bypassCache = false,
  concurrency = 4,
  authContext?: LookupAuthContext
): Promise<BatchLookupResponse> {
  const startedAt = Date.now();
  const seen = new Set<string>();
  const targets: string[] = [];

  for (const raw of rawTargets) {
    const cleaned = raw.trim();
    if (!cleaned) continue;
    const key = cleaned.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    targets.push(cleaned);
  }

  const results: BatchLookupItemResult[] = new Array(targets.length);
  const workerCount = Math.max(1, Math.min(concurrency, targets.length || 1));
  let cursor = 0;

  const runWorker = async () => {
    while (true) {
      const idx = cursor;
      cursor += 1;
      if (idx >= targets.length) break;
      const target = targets[idx];
      try {
        const report = await lookupIpIntelligence(target, bypassCache, authContext);
        results[idx] = { input: target, ok: true, report };
      } catch (err) {
        const message =
          err instanceof Error ? err.message : 'Unable to complete IP intelligence lookup.';
        results[idx] = { input: target, ok: false, error: message };
      }
    }
  };

  await Promise.all(Array.from({ length: workerCount }, () => runWorker()));

  let succeeded = 0;
  let failed = 0;
  for (const item of results) {
    if (item.ok) succeeded += 1;
    else failed += 1;
  }

  return {
    total: results.length,
    succeeded,
    failed,
    durationMs: Date.now() - startedAt,
    results,
  };
}

