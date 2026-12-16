import type {
  BatchLookupItemResult,
  BatchLookupResponse,
  DnsblCheck,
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
  VulnerabilityEntry,
} from '../types/threatIntel';
import {
  recordClientLookupEvent,
  recordClientProviderCall,
} from './clientUsageTracker';

const FETCH_TIMEOUT_MS = 7000;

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
  80: { protocol: 'TCP', service: 'HTTP', category: 'Web', exposure: 'standard', note: 'Unencrypted web service' },
  123: { protocol: 'UDP', service: 'NTP', category: 'Infrastructure', exposure: 'standard', note: 'Network time sync; check monlist amplification hardening' },
  443: { protocol: 'TCP', service: 'HTTPS', category: 'Web', exposure: 'standard', note: 'TLS-encrypted web service' },
  445: { protocol: 'TCP', service: 'SMB', category: 'File Sharing', exposure: 'high', note: 'Server Message Block; primary vector for ransomware & worm propagation' },
  500: { protocol: 'UDP', service: 'IKE / IPsec', category: 'VPN', exposure: 'standard', note: 'IPsec VPN key exchange endpoint' },
  1194: { protocol: 'UDP', service: 'OpenVPN', category: 'VPN', exposure: 'standard', note: 'OpenVPN remote access endpoint' },
  3306: { protocol: 'TCP', service: 'MySQL', category: 'Database', exposure: 'high', note: 'MySQL / MariaDB database exposed to public internet' },
  3389: { protocol: 'TCP', service: 'RDP', category: 'Remote Access', exposure: 'high', note: 'Windows Remote Desktop; high-value target for brute-force & exploits' },
  5432: { protocol: 'TCP', service: 'PostgreSQL', category: 'Database', exposure: 'high', note: 'PostgreSQL database exposed externally' },
  5900: { protocol: 'TCP', service: 'VNC', category: 'Remote Access', exposure: 'high', note: 'Virtual Network Computing remote desktop service' },
  6379: { protocol: 'TCP', service: 'Redis', category: 'Database', exposure: 'high', note: 'In-memory datastore; critical risk if unauthenticated' },
  8080: { protocol: 'TCP', service: 'HTTP-Proxy', category: 'Web', exposure: 'standard', note: 'Alternate HTTP web server or proxy' },
  8443: { protocol: 'TCP', service: 'HTTPS-Alt', category: 'Web', exposure: 'standard', note: 'Alternate HTTPS web or admin console' },
  9001: { protocol: 'TCP', service: 'Tor ORPort', category: 'Anonymizer', exposure: 'elevated', note: 'Common Tor relay onion routing port or Supervisord' },
  9929: { protocol: 'TCP', service: 'Nping-Echo', category: 'Diagnostic', exposure: 'standard', note: 'Nmap Nping echo diagnostic service' },
  27017: { protocol: 'TCP', service: 'MongoDB', category: 'Database', exposure: 'high', note: 'MongoDB datastore directly exposed to internet' },
  31337: { protocol: 'TCP', service: 'Elite / Custom', category: 'Diagnostic', exposure: 'elevated', note: 'Non-standard high port' },
  51820: { protocol: 'UDP', service: 'WireGuard', category: 'VPN', exposure: 'standard', note: 'WireGuard VPN tunnel endpoint' },
};

const DNSBL_ZONES: Array<{ zone: string; provider: string; category: string }> = [
  { zone: 'bl.spamcop.net', provider: 'SpamCop', category: 'Spam & Abuse Reports' },
  { zone: 'b.barracudacentral.org', provider: 'Barracuda Central', category: 'Reputation Blocklist' },
  { zone: 'dnsbl.dronebl.org', provider: 'DroneBL', category: 'Botnet & Compromised Hosts' },
  { zone: 'cbl.abuseat.org', provider: 'Abuseat CBL', category: 'Malware & Open Proxies' },
  { zone: 'tor.dan.me.uk', provider: 'Tor Exit List', category: 'Tor Anonymizer Node' },
  { zone: 'psbl.surriel.com', provider: 'PSBL', category: 'Passive Spam Blocklist' },
];

const IPV4_REGEX = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6_REGEX = /^(([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))$/;
const HOSTNAME_REGEX =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

function detectIpVersion(value: string): 0 | 4 | 6 {
  if (IPV4_REGEX.test(value)) return 4;
  if (IPV6_REGEX.test(value)) return 6;
  return 0;
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

function inIpv4Cidr(ip: string, cidrBase: string, prefixLen: number): boolean {
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(cidrBase) & mask);
}

function classifyReservedIpClient(ip: string): {
  isReserved: boolean;
  range: string | null;
  reason: string | null;
} {
  const ver = detectIpVersion(ip);
  if (ver === 4) {
    const ranges: Array<[string, number, string]> = [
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
    for (const [base, bits, reason] of ranges) {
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
      if (IPV4_REGEX.test(mapped)) {
        return classifyReservedIpClient(mapped);
      }
      return { isReserved: true, range: '::ffff:0:0/96', reason: 'RFC 4291 — IPv4-mapped IPv6 address' };
    }
    return { isReserved: false, range: null, reason: null };
  }

  return { isReserved: true, range: null, reason: 'Invalid IP syntax' };
}

async function fetchJsonSafe<T>(
  url: string,
  providerId?: string
): Promise<{ ok: boolean; status: number; data: T | null }> {
  const startedAt = performance.now();
  try {
    const res = await fetch(url, {
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      headers: { Accept: 'application/json' },
    });
    const text = await res.text();
    let data: T | null = null;
    try {
      data = JSON.parse(text) as T;
    } catch {
      data = null;
    }
    if (providerId) {
      recordClientProviderCall({
        providerId,
        ok: res.ok || res.status === 404,
        status: res.status,
        latencyMs: Math.round(performance.now() - startedAt),
      });
    }
    return { ok: res.ok, status: res.status, data };
  } catch {
    if (providerId) {
      recordClientProviderCall({
        providerId,
        ok: false,
        status: 0,
        latencyMs: Math.round(performance.now() - startedAt),
      });
    }
    return { ok: false, status: 0, data: null };
  }
}

async function resolveHostnameDoh(hostname: string): Promise<{ ip: string; ipVersion: 4 | 6 }> {
  const aRes = await fetchJsonSafe<{ Answer?: Array<{ type: number; data: string }> }>(
    `https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=A`,
    'doh_dns'
  );
  const aRecords = (aRes.data?.Answer ?? []).filter(
    (ans) => ans.type === 1 && IPV4_REGEX.test(ans.data)
  );
  if (aRecords.length > 0) {
    const reservedA = aRecords.find((ans) => classifyReservedIpClient(ans.data).isReserved);
    return { ip: (reservedA ?? aRecords[0]).data, ipVersion: 4 };
  }

  const aaaaRes = await fetchJsonSafe<{ Answer?: Array<{ type: number; data: string }> }>(
    `https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=AAAA`,
    'doh_dns'
  );
  const aaaaRecords = (aaaaRes.data?.Answer ?? []).filter(
    (ans) => ans.type === 28 && IPV6_REGEX.test(ans.data)
  );
  if (aaaaRecords.length > 0) {
    const reservedAaaa = aaaaRecords.find((ans) => classifyReservedIpClient(ans.data).isReserved);
    return { ip: (reservedAaaa ?? aaaaRecords[0]).data, ipVersion: 6 };
  }

  throw new Error(`Could not resolve hostname "${hostname}" to an IP address.`);
}

async function queryPtrDoh(ip: string, ipVersion: 4 | 6): Promise<string[]> {
  if (ipVersion !== 4) return [];
  const reversed = ip.split('.').reverse().join('.');
  const res = await fetchJsonSafe<{ Answer?: Array<{ type: number; data: string }> }>(
    `https://dns.google/resolve?name=${encodeURIComponent(`${reversed}.in-addr.arpa`)}&type=PTR`,
    'doh_dns'
  );
  if (!res.ok || !Array.isArray(res.data?.Answer)) return [];
  return res.data.Answer.filter((a) => a.type === 12 && typeof a.data === 'string').map((a) =>
    a.data.replace(/\.$/, '')
  );
}

async function queryDnsblDoh(ip: string, ipVersion: 4 | 6): Promise<DnsblCheck[]> {
  if (ipVersion !== 4) {
    return DNSBL_ZONES.map((z) => ({ ...z, status: 'unavailable', responseCodes: [] }));
  }

  const startedAt = performance.now();
  const reversed = ip.split('.').reverse().join('.');
  const results = await Promise.all(
    DNSBL_ZONES.map(async (item): Promise<DnsblCheck> => {
      const res = await fetchJsonSafe<{
        Status?: number;
        Answer?: Array<{ type: number; data: string }>;
      }>(
        `https://dns.google/resolve?name=${encodeURIComponent(`${reversed}.${item.zone}`)}&type=A`
      );

      if (!res.ok || !res.data) {
        return { ...item, status: 'unavailable', responseCodes: [] };
      }

      if (res.data.Status === 3 || !res.data.Answer || res.data.Answer.length === 0) {
        return { ...item, status: 'clean', responseCodes: [] };
      }

      const ips = res.data.Answer.filter((a) => a.type === 1 && typeof a.data === 'string').map(
        (a) => a.data
      );
      const validListings = ips.filter(
        (code) => code.startsWith('127.') && !code.startsWith('127.255.255.')
      );

      if (validListings.length === 0) {
        return { ...item, status: 'unavailable', responseCodes: [] };
      }
      return { ...item, status: 'listed', responseCodes: validListings };
    })
  );

  const workingCount = results.filter((r) => r.status !== 'unavailable').length;
  recordClientProviderCall({
    providerId: 'dnsbl',
    ok: workingCount > 0,
    status: workingCount > 0 ? 200 : 0,
    latencyMs: Math.round(performance.now() - startedAt),
  });

  return results;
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
    note: 'Custom or non-standard listening service observed by Shodan',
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
      (l) => l.rel === 'self' && typeof l.href === 'string' && l.href.startsWith('https://')
    );
    if (selfLink && typeof selfLink.href === 'string') {
      rdapUrl = selfLink.href;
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

/**
 * Always detect the visitor's REAL public IP directly from the browser
 * (never returns a backend datacenter / Cloud Run IP).
 */
export async function lookupMyIpClient(): Promise<string> {
  const probe = async (url: string, providerId: string): Promise<string> => {
    const startedAt = performance.now();
    try {
      const res = await fetch(url, {
        signal: AbortSignal.timeout(3500),
        headers: { Accept: 'application/json' },
      });
      const latencyMs = Math.round(performance.now() - startedAt);
      if (!res.ok) {
        recordClientProviderCall({
          providerId,
          ok: false,
          status: res.status,
          latencyMs,
        });
        throw new Error(`HTTP ${res.status}`);
      }
      const data = (await res.json()) as { ip?: string };
      if (!data?.ip || detectIpVersion(data.ip) === 0) {
        throw new Error('Invalid IP payload');
      }
      recordClientProviderCall({
        providerId,
        ok: true,
        status: res.status,
        latencyMs,
      });
      return data.ip;
    } catch (err) {
      if (!(err instanceof Error && err.message.startsWith('HTTP '))) {
        recordClientProviderCall({
          providerId,
          ok: false,
          status: 0,
          latencyMs: Math.round(performance.now() - startedAt),
        });
      }
      throw err;
    }
  };

  try {
    return await Promise.any([
      probe('https://api.ipify.org?format=json', 'ipify'),
      probe('https://ipinfo.io/json', 'ipinfo'),
      probe('https://ipwho.is/', 'ipwhois'),
    ]);
  } catch {
    throw new Error('Could not determine your public IP address.');
  }
}

export async function lookupIpIntelligenceClient(rawInput: string): Promise<IpIntelligenceReport> {
  const lookupStartedAt = performance.now();
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > 512 || /[\u0000-\u001F\u007F\s@?#]/.test(trimmed)) {
    throw new Error('Enter a valid IPv4 address, IPv6 address, or domain hostname.');
  }

  let cleaned = trimmed;
  if (/^https?:\/\//i.test(cleaned)) {
    try {
      const parsed = new URL(cleaned);
      if (parsed.username || parsed.password || parsed.port) {
        throw new Error('Provide an IP address or hostname without credentials or port.');
      }
      cleaned = parsed.hostname;
    } catch (err) {
      if (err instanceof Error && /without credentials/i.test(err.message)) {
        throw err;
      }
      throw new Error('Enter a valid IPv4 address, IPv6 address, or domain hostname.');
    }
  } else {
    cleaned = cleaned.split('/')[0].trim();
  }

  if (!cleaned || cleaned.length > 253 || cleaned.includes('%')) {
    throw new Error('Enter a valid IPv4 address, IPv6 address, or domain hostname.');
  }

  const unwrapped =
    cleaned.startsWith('[') && cleaned.endsWith(']') ? cleaned.slice(1, -1) : cleaned;

  let ip = unwrapped;
  let ipVersion: 4 | 6;
  let resolvedFromHostname: string | null = null;

  const detected = detectIpVersion(unwrapped);
  if (detected === 4 || detected === 6) {
    ipVersion = detected;
  } else if (unwrapped.toLowerCase() === 'localhost') {
    ip = '127.0.0.1';
    ipVersion = 4;
    resolvedFromHostname = 'localhost';
  } else if (HOSTNAME_REGEX.test(unwrapped)) {
    const resolved = await resolveHostnameDoh(unwrapped);
    ip = resolved.ip;
    ipVersion = resolved.ipVersion;
    resolvedFromHostname = unwrapped;
  } else {
    throw new Error(
      'Invalid format. Provide a valid IPv4 (e.g. 193.32.126.66), IPv6, or public domain name.'
    );
  }

  const reserved = classifyReservedIpClient(ip);
  if (reserved.isReserved) {
    return {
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
  }

  const encodedIp = encodeURIComponent(ip);
  const otxSection = ipVersion === 6 ? 'IPv6' : 'IPv4';

  const [
    ipinfoRes,
    ipapiIsRes,
    ipwhoisRes,
    shodanRes,
    otxRes,
    ripeNetRes,
    ripeAbuseRes,
    rdapRes,
    ptrRecords,
    dnsblChecks,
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
    }>(`https://ipinfo.io/${encodedIp}/json`, 'ipinfo'),
    fetchJsonSafe<{
      ip?: string;
      hostname?: string;
      company?: string;
      asn?: string;
      city?: string;
      region?: string;
      country?: string;
      lat?: number;
      lon?: number;
      timezone?: string;
    }>(`https://api.ipapi.is/?q=${encodedIp}`, 'ipapi_is'),
    fetchJsonSafe<Record<string, unknown>>(`https://ipwho.is/${encodedIp}`, 'ipwhois'),
    ipVersion === 4
      ? fetchJsonSafe<{
          ports?: number[];
          cpes?: string[];
          hostnames?: string[];
          tags?: string[];
          vulns?: string[];
        }>(`https://internetdb.shodan.io/${encodedIp}`, 'shodan_idb')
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
    }>(`https://otx.alienvault.com/api/v1/indicators/${otxSection}/${encodedIp}/general`, 'otx'),
    fetchJsonSafe<{ data?: { asns?: string[]; prefix?: string } }>(
      `https://stat.ripe.net/data/network-info/data.json?resource=${encodedIp}`,
      'ripestat'
    ),
    fetchJsonSafe<{ data?: { abuse_contacts?: string[] } }>(
      `https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${encodedIp}`,
      'ripestat'
    ),
    fetchJsonSafe<Record<string, unknown>>(
      `https://rdap.arin.net/registry/ip/${encodedIp}`,
      'rdap'
    ),
    queryPtrDoh(ip, ipVersion),
    queryDnsblDoh(ip, ipVersion),
  ]);

  const ii = ipinfoRes.ok && ipinfoRes.data?.ip ? ipinfoRes.data : null;
  const iaIs = ipapiIsRes.ok && ipapiIsRes.data?.ip ? ipapiIsRes.data : null;
  const iw = ipwhoisRes.ok && ipwhoisRes.data?.success !== false ? ipwhoisRes.data : null;
  const iwConn = (iw?.connection as Record<string, unknown> | undefined) ?? {};
  const iwTz = (iw?.timezone as Record<string, unknown> | undefined) ?? {};
  const iiCoords = parseLocCoords(ii?.loc);

  const geolocation: GeolocationInfo = {
    continent: typeof iw?.continent === 'string' ? iw.continent : null,
    continentCode: typeof iw?.continent_code === 'string' ? iw.continent_code : null,
    country:
      iaIs?.country ??
      (typeof iw?.country === 'string' ? iw.country : null) ??
      ii?.country ??
      null,
    countryCode: ii?.country ?? (typeof iw?.country_code === 'string' ? iw.country_code : null),
    region: ii?.region ?? iaIs?.region ?? (typeof iw?.region === 'string' ? iw.region : null),
    regionCode: typeof iw?.region_code === 'string' ? iw.region_code : null,
    city: ii?.city ?? iaIs?.city ?? (typeof iw?.city === 'string' ? iw.city : null),
    postal: ii?.postal ?? (typeof iw?.postal === 'string' && iw.postal ? iw.postal : null),
    latitude:
      iiCoords.lat ??
      (typeof iaIs?.lat === 'number' ? iaIs.lat : null) ??
      (typeof iw?.latitude === 'number' ? iw.latitude : null),
    longitude:
      iiCoords.lon ??
      (typeof iaIs?.lon === 'number' ? iaIs.lon : null) ??
      (typeof iw?.longitude === 'number' ? iw.longitude : null),
    isEu: typeof iw?.is_eu === 'boolean' ? iw.is_eu : null,
    callingCode: typeof iw?.calling_code === 'string' ? iw.calling_code : null,
    currencyCode: null,
    currencyName: null,
    timezoneId:
      ii?.timezone ??
      iaIs?.timezone ??
      (typeof iwTz?.id === 'string' ? iwTz.id : null),
    timezoneAbbr: typeof iwTz?.abbr === 'string' ? iwTz.abbr : null,
    timezoneUtcOffset: typeof iwTz?.utc === 'string' ? iwTz.utc : null,
  };

  const shodanData = shodanRes.ok ? shodanRes.data : null;
  const openPorts: OpenPortEntry[] = Array.isArray(shodanData?.ports)
    ? [...shodanData.ports].sort((a, b) => a - b).map(mapPort)
    : [];
  const cpes: ParsedCpe[] = Array.isArray(shodanData?.cpes)
    ? shodanData.cpes.map(parseCpeString)
    : [];
  const vulnerabilities: VulnerabilityEntry[] = Array.isArray(shodanData?.vulns)
    ? mapVulnerabilities(shodanData.vulns)
    : [];
  const shodanHostnames = Array.isArray(shodanData?.hostnames) ? shodanData.hostnames : [];
  const shodanTags = Array.isArray(shodanData?.tags) ? shodanData.tags : [];

  const lowerTags = shodanTags.map((t) => t.toLowerCase());
  const torDnsblHit = dnsblChecks.some((c) => c.zone === 'tor.dan.me.uk' && c.status === 'listed');
  const isTor =
    torDnsblHit ||
    lowerTags.includes('tor') ||
    (ii?.hostname ?? '').toLowerCase().includes('tor-exit');
  const isVpn = lowerTags.includes('vpn');
  const isProxy = lowerTags.includes('proxy') || isTor || isVpn;
  const isHosting = lowerTags.includes('cloud');
  const isAnycast = Boolean(ii?.anycast);

  const privacy: PrivacyDetection = {
    isAnonymous: isVpn || isProxy || isTor,
    isVpn,
    isProxy,
    isTor,
    isRelay: false,
    isHosting,
    isMobile: false,
    isAnycast,
    usageType: isTor ? 'Tor Exit Node' : isVpn ? 'VPN' : isHosting ? 'Hosting / Cloud' : null,
    serviceName: isTor ? 'Tor Network' : null,
    vpnOperator: null,
  };

  const rdapInfo = extractRdapDetails(rdapRes.ok ? rdapRes.data : null, ip);
  const ripeAsns = ripeNetRes.ok ? ripeNetRes.data?.data?.asns ?? [] : [];
  const ripePrefix = ripeNetRes.ok ? ripeNetRes.data?.data?.prefix ?? null : null;
  const ripeAbuse = ripeAbuseRes.ok ? ripeAbuseRes.data?.data?.abuse_contacts?.[0] ?? null : null;
  const iiOrg = parseIpinfoOrg(ii?.org);

  const network: NetworkInfo = {
    asn:
      iiOrg.asn ??
      (typeof iwConn.asn === 'number' && iwConn.asn > 0 ? `AS${iwConn.asn}` : null) ??
      (ripeAsns[0] ? `AS${ripeAsns[0]}` : null),
    asName: null,
    org:
      iaIs?.company ??
      iiOrg.orgName ??
      (typeof iwConn.org === 'string' ? iwConn.org : null) ??
      rdapInfo.org ??
      rdapInfo.name,
    isp: (typeof iwConn.isp === 'string' ? iwConn.isp : null) ?? iiOrg.orgName,
    domain: typeof iwConn.domain === 'string' && iwConn.domain ? iwConn.domain : null,
    announcedPrefix: ripePrefix ?? rdapInfo.cidrs[0] ?? null,
    abuseEmail: ripeAbuse ?? rdapInfo.abuseEmail,
    rir: rdapInfo.rir,
    whoisServer: rdapInfo.whoisServer,
    whoisComUrl: `https://www.whois.com/whois/${encodedIp}`,
    whoisDescr: [],
    whoisMaintainer: null,
    whoisTechContacts: [],
    whoisGeofeedUrl: null,
    whoisRawRecord: null,
    domainWhois: null,
    rdapHandle: rdapInfo.handle,
    rdapParentHandle: rdapInfo.parentHandle,
    rdapName: rdapInfo.name,
    rdapType: rdapInfo.type,
    rdapCountry: rdapInfo.country,
    rdapOrg: rdapInfo.org,
    rdapAddress: rdapInfo.address,
    rdapRegisteredAt: rdapInfo.registeredAt,
    rdapUpdatedAt: rdapInfo.updatedAt,
    rdapRemarks: rdapInfo.remarks,
    rdapUrl: rdapInfo.url,
    rdapRange: rdapInfo.range,
    rdapCidrs: rdapInfo.cidrs,
    rdapStatus: rdapInfo.status,
    ptrRecords: ptrRecords.length > 0 ? ptrRecords : ii?.hostname ? [ii.hostname] : [],
    hostnames: Array.from(
      new Set([...ptrRecords, ...(ii?.hostname ? [ii.hostname] : []), ...shodanHostnames])
    ),
    tags: shodanTags,
  };

  const greynoise: GreyNoiseReport = {
    available: false,
    noise: false,
    riot: false,
    classification: 'unknown',
    name: null,
    lastSeen: null,
    message: 'Open GreyNoise Visualizer directly for community scanner telemetry.',
    link: ipVersion === 4 ? `https://viz.greynoise.io/ip/${encodedIp}` : null,
  };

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
  const otxValidatedBenign = otxValidations.some((v) =>
    /whitelist|akamai|cloudflare|google|rfc|false/i.test(`${v.source} ${v.name} ${v.message}`)
  );

  const dnsblListed = dnsblChecks.filter((c) => c.status === 'listed');
  const highExposurePorts = openPorts.filter((p) => p.exposure === 'high');

  const clientOtxScore = otxRes.ok
    ? otxPulseCount > 0 && !otxValidatedBenign
      ? Math.min(90, 10 + otxPulseCount * 10)
      : 0
    : null;
  const clientDnsblScore =
    dnsblListed.length > 0 ? Math.min(95, 45 + dnsblListed.length * 20) : null;
  const clientScore =
    clientOtxScore !== null && clientDnsblScore !== null
      ? Math.max(clientOtxScore, clientDnsblScore)
      : clientOtxScore ?? clientDnsblScore;

  const reputation: ReputationSummary = {
    riskScore: clientScore,
    riskSource: otxRes.ok ? 'AlienVault OTX' : dnsblListed.length > 0 ? 'DNSBL' : null,
    riskLevel:
      clientScore === null
        ? 'unknown'
        : clientScore >= 80
        ? 'critical'
        : clientScore >= 60
        ? 'high'
        : clientScore >= 30
        ? 'moderate'
        : 'low',
    isAbuser: dnsblListed.length > 0,
    isScanner: false,
    isCompromised: lowerTags.includes('compromised'),
    subnetDevices: null,
  };

  const reasons: string[] = [];
  if (isTor) reasons.push('Identified as an active Tor anonymizer / exit node');
  if (dnsblListed.length > 0) {
    reasons.push(`Listed on ${dnsblListed.length} DNSBL blocklist(s): ${dnsblListed.map((d) => d.provider).join(', ')}`);
  }
  if (otxPulseCount > 0) {
    reasons.push(`Referenced in ${otxPulseCount} AlienVault OTX threat pulse(s)`);
  }
  if (vulnerabilities.length > 0) {
    reasons.push(`${vulnerabilities.length} associated CVE(s) mapped to observed service banners`);
  }

  const hasCleanTrustedProfile =
    otxValidatedBenign && dnsblListed.length === 0 && !reputation.isCompromised;

  const verdict: ThreatVerdict =
    dnsblListed.length >= 2 || lowerTags.includes('compromised')
      ? {
          level: 'high_risk',
          label: 'High Risk',
          summary: 'Multiple blocklist hits or compromised host signals detected.',
          reasons,
        }
      : isTor || isVpn
      ? {
          level: 'anonymizer',
          label: isTor ? 'Tor Exit Node' : 'VPN / Anonymizer',
          summary: 'IP belongs to anonymizing infrastructure.',
          reasons,
        }
      : hasCleanTrustedProfile || (isAnycast && dnsblListed.length === 0 && otxPulseCount === 0)
      ? {
          level: 'benign_service',
          label: 'Verified Infrastructure',
          summary: 'Associated with recognized public infrastructure.',
          reasons: reasons.length > 0 ? reasons : ['Clean reputation across queried feeds'],
        }
      : (otxPulseCount > 0 && !otxValidatedBenign) || highExposurePorts.length > 0 || vulnerabilities.length > 0
      ? {
          level: 'elevated',
          label: 'Elevated Exposure',
          summary: 'Threat intelligence pulses or exposed services detected.',
          reasons,
        }
      : {
          level: 'clean',
          label: 'Clean Reputation',
          summary: 'No blocklist hits or threat pulses detected.',
          reasons: reasons.length > 0 ? reasons : ['Clean across queried DNSBL zones and AlienVault OTX'],
        };

  const workingDnsblChecks = dnsblChecks.filter((c) => c.status !== 'unavailable');

  const sources: SourceStatus[] = [
    { name: 'IPinfo', ok: ii !== null, note: ii ? ii.city ?? ii.country ?? 'Geo' : 'Unavailable' },
    { name: 'ipapi.is', ok: iaIs !== null, note: iaIs ? iaIs.company ?? 'Geo & Org' : 'Unavailable' },
    {
      name: 'Shodan InternetDB',
      ok: shodanRes.ok || shodanRes.status === 404,
      note: shodanRes.ok || shodanRes.status === 404 ? `${openPorts.length} ports · ${vulnerabilities.length} CVEs` : 'Unavailable',
    },
    { name: 'AlienVault OTX', ok: otxRes.ok, note: otxRes.ok ? `${otxPulseCount} threat pulses` : 'Unavailable' },
    {
      name: 'DNSBL (DoH)',
      ok: workingDnsblChecks.length > 0,
      note: workingDnsblChecks.length > 0 ? `${dnsblListed.length}/${workingDnsblChecks.length} listed` : 'Unavailable',
    },
    {
      name: 'RIPEstat & RDAP',
      ok: ripeNetRes.ok || rdapRes.ok,
      note: ripeNetRes.ok || rdapRes.ok ? (ripePrefix ?? rdapInfo.handle ?? 'Registry') : 'Unavailable',
    },
  ];

  const liveProviders: ProviderEngineResult[] = [
    {
      id: 'shodan',
      name: 'Shodan',
      website: 'https://www.shodan.io/',
      lookupUrl: `https://www.shodan.io/host/${encodedIp}`,
      status: shodanRes.ok || shodanRes.status === 404 ? 'live' : 'unavailable',
      verdict: openPorts.length > 0 ? 'benign' : 'unobserved',
      score: `${openPorts.length} ports · ${vulnerabilities.length} CVEs`,
      summary:
        openPorts.length > 0
          ? `Open ports: ${openPorts.slice(0, 6).map((p) => p.port).join(', ')}`
          : 'No open ports indexed',
      highlights: shodanTags.slice(0, 4),
    },
    {
      id: 'otx',
      name: 'AlienVault OTX',
      website: 'https://otx.alienvault.com/',
      lookupUrl: `https://otx.alienvault.com/indicator/ip/${encodedIp}`,
      status: otxRes.ok ? 'live' : 'unavailable',
      verdict: otxPulseCount > 0 && !otxValidatedBenign ? 'suspicious' : 'clean',
      score: `${otxPulseCount} pulses`,
      summary: `${otxPulseCount} threat pulses found in OTX`,
      highlights: [],
    },
  ];

  const exactClientCalls =
    5 + // ipinfo, ipapi.is, ipwho.is, otx general, otx malware + ripestat + rdap (~7 actually, compute precisely below)
    2 + // ripestat net + abuse
    1 + // rdap
    (ipVersion === 4 ? 1 + workingDnsblChecks.length + 1 : 0); // shodan idb + dnsbl DoH queries + PTR DoH

  recordClientLookupEvent({
    ip,
    cached: false,
    upstreamCalls: exactClientCalls,
    durationMs: Math.round(performance.now() - lookupStartedAt),
  });

  return {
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
      providers: liveProviders,
      pulsedive: {
        available: false,
        risk: null,
        riskRecommended: null,
        lastSeen: null,
        threats: [],
        feeds: [],
        riskFactors: [],
        url: `https://pulsedive.com/indicator/?ioc=${encodeURIComponent(btoa(ip))}`,
      },
      communityFeeds: [],
      greynoise,
      dnsbl: {
        checked: workingDnsblChecks.length,
        listedCount: dnsblListed.length,
        checks: workingDnsblChecks,
      },
      otx: {
        available: otxRes.ok,
        pulseCount: otxPulseCount,
        malwareCount: 0,
        reputation: typeof otxData?.reputation === 'number' ? otxData.reputation : null,
        validations: otxValidations,
        pulses: otxPulses,
        otxUrl: `https://otx.alienvault.com/indicator/ip/${encodedIp}`,
      },
    },
    sources,
  };
}

export async function lookupIpIntelligenceBatchClient(
  rawTargets: string[],
  concurrency = 4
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
        const report = await lookupIpIntelligenceClient(target);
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

