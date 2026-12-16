const isCloudflareWorker =
  typeof navigator !== 'undefined' && navigator.userAgent === 'Cloudflare-Workers';
const isNodeRuntime =
  !isCloudflareWorker && typeof process !== 'undefined' && Boolean(process.versions?.node);

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
]);

const FORBIDDEN_HEADERS = new Set([
  'host',
  'cookie',
  'set-cookie',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-real-ip',
  'forwarded',
]);

function parseIpv4(ip: string): number[] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

export function isPrivateOrNonPublicIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return true;

  // Embedded IPv4 inside IPv6 ::ffff:a.b.c.d
  const v4Mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(ip);
  if (v4Mapped) {
    return isPrivateOrNonPublicIp(v4Mapped[1]);
  }

  const v4 = parseIpv4(ip);
  if (v4) {
    const [a, b] = v4;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a === 127) return true; // Loopback
    if (a === 169 && b === 254) return true; // Link-local & Cloud metadata 169.254.169.254
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
    if (a === 192 && b === 0 && v4[2] === 0) return true; // 192.0.0.0/24
    if (a === 192 && b === 0 && v4[2] === 2) return true; // TEST-NET-1
    if (a === 192 && b === 168) return true; // RFC1918
    if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
    if (a === 198 && b === 51 && v4[2] === 100) return true; // TEST-NET-2
    if (a === 203 && b === 0 && v4[2] === 113) return true; // TEST-NET-3
    if (a >= 224) return true; // Multicast & Reserved
    return false;
  }

  if (ip.includes(':')) {
    if (ip === '::' || ip === '::1') return true;
    if (ip.startsWith('fc') || ip.startsWith('fd')) return true; // ULA fc00::/7
    if (/^fe[89ab][0-9a-f]:/.test(ip) || /^fe[89ab]/.test(ip)) return true; // fe80::/10 link-local
    if (ip.startsWith('ff')) return true; // Multicast
    return false;
  }

  return true;
}

function isSuspiciousNumericHostname(hostname: string): boolean {
  if (/^\d+$/.test(hostname)) return true; // Decimal IP
  if (/^0x[0-9a-f]+$/i.test(hostname)) return true; // Hex IP
  if (/^0[0-7.]+$/.test(hostname)) return true; // Octal IP
  return false;
}

export async function validateOutboundHttpsUrl(rawUrl: string): Promise<URL> {
  const trimmed = rawUrl.trim();
  if (!trimmed || /[\u0000-\u001F\u007F]/.test(trimmed)) {
    throw new Error('Invalid outbound URL.');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Malformed outbound URL.');
  }

  if (parsed.protocol !== 'https:') {
    throw new Error('Only strict HTTPS endpoints are permitted.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Embedded URL credentials are not permitted.');
  }
  if (parsed.port && parsed.port !== '443') {
    throw new Error('Only standard HTTPS port 443 is permitted.');
  }

  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!host) {
    throw new Error('Hostname is required.');
  }
  if (
    BLOCKED_HOSTNAMES.has(host) ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localhost') ||
    host.endsWith('.lan') ||
    host.endsWith('.home')
  ) {
    throw new Error('Private or internal hostnames are blocked.');
  }
  if (isSuspiciousNumericHostname(host)) {
    throw new Error('Obfuscated numeric hosts are blocked.');
  }

  const hostClean = host.replace(/^\[|\]$/g, '');
  if (parseIpv4(hostClean) || hostClean.includes(':')) {
    if (isPrivateOrNonPublicIp(hostClean)) {
      throw new Error('Private, loopback, link-local, or metadata IPs are blocked.');
    }
    return parsed;
  }

  // On Node runtime, pre-resolve DNS to block DNS rebinding onto internal IPs
  if (isNodeRuntime) {
    try {
      const dns = await import('node:dns/promises');
      const records = await dns.lookup(host, { all: true });
      if (!records || records.length === 0) {
        throw new Error('Target hostname failed DNS resolution.');
      }
      for (const rec of records) {
        if (isPrivateOrNonPublicIp(rec.address)) {
          throw new Error('Target hostname resolves to a non-public IP address.');
        }
      }
    } catch (err) {
      if (err instanceof Error && err.message.includes('non-public')) {
        throw err;
      }
      if (err instanceof Error && err.message.includes('failed DNS')) {
        throw err;
      }
      throw new Error('Unable to safely verify target DNS resolution.');
    }
  }

  return parsed;
}

export function sanitizeOutboundHeaders(headers: Record<string, string>): Record<string, string> {
  const clean: Record<string, string> = {};
  for (const [rawKey, rawVal] of Object.entries(headers)) {
    const key = rawKey.trim();
    const val = rawVal.replace(/[\r\n]/g, '').trim();
    if (!key || !val) continue;
    if (!/^[a-zA-Z0-9\-]+$/.test(key)) continue;
    if (FORBIDDEN_HEADERS.has(key.toLowerCase())) continue;
    clean[key] = val;
  }
  return clean;
}

export async function safeOutboundFetch(
  rawUrl: string,
  options: {
    method?: 'GET' | 'POST';
    headers?: Record<string, string>;
    body?: string;
    timeoutMs?: number;
    maxBytes?: number;
  } = {}
): Promise<{ ok: boolean; status: number; text: string; latencyMs: number }> {
  const safeUrl = await validateOutboundHttpsUrl(rawUrl);
  const timeoutMs = Math.max(500, Math.min(15_000, options.timeoutMs ?? 5500));
  const maxBytes = options.maxBytes ?? 256 * 1024;
  const cleanHeaders = sanitizeOutboundHeaders(options.headers ?? {});

  const startedAt = Date.now();
  const res = await fetch(safeUrl.toString(), {
    method: options.method ?? 'GET',
    headers: {
      'User-Agent': 'MY-TI-Workbench/1.0',
      Accept: 'application/json',
      ...cleanHeaders,
    },
    body: options.method === 'POST' ? options.body : undefined,
    redirect: 'error',
    signal: AbortSignal.timeout(timeoutMs),
  });

  const latencyMs = Date.now() - startedAt;
  const rawBuffer = await res.arrayBuffer();
  const sliced = rawBuffer.byteLength > maxBytes ? rawBuffer.slice(0, maxBytes) : rawBuffer;
  const text = new TextDecoder().decode(sliced);

  return {
    ok: res.ok,
    status: res.status,
    text,
    latencyMs,
  };
}
