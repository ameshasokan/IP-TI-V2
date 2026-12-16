const IPV4_REGEX =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6_REGEX =
  /^(([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))$/;

function isValidIp(value: unknown): value is string {
  return typeof value === 'string' && (IPV4_REGEX.test(value) || IPV6_REGEX.test(value));
}

async function probePublicIpEndpoint(url: string): Promise<string> {
  const res = await fetch(url, {
    signal: AbortSignal.timeout(3000),
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const data = (await res.json()) as { ip?: unknown };
  if (!isValidIp(data?.ip)) {
    throw new Error('Invalid IP payload');
  }
  return data.ip;
}

/**
 * Races multiple CORS-enabled public IP endpoints concurrently for ~150ms visitor IP detection.
 */
export async function detectVisitorPublicIp(): Promise<string> {
  try {
    return await Promise.any([
      probePublicIpEndpoint('https://api.ipify.org?format=json'),
      probePublicIpEndpoint('https://ipinfo.io/json'),
      probePublicIpEndpoint('https://ipwho.is/'),
    ]);
  } catch {
    const res = await fetch('/api/my-ip', {
      signal: AbortSignal.timeout(3500),
      headers: { Accept: 'application/json' },
    });
    const contentType = res.headers.get('content-type') ?? '';
    if (res.ok && contentType.includes('application/json')) {
      const json = (await res.json()) as { ip?: unknown };
      if (isValidIp(json?.ip)) {
        return json.ip;
      }
    }
    throw new Error('Could not determine your public IP address.');
  }
}
