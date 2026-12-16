import type { CveDetailRecord, IocEnrichmentReport } from '../src/types/admin.ts';
import type { ThreatVerdictLevel } from '../src/types/threatIntel.ts';
import { evaluateIocRulesForTarget } from './adminState.ts';
import { recordProviderCall } from './apiUsage.ts';
import { encodeBase64Utf8, getRuntimeEnv } from './runtimeEnv.ts';

const USER_AGENT = 'MY-TI-Workbench/1.0';
const CVE_REGEX = /^CVE-\d{4}-\d{4,7}$/i;
const MD5_REGEX = /^[a-f0-9]{32}$/i;
const SHA1_REGEX = /^[a-f0-9]{40}$/i;
const SHA256_REGEX = /^[a-f0-9]{64}$/i;
const DOMAIN_REGEX =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

const cveCache = new Map<string, { record: CveDetailRecord; expiresAt: number }>();

function mapCvssSeverity(score: number | null): CveDetailRecord['severity'] {
  if (score === null) return 'UNKNOWN';
  if (score >= 9.0) return 'CRITICAL';
  if (score >= 7.0) return 'HIGH';
  if (score >= 4.0) return 'MEDIUM';
  return 'LOW';
}

export async function lookupCveDetails(rawIds: string[]): Promise<CveDetailRecord[]> {
  const uniqueIds = Array.from(
    new Set(
      rawIds
        .map((id) => id.trim().toUpperCase())
        .filter((id) => CVE_REGEX.test(id))
    )
  ).slice(0, 12);

  if (uniqueIds.length === 0) return [];

  const now = Date.now();
  const pendingIds: string[] = [];
  const resultsMap = new Map<string, CveDetailRecord>();

  for (const cveId of uniqueIds) {
    const cached = cveCache.get(cveId);
    if (cached && cached.expiresAt > now) {
      resultsMap.set(cveId, cached.record);
    } else {
      pendingIds.push(cveId);
    }
  }

  if (pendingIds.length > 0) {
    // Batch fetch EPSS exploit prediction scores from FIRST.org
    const epssMap = new Map<string, { epss: number; percentile: number }>();
    try {
      const epssRes = await fetch(
        `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(pendingIds.join(','))}`,
        {
          signal: AbortSignal.timeout(4500),
          headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
        }
      );
      if (epssRes.ok) {
        const epssJson = (await epssRes.json()) as {
          data?: Array<{ cve?: string; epss?: string; percentile?: string }>;
        };
        if (Array.isArray(epssJson.data)) {
          for (const row of epssJson.data) {
            if (row.cve) {
              const score = Number(row.epss);
              const pct = Number(row.percentile);
              epssMap.set(row.cve.toUpperCase(), {
                epss: Number.isFinite(score) ? score : 0,
                percentile: Number.isFinite(pct) ? pct : 0,
              });
            }
          }
        }
      }
    } catch {
      // Non-fatal EPSS lookup failure
    }

    await Promise.all(
      pendingIds.map(async (cveId) => {
        const epss = epssMap.get(cveId);
        let record: CveDetailRecord = {
          cveId,
          summary: 'Details pending NVD retrieval.',
          cvss: null,
          cvssVersion: null,
          severity: 'UNKNOWN',
          epssScore: epss ? epss.epss : null,
          epssPercentile: epss ? epss.percentile : null,
          kev: false,
          ransomwareCampaign: null,
          publishedTime: null,
          references: [],
          nvdUrl: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveId)}`,
          source: 'Shodan CVEDB · FIRST EPSS',
        };

        try {
          const res = await fetch(`https://cvedb.shodan.io/cve/${encodeURIComponent(cveId)}`, {
            signal: AbortSignal.timeout(4500),
            headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
          });
          if (res.ok) {
            const data = (await res.json()) as {
              summary?: string;
              cvss_v3?: number | null;
              cvss?: number | null;
              cvss_version?: string | null;
              kev?: boolean;
              ransomware_campaign?: string | boolean | null;
              published_time?: string | null;
              references?: string[];
            };
            const cvssVal =
              typeof data.cvss_v3 === 'number'
                ? data.cvss_v3
                : typeof data.cvss === 'number'
                ? data.cvss
                : null;
            record = {
              cveId,
              summary:
                typeof data.summary === 'string' && data.summary.trim()
                  ? data.summary.trim().slice(0, 600)
                  : 'No summary published in CVEDB.',
              cvss: cvssVal,
              cvssVersion: data.cvss_v3 ? 'v3' : data.cvss_version ? String(data.cvss_version) : null,
              severity: mapCvssSeverity(cvssVal),
              epssScore: epss ? epss.epss : null,
              epssPercentile: epss ? epss.percentile : null,
              kev: Boolean(data.kev),
              ransomwareCampaign:
                typeof data.ransomware_campaign === 'boolean'
                  ? data.ransomware_campaign
                  : Boolean(data.ransomware_campaign),
              publishedTime: typeof data.published_time === 'string' ? data.published_time : null,
              references: Array.isArray(data.references)
                ? data.references
                    .filter((u): u is string => typeof u === 'string' && /^https?:\/\//i.test(u))
                    .slice(0, 5)
                : [],
              nvdUrl: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveId)}`,
              source: 'Shodan CVEDB · FIRST EPSS',
            };
          }
        } catch {
          // Return baseline record with NVD link and EPSS score
        }

        if (cveCache.size > 400) {
          const oldest = cveCache.keys().next().value;
          if (oldest) cveCache.delete(oldest);
        }
        cveCache.set(cveId, { record, expiresAt: Date.now() + 30 * 60 * 1000 });
        resultsMap.set(cveId, record);
      })
    );
  }

  return uniqueIds
    .map((id) => resultsMap.get(id))
    .filter((item): item is CveDetailRecord => Boolean(item));
}

function classifyIocInput(raw: string): {
  indicator: string;
  indicatorType: 'hash' | 'url' | 'domain';
} {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 512) {
    throw new Error('Indicator must be between 1 and 512 characters.');
  }
  if (MD5_REGEX.test(trimmed) || SHA1_REGEX.test(trimmed) || SHA256_REGEX.test(trimmed)) {
    return { indicator: trimmed.toLowerCase(), indicatorType: 'hash' };
  }
  if (/^https?:\/\//i.test(trimmed)) {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error('Only HTTP or HTTPS URLs are supported for URL reputation analysis.');
    }
    return { indicator: parsed.toString(), indicatorType: 'url' };
  }
  const hostClean = trimmed.toLowerCase().replace(/\.$/, '');
  if (DOMAIN_REGEX.test(hostClean)) {
    return { indicator: hostClean, indicatorType: 'domain' };
  }
  throw new Error('Enter a valid MD5/SHA1/SHA256 hash, domain name, or http(s) URL.');
}

function encodeUrlForVt(url: string): string {
  return encodeBase64Utf8(url).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export async function analyzeIocIndicator(
  rawIndicator: string,
  includeAdminRules: boolean
): Promise<IocEnrichmentReport> {
  const { indicator, indicatorType } = classifyIocInput(rawIndicator);
  const vtKey = getRuntimeEnv('VIRUSTOTAL_API_KEY');
  const otxKey = getRuntimeEnv('OTX_API_KEY');

  let vtAvailable = false;
  let vtMalicious = 0;
  let vtSuspicious = 0;
  let vtHarmless = 0;
  let vtUndetected = 0;
  let vtReputation: number | null = null;
  let vtPermalink: string | null = null;
  let vtFileType: string | null = null;
  let vtMeaningfulName: string | null = null;
  let vtSigner: string | null = null;

  const vtHeaders: Record<string, string> = vtKey
    ? { 'x-apikey': vtKey, 'User-Agent': USER_AGENT, Accept: 'application/json' }
    : {};

  const vtEndpoint =
    indicatorType === 'hash'
      ? `https://www.virustotal.com/api/v3/files/${encodeURIComponent(indicator)}`
      : indicatorType === 'domain'
      ? `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(indicator)}`
      : `https://www.virustotal.com/api/v3/urls/${encodeUrlForVt(indicator)}`;

  const otxSection = indicatorType === 'hash' ? 'file' : indicatorType;
  const otxEndpoint = `https://otx.alienvault.com/api/v1/indicators/${otxSection}/${encodeURIComponent(indicator)}/general`;
  const otxUrl = `https://otx.alienvault.com/indicator/${otxSection}/${encodeURIComponent(indicator)}`;

  const [vtRes, otxRes, dnsARes, dnsAaaaRes, dnsMxRes, dnsTxtRes] = await Promise.all([
    vtKey
      ? (async () => {
          const t0 = Date.now();
          try {
            const res = await fetch(vtEndpoint, {
              signal: AbortSignal.timeout(6500),
              headers: vtHeaders,
            });
            recordProviderCall({
              providerId: 'virustotal',
              ok: res.ok || res.status === 404,
              status: res.status,
              latencyMs: Date.now() - t0,
              headers: res.headers,
            });
            if (!res.ok) return null;
            return (await res.json()) as {
              data?: {
                attributes?: {
                  last_analysis_stats?: Record<string, number>;
                  reputation?: number;
                  type_description?: string;
                  meaningful_name?: string;
                  signature_info?: { product?: string; verified?: string };
                };
              };
            };
          } catch {
            return null;
          }
        })()
      : Promise.resolve(null),
    (async () => {
      const t0 = Date.now();
      try {
        const res = await fetch(otxEndpoint, {
          signal: AbortSignal.timeout(5000),
          headers: {
            'User-Agent': USER_AGENT,
            Accept: 'application/json',
            ...(otxKey ? { 'X-OTX-API-KEY': otxKey } : {}),
          },
        });
        recordProviderCall({
          providerId: 'otx',
          ok: res.ok || res.status === 404,
          status: res.status,
          latencyMs: Date.now() - t0,
          headers: res.headers,
        });
        if (!res.ok) return null;
        return (await res.json()) as {
          pulse_info?: {
            count?: number;
            pulses?: Array<{ id?: string; name?: string; created?: string; tags?: string[] }>;
          };
        };
      } catch {
        return null;
      }
    })(),
    indicatorType === 'domain' || indicatorType === 'url'
      ? resolveDoHRecord(
          indicatorType === 'url' ? new URL(indicator).hostname : indicator,
          'A'
        )
      : Promise.resolve([]),
    indicatorType === 'domain' || indicatorType === 'url'
      ? resolveDoHRecord(
          indicatorType === 'url' ? new URL(indicator).hostname : indicator,
          'AAAA'
        )
      : Promise.resolve([]),
    indicatorType === 'domain' || indicatorType === 'url'
      ? resolveDoHRecord(
          indicatorType === 'url' ? new URL(indicator).hostname : indicator,
          'MX'
        )
      : Promise.resolve([]),
    indicatorType === 'domain' || indicatorType === 'url'
      ? resolveDoHRecord(
          indicatorType === 'url' ? new URL(indicator).hostname : indicator,
          'TXT'
        )
      : Promise.resolve([]),
  ]);

  if (vtRes?.data?.attributes) {
    vtAvailable = true;
    const stats = vtRes.data.attributes.last_analysis_stats ?? {};
    vtMalicious = stats.malicious ?? 0;
    vtSuspicious = stats.suspicious ?? 0;
    vtHarmless = stats.harmless ?? 0;
    vtUndetected = stats.undetected ?? 0;
    vtReputation =
      typeof vtRes.data.attributes.reputation === 'number'
        ? vtRes.data.attributes.reputation
        : null;
    vtFileType = vtRes.data.attributes.type_description ?? null;
    vtMeaningfulName = vtRes.data.attributes.meaningful_name ?? null;
    vtSigner = vtRes.data.attributes.signature_info?.product ?? null;
    vtPermalink =
      indicatorType === 'hash'
        ? `https://www.virustotal.com/gui/file/${encodeURIComponent(indicator)}`
        : indicatorType === 'domain'
        ? `https://www.virustotal.com/gui/domain/${encodeURIComponent(indicator)}`
        : `https://www.virustotal.com/gui/search/${encodeURIComponent(indicator)}`;
  }

  const pulseCount = otxRes?.pulse_info?.count ?? 0;
  const pulses = Array.isArray(otxRes?.pulse_info?.pulses)
    ? otxRes!.pulse_info!.pulses!.slice(0, 8).map((p) => ({
        id: String(p.id ?? ''),
        name: String(p.name ?? 'Threat Pulse'),
        created: String(p.created ?? ''),
        tags: Array.isArray(p.tags) ? p.tags.slice(0, 6).map(String) : [],
        url: p.id ? `https://otx.alienvault.com/pulse/${encodeURIComponent(String(p.id))}` : otxUrl,
      }))
    : [];

  let domainForRule: string | null = null;
  if (indicatorType === 'domain') domainForRule = indicator;
  else if (indicatorType === 'url') {
    try {
      domainForRule = new URL(indicator).hostname;
    } catch {
      domainForRule = null;
    }
  }

  const iocMatches = includeAdminRules
    ? evaluateIocRulesForTarget({
        hostname: domainForRule,
        hash: indicatorType === 'hash' ? indicator : null,
      })
    : undefined;

  let verdictLevel: ThreatVerdictLevel = 'clean';
  let verdictLabel = 'Clean / Unobserved';
  if (vtMalicious >= 3 || (iocMatches && iocMatches.some((m) => m.action === 'block'))) {
    verdictLevel = 'high_risk';
    verdictLabel = 'High Risk IOC';
  } else if (vtMalicious > 0 || vtSuspicious > 0 || pulseCount > 0) {
    verdictLevel = 'elevated';
    verdictLabel = 'Suspicious / Flagged';
  }

  const summaryParts: string[] = [];
  if (vtAvailable) {
    summaryParts.push(`VirusTotal ${vtMalicious} malicious / ${vtSuspicious} suspicious`);
  } else {
    summaryParts.push('VirusTotal not keyed (configure VIRUSTOTAL_API_KEY in Admin Console for multi-AV inspection)');
  }
  summaryParts.push(`OTX ${pulseCount} pulse${pulseCount === 1 ? '' : 's'}`);

  return {
    indicator,
    indicatorType,
    queriedAt: new Date().toISOString(),
    verdictLevel,
    verdictLabel,
    summary: summaryParts.join(' · '),
    vtStats: {
      available: vtAvailable,
      malicious: vtMalicious,
      suspicious: vtSuspicious,
      harmless: vtHarmless,
      undetected: vtUndetected,
      reputation: vtReputation,
      permalink: vtPermalink,
      fileType: vtFileType,
      meaningfulName: vtMeaningfulName,
      signer: vtSigner,
    },
    otxStats: {
      available: otxRes !== null,
      pulseCount,
      pulses,
      otxUrl,
    },
    ...(indicatorType !== 'hash'
      ? {
          dnsRecords: {
            a: dnsARes,
            aaaa: dnsAaaaRes,
            mx: dnsMxRes,
            txt: dnsTxtRes,
          },
        }
      : {}),
    ...(includeAdminRules ? { iocMatches } : {}),
  };
}

async function resolveDoHRecord(name: string, type: 'A' | 'AAAA' | 'MX' | 'TXT'): Promise<string[]> {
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
    if (!res.ok) return [];
    const json = (await res.json()) as { Answer?: Array<{ data?: string }> };
    return Array.isArray(json.Answer)
      ? json.Answer.map((a) => String(a.data ?? '').trim()).filter(Boolean).slice(0, 12)
      : [];
  } catch {
    return [];
  }
}
