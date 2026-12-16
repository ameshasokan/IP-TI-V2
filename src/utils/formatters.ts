import type {
  BatchLookupItemResult,
  IpIntelligenceReport,
} from '../types/threatIntel';

export function formatCoordinates(lat: number | null, lon: number | null): string {
  if (lat === null || lon === null) return 'Unavailable';
  const latDir = lat >= 0 ? 'N' : 'S';
  const lonDir = lon >= 0 ? 'E' : 'W';
  return `${Math.abs(lat).toFixed(4)}° ${latDir}, ${Math.abs(lon).toFixed(4)}° ${lonDir}`;
}

export function formatDateShort(iso: string | null | undefined): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat('en-US', {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
  }).format(date);
}

export function formatDateTimeUtc(iso: string | null | undefined): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return (
    new Intl.DateTimeFormat('en-US', {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
      timeZone: 'UTC',
    }).format(date) + ' UTC'
  );
}

export function formatLocalTimeInZone(timezoneId: string | null): string {
  if (!timezoneId) return '—';
  try {
    return new Intl.DateTimeFormat('en-US', {
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
      timeZone: timezoneId,
      timeZoneName: 'short',
    }).format(new Date());
  } catch {
    return '—';
  }
}

export function isSafeExternalUrl(url: string | null | undefined): boolean {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export function buildMarkdownBrief(
  report: IpIntelligenceReport,
  redact = false
): string {
  const locationParts = redact
    ? [report.geolocation.region, report.geolocation.country].filter(Boolean)
    : [
        report.geolocation.city,
        report.geolocation.region,
        report.geolocation.country,
      ].filter(Boolean);

  const lines = [
    `# IP Threat Intelligence Report: ${report.ip}`,
    `- **Verdict**: ${report.verdict.label} — ${report.verdict.summary}`,
    `- **Risk Score**: ${report.reputation.riskScore !== null ? `${report.reputation.riskScore}/100 (${report.reputation.riskSource})` : 'N/A'}`,
    `- **Privacy Flags**: VPN=${report.privacy.isVpn ? 'Yes' : 'No'}${report.privacy.vpnOperator?.name ? ` (${report.privacy.vpnOperator.name})` : ''} · Proxy=${report.privacy.isProxy ? 'Yes' : 'No'} · Tor=${report.privacy.isTor ? 'Yes' : 'No'} · Hosting=${report.privacy.isHosting ? 'Yes' : 'No'} · Mobile=${report.privacy.isMobile ? 'Yes' : 'No'}`,
    `- **Queried At**: ${formatDateTimeUtc(report.queriedAt)}`,
    `- **Network**: ${report.network.asn ?? 'N/A'} · ${report.network.org ?? report.network.isp ?? 'Unknown Org'} (${report.network.announcedPrefix ?? 'No BGP prefix'})`,
    `- **WHOIS / RDAP**: ${report.network.rir ?? 'Unknown RIR'}${report.network.whoisServer ? ` (${report.network.whoisServer})` : ''} · Registrant: ${report.network.rdapOrg ?? report.network.rdapName ?? 'N/A'} · Range: ${report.network.rdapRange ?? 'N/A'}${report.network.whoisComUrl ? ` · ${report.network.whoisComUrl}` : ''}`,
    ...(report.network.domainWhois
      ? [
          `- **Domain WHOIS (${report.network.domainWhois.domain})**: Registrar ${report.network.domainWhois.registrar ?? 'N/A'} · Registered ${report.network.domainWhois.registeredOn ?? 'N/A'} · Expires ${report.network.domainWhois.expiresOn ?? 'N/A'} · ${report.network.domainWhois.whoisComUrl}`,
        ]
      : []),
    `- **Geolocation**: ${locationParts.length > 0 ? locationParts.join(', ') : 'Unavailable'} (${redact ? '[REDACTED]' : formatCoordinates(report.geolocation.latitude, report.geolocation.longitude)})`,
    `- **Open Ports (${report.openPorts.length})**: ${report.openPorts.length > 0 ? report.openPorts.map((p) => `${p.port}/${p.service}`).join(', ') : 'None indexed'}`,
    `- **Known CVEs**: ${report.vulnerabilities.length}`,
    `- **DNSBL Listings**: ${report.threatReports.dnsbl.listedCount} / ${report.threatReports.dnsbl.checked} checked`,
    ...(report.threatReports.pulsedive.available
      ? [
          `- **Pulsedive**: Risk ${report.threatReports.pulsedive.risk} (${report.threatReports.pulsedive.threats.length} threats, ${report.threatReports.pulsedive.feeds.length} feeds)`,
        ]
      : []),
    ...(report.threatReports.greynoise.available
      ? [
          `- **GreyNoise**: ${report.threatReports.greynoise.classification} (noise=${report.threatReports.greynoise.noise}, riot=${report.threatReports.greynoise.riot})`,
        ]
      : []),
    ...(report.threatReports.otx.available
      ? [
          `- **AlienVault OTX Pulses**: ${report.threatReports.otx.pulseCount}${report.threatReports.otx.malwareCount > 0 ? ` (${report.threatReports.otx.malwareCount} malware samples)` : ''}`,
        ]
      : []),
  ];

  if (report.verdict.reasons.length > 0) {
    lines.push('', '## Key Findings');
    for (const reason of report.verdict.reasons) {
      lines.push(`- ${reason}`);
    }
  }

  const liveProviders = report.threatReports.providers.filter((p) => p.status === 'live');
  if (liveProviders.length > 0) {
    lines.push('', '## Active Threat Intelligence Engines');
    for (const provider of liveProviders) {
      lines.push(
        `- **${provider.name}** (${provider.verdict}): ${provider.summary} — ${provider.lookupUrl}`
      );
    }
  }

  return lines.join('\n');
}

export function downloadFile(content: string, filename: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function escapeCsvCell(value: string | number | null | undefined): string {
  const raw = value === null || value === undefined ? '' : String(value);
  const str = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function buildReportCsv(
  report: IpIntelligenceReport,
  redact = false
): string {
  const rows: Array<Array<string | number | null>> = [
    ['Section', 'Field', 'Value', 'Detail'],
    ['Summary', 'IP Address', report.ip, `IPv${report.ipVersion}`],
    ['Summary', 'Verdict', report.verdict.label, report.verdict.summary],
    ['Summary', 'Risk Score', report.reputation.riskScore ?? 'N/A', report.reputation.riskSource ?? ''],
    ['Privacy', 'VPN', report.privacy.isVpn ? 'Yes' : 'No', report.privacy.vpnOperator?.name ?? ''],
    ['Privacy', 'Proxy', report.privacy.isProxy ? 'Yes' : 'No', report.privacy.usageType ?? ''],
    ['Privacy', 'Tor', report.privacy.isTor ? 'Yes' : 'No', ''],
    ['Privacy', 'Relay', report.privacy.isRelay ? 'Yes' : 'No', ''],
    ['Privacy', 'Hosting', report.privacy.isHosting ? 'Yes' : 'No', ''],
    ['Privacy', 'Mobile', report.privacy.isMobile ? 'Yes' : 'No', ''],
    ['Privacy', 'Anycast', report.privacy.isAnycast ? 'Yes' : 'No', ''],
    ['Geolocation', 'Country', report.geolocation.country, report.geolocation.countryCode],
    ['Geolocation', 'Region', report.geolocation.region, report.geolocation.regionCode],
    ['Geolocation', 'City', redact ? '[REDACTED]' : report.geolocation.city, redact ? '[REDACTED]' : report.geolocation.postal],
    ['Geolocation', 'Coordinates', redact ? '[REDACTED]' : formatCoordinates(report.geolocation.latitude, report.geolocation.longitude), report.geolocation.timezoneId],
    ['Network', 'ASN', report.network.asn, report.network.org],
    ['Network', 'ISP', report.network.isp, report.network.domain],
    ['Network', 'BGP Prefix', report.network.announcedPrefix, report.network.rir],
    ['Network', 'Abuse Contact', report.network.abuseEmail, report.network.rdapHandle],
    ['WHOIS', 'WHOIS Server', report.network.whoisServer, report.network.rdapType],
    ['WHOIS', 'Registrant Org', report.network.rdapOrg, report.network.rdapAddress],
    ['WHOIS', 'IP Range', report.network.rdapRange, report.network.rdapCidrs.join(' ')],
    ['WHOIS', 'Registration Dates', report.network.rdapRegisteredAt, report.network.rdapUpdatedAt],
    ['WHOIS', 'Whois.com Reference', report.network.whoisComUrl, report.network.whoisMaintainer],
    ...(report.network.domainWhois
      ? [
          [
            'Domain WHOIS',
            report.network.domainWhois.domain,
            report.network.domainWhois.registrar,
            `Reg: ${report.network.domainWhois.registeredOn ?? ''} | Exp: ${report.network.domainWhois.expiresOn ?? ''} | ${report.network.domainWhois.whoisComUrl}`,
          ],
        ]
      : []),
  ];

  for (const port of report.openPorts) {
    rows.push(['Open Port', `${port.port}/${port.protocol}`, port.service, `${port.exposure} — ${port.note}`]);
  }

  for (const cve of report.vulnerabilities.slice(0, 100)) {
    rows.push(['Vulnerability', cve.cveId, cve.year, cve.nvdUrl]);
  }

  for (const provider of report.threatReports.providers.filter((p) => p.status === 'live')) {
    rows.push([
      'TI Engine',
      provider.name,
      provider.verdict,
      `${provider.summary} | ${provider.lookupUrl}`,
    ]);
  }

  if (report.threatReports.pulsedive.available) {
    rows.push([
      'Pulsedive',
      'Risk',
      report.threatReports.pulsedive.risk,
      `Threats: ${report.threatReports.pulsedive.threats.map((t) => t.name).join('; ') || 'None'}`,
    ]);
  }

  for (const feed of report.threatReports.communityFeeds) {
    rows.push(['Threat Feed', feed.feed, feed.listed ? 'Listed' : 'Clean', feed.detail]);
  }

  for (const bl of report.threatReports.dnsbl.checks.filter((c) => c.status !== 'unavailable')) {
    rows.push(['DNSBL', bl.provider, bl.status, bl.responseCodes.join(' ') || bl.zone]);
  }

  for (const pulse of report.threatReports.otx.pulses) {
    rows.push(['OTX Pulse', pulse.name, `TLP:${pulse.tlp}`, pulse.url]);
  }

  return rows.map((row) => row.map(escapeCsvCell).join(',')).join('\n');
}

export function buildBatchCsv(items: BatchLookupItemResult[]): string {
  const rows: Array<Array<string | number | null>> = [
    [
      'Input',
      'Status',
      'Resolved IP',
      'Verdict',
      'Level',
      'Risk Score',
      'Privacy Flags',
      'VPN Operator',
      'Country',
      'City',
      'ASN',
      'Organization',
      'Open Ports',
      'CVEs',
      'DNSBL Listed',
      'OTX Pulses',
      'Error',
    ],
  ];

  for (const item of items) {
    if (!item.ok || !item.report) {
      rows.push([
        item.input,
        'Error',
        '',
        '',
        '',
        '',
        '',
        '',
        '',
        '',
        '',
        '',
        0,
        0,
        0,
        0,
        item.error ?? 'Lookup failed',
      ]);
      continue;
    }

    const r = item.report;
    const flags: string[] = [];
    if (r.privacy.isTor) flags.push('Tor');
    if (r.privacy.isVpn) flags.push('VPN');
    if (r.privacy.isProxy) flags.push('Proxy');
    if (r.privacy.isRelay) flags.push('Relay');
    if (r.privacy.isHosting) flags.push('Hosting');
    if (r.privacy.isMobile) flags.push('Mobile');

    rows.push([
      item.input,
      'OK',
      r.ip,
      r.verdict.label,
      r.verdict.level,
      r.reputation.riskScore ?? 'N/A',
      flags.length > 0 ? flags.join(' | ') : 'Direct',
      r.privacy.vpnOperator?.name ?? '',
      r.geolocation.country ?? r.geolocation.countryCode ?? '',
      r.geolocation.city ?? '',
      r.network.asn ?? '',
      r.network.org ?? r.network.isp ?? '',
      r.openPorts.length,
      r.vulnerabilities.length,
      r.threatReports.dnsbl.listedCount,
      r.threatReports.otx.pulseCount,
      '',
    ]);
  }

  return rows.map((row) => row.map(escapeCsvCell).join(',')).join('\n');
}

export function buildBatchMarkdown(items: BatchLookupItemResult[]): string {
  const succeeded = items.filter((item) => item.ok && item.report);
  const failed = items.filter((item) => !item.ok || !item.report);

  const lines: string[] = [
    `# Batch IP Threat Intelligence Summary (${items.length} targets)`,
    `- **Analyzed**: ${succeeded.length} succeeded · ${failed.length} failed`,
    `- **Generated At**: ${formatDateTimeUtc(new Date().toISOString())}`,
    '',
    '| Target | IP | Verdict | Risk | Privacy | Location | ASN / Org | Ports / CVEs / OTX |',
    '| --- | --- | --- | --- | --- | --- | --- | --- |',
  ];

  for (const item of items) {
    if (!item.ok || !item.report) {
      const safeErr = (item.error ?? 'Failed').replace(/\|/g, '/');
      lines.push(`| ${item.input} | — | Error | — | — | — | ${safeErr} | — |`);
      continue;
    }

    const r = item.report;
    const flags: string[] = [];
    if (r.privacy.isTor) flags.push('Tor');
    if (r.privacy.isVpn) flags.push('VPN');
    if (r.privacy.isProxy) flags.push('Proxy');
    if (r.privacy.isHosting) flags.push('Hosting');
    const privacyText = flags.length > 0 ? flags.join(', ') : 'Direct';
    const location =
      [r.geolocation.city, r.geolocation.countryCode].filter(Boolean).join(', ') || '—';
    const network = [r.network.asn, r.network.org ?? r.network.isp]
      .filter(Boolean)
      .join(' ')
      .replace(/\|/g, '/') || '—';
    const risk =
      r.reputation.riskScore !== null ? `${r.reputation.riskScore}/100` : 'N/A';

    lines.push(
      `| ${item.input} | ${r.ip} | ${r.verdict.label} | ${risk} | ${privacyText} | ${location} | ${network} | ${r.openPorts.length}p / ${r.vulnerabilities.length}c / ${r.threatReports.otx.pulseCount}o |`
    );
  }

  return lines.join('\n');
}

export const FIREBASE_RULES_CONSOLE_URL = 'https://console.firebase.google.com';

export interface FormattedWorkspaceError {
  message: string;
  isFirestorePermissionError: boolean;
}

export function isFirestorePermissionError(err: unknown): boolean {
  const raw = err instanceof Error ? err.message : typeof err === 'string' ? err : '';
  const lower = raw.toLowerCase();
  return (
    lower.includes('missing or insufficient permissions') ||
    lower.includes('permission-denied') ||
    lower.includes('permission_denied')
  );
}

export function formatWorkspaceError(
  err: unknown,
  fallback = 'Operation failed.'
): FormattedWorkspaceError {
  const raw = err instanceof Error ? err.message : typeof err === 'string' ? err : fallback;
  const trimmed = raw.trim();

  let parsedError: string | null = null;
  let operationType: string | null = null;
  let path: string | null = null;

  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const parsed = JSON.parse(trimmed) as {
        error?: unknown;
        operationType?: unknown;
        path?: unknown;
      };
      if (typeof parsed.error === 'string') parsedError = parsed.error;
      if (typeof parsed.operationType === 'string') operationType = parsed.operationType;
      if (typeof parsed.path === 'string') path = parsed.path;
    } catch {
      // Not valid JSON
    }
  }

  const effectiveMessage = parsedError || trimmed || fallback;
  const lower = effectiveMessage.toLowerCase();
  const isPermission =
    lower.includes('missing or insufficient permissions') ||
    lower.includes('permission-denied') ||
    lower.includes('permission_denied');

  if (isPermission) {
    const scope =
      operationType && path
        ? ` (blocked on ${operationType} ${path})`
        : path
        ? ` (blocked on ${path})`
        : '';
    return {
      isFirestorePermissionError: true,
      message: `Cloud Firestore rules module is unavailable on this Starter Tier project${scope}. Using verified backend runtime instead.`,
    };
  }

  if (lower.includes('auth/unauthorized-domain')) {
    const host =
      typeof window !== 'undefined' && window.location?.hostname
        ? window.location.hostname
        : 'this domain';
    return {
      isFirestorePermissionError: false,
      message: `Google Sign-In is blocked because "${host}" is not listed under Authorized domains in the configured Firebase project. Add it in Firebase Console → Authentication → Settings → Authorized domains, or sign in with your admin username and password above.`,
    };
  }

  if (lower.includes('auth/popup-blocked')) {
    return {
      isFirestorePermissionError: false,
      message:
        'Google Sign-In popup was blocked by the browser. Allow popups for this site or sign in with your admin username and password above.',
    };
  }

  if (lower.includes('auth/popup-closed-by-user')) {
    return {
      isFirestorePermissionError: false,
      message: 'Google Sign-In popup was closed before completing sign-in.',
    };
  }

  return {
    isFirestorePermissionError: false,
    message: effectiveMessage,
  };
}

