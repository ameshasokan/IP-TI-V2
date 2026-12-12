import type {
  IpIntelligenceReport,
  ProviderEngineResult,
  ProviderVerdict,
} from '../types/threatIntel';

export type CorrelationDomain =
  | 'reputation'
  | 'anonymizer'
  | 'surface'
  | 'identity'
  | 'threat_context';

export type CorrelationSeverity = 'critical' | 'warning' | 'verified' | 'conflict' | 'info';

export interface CorrelationFinding {
  id: string;
  domain: CorrelationDomain;
  severity: CorrelationSeverity;
  confidence: 'High' | 'Medium' | 'Low';
  title: string;
  summary: string;
  contributingSources: string[];
  evidence: string[];
  targetSection: 'privacy' | 'threats' | 'ports' | 'geolocation';
}

export interface EngineTelemetryRow {
  id: string;
  name: string;
  category: string;
  signalState: 'malicious' | 'suspicious' | 'benign' | 'clean' | 'unobserved';
  metric: string;
  detail: string;
  correlatedInCount: number;
  lookupUrl?: string;
}

export interface OtxCorrelatedContext {
  adversaries: string[];
  malwareFamilies: string[];
  attackIds: string[];
  targetedIndustries: string[];
  targetedCountries: string[];
  topTags: string[];
  allowlistedValidations: string[];
}

export interface IdentityAlignmentSummary {
  asn: string | null;
  org: string | null;
  rir: string | null;
  rdapCountry: string | null;
  geoCountry: string | null;
  ptrCount: number;
  hostnameCount: number;
  crossBorder: boolean;
  domainMatchesPtr: boolean | null;
}

export interface CorrelationAnalysis {
  workingEngineCount: number;
  totalTelemetrySourcesCount: number;
  consensusLabel: string;
  consensusTone: 'critical' | 'warning' | 'verified' | 'clean' | 'neutral';
  consensusSummary: string;
  agreementRatio: { matching: number; total: number; percent: number } | null;
  findings: CorrelationFinding[];
  conflictsCount: number;
  highConfidenceCount: number;
  signalRows: EngineTelemetryRow[];
  otxContext: OtxCorrelatedContext;
  identityAlignment: IdentityAlignmentSummary;
}

function normalizeText(value: string | null | undefined): string {
  return (value ?? '').trim().toLowerCase();
}

function categorizeProvider(id: string): string {
  switch (id) {
    case 'virustotal':
    case 'abuseipdb':
    case 'otx':
    case 'pulsedive':
    case 'talos':
      return 'Threat Reputation';
    case 'greynoise':
      return 'Internet Scanner & RIOT';
    case 'shodan':
    case 'censys':
      return 'Attack Surface & Banners';
    case 'criminalip':
    case 'ipqs':
      return 'Risk & Fraud Telemetry';
    default:
      return 'Threat Intelligence';
  }
}

function mapProviderVerdictToSignal(
  verdict: ProviderVerdict
): EngineTelemetryRow['signalState'] {
  switch (verdict) {
    case 'malicious':
      return 'malicious';
    case 'suspicious':
      return 'suspicious';
    case 'benign':
      return 'benign';
    case 'clean':
      return 'clean';
    default:
      return 'unobserved';
  }
}

export function correlateTelemetry(report: IpIntelligenceReport): CorrelationAnalysis {
  const {
    ip,
    resolvedFromHostname,
    isPrivateOrReserved,
    reservedRange,
    reservedReason,
    privacy,
    reputation,
    geolocation,
    network,
    openPorts,
    cpes,
    vulnerabilities,
    threatReports,
    sources,
  } = report;

  if (isPrivateOrReserved) {
    return {
      workingEngineCount: 0,
      totalTelemetrySourcesCount: sources.filter((s) => s.ok).length,
      consensusLabel: 'Non-Routable / Reserved Scope',
      consensusTone: 'neutral',
      consensusSummary:
        'External threat engines were skipped because this address belongs to an RFC special-purpose or local range.',
      agreementRatio: null,
      findings: [
        {
          id: 'reserved-scope',
          domain: 'identity',
          severity: 'verified',
          confidence: 'High',
          title: 'Private or Reserved IP Range Confirmed',
          summary:
            reservedReason ??
            `Address ${ip} falls inside non-routable range ${reservedRange ?? 'reserved space'}.`,
          contributingSources: ['RFC Address Classifier'],
          evidence: [
            `CIDR block: ${reservedRange ?? 'Special-Purpose'}`,
            resolvedFromHostname
              ? `Resolved from hostname ${resolvedFromHostname} and intercepted before outbound TI queries`
              : 'Intercepted locally prior to querying external threat feeds',
          ],
          targetSection: 'geolocation',
        },
      ],
      conflictsCount: 0,
      highConfidenceCount: 1,
      signalRows: [],
      otxContext: {
        adversaries: [],
        malwareFamilies: [],
        attackIds: [],
        targetedIndustries: [],
        targetedCountries: [],
        topTags: [],
        allowlistedValidations: [],
      },
      identityAlignment: {
        asn: null,
        org: network.org,
        rir: network.rir,
        rdapCountry: null,
        geoCountry: null,
        ptrCount: 0,
        hostnameCount: 0,
        crossBorder: false,
        domainMatchesPtr: null,
      },
    };
  }

  const liveProviders: ProviderEngineResult[] = threatReports.providers.filter(
    (p) => p.status === 'live'
  );
  const byId = new Map(liveProviders.map((p) => [p.id, p]));

  const vt = byId.get('virustotal');
  const abuse = byId.get('abuseipdb');
  const gn = byId.get('greynoise');
  const crip = byId.get('criminalip');
  const shodan = byId.get('shodan');
  const ipqs = byId.get('ipqs');
  const censys = byId.get('censys');

  const workingDnsbl = threatReports.dnsbl.checks.filter((c) => c.status !== 'unavailable');
  const listedDnsbl = workingDnsbl.filter((c) => c.status === 'listed');
  const listedCommunity = threatReports.communityFeeds.filter((f) => f.listed);
  const { greynoise, otx, pulsedive } = threatReports;

  const otxAllowlistStrings = otx.validations
    .filter((v) =>
      /whitelist|akamai|cloudflare|google|rfc|false|microsoft|amazon|fastly/i.test(
        `${v.source} ${v.name} ${v.message}`
      )
    )
    .map((v) => `${v.source}: ${v.name}`);
  const otxValidatedBenign = otxAllowlistStrings.length > 0;

  // Aggregate OTX pulse context across all returned pulses
  const adversarySet = new Set<string>();
  const malwareSet = new Set<string>();
  const attackSet = new Set<string>();
  const industrySet = new Set<string>();
  const countrySet = new Set<string>();
  const tagCounts = new Map<string, number>();

  for (const pulse of otx.pulses) {
    if (pulse.adversary) adversarySet.add(pulse.adversary);
    for (const m of pulse.malwareFamilies) malwareSet.add(m);
    for (const a of pulse.attackIds) attackSet.add(a);
    for (const ind of pulse.industries) industrySet.add(ind);
    for (const c of pulse.targetedCountries) countrySet.add(c);
    for (const tag of pulse.tags) {
      const cleaned = tag.trim();
      if (cleaned) tagCounts.set(cleaned, (tagCounts.get(cleaned) ?? 0) + 1);
    }
  }

  const topTags = Array.from(tagCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 12)
    .map(([t]) => t);

  const otxContext: OtxCorrelatedContext = {
    adversaries: Array.from(adversarySet).slice(0, 10),
    malwareFamilies: Array.from(malwareSet).slice(0, 12),
    attackIds: Array.from(attackSet).slice(0, 12),
    targetedIndustries: Array.from(industrySet).slice(0, 10),
    targetedCountries: Array.from(countrySet).slice(0, 10),
    topTags,
    allowlistedValidations: otxAllowlistStrings,
  };

  // Build Signal Rows from ALL working TI layers
  const signalRows: EngineTelemetryRow[] = liveProviders.map((p) => ({
    id: p.id,
    name: p.name,
    category: categorizeProvider(p.id),
    signalState: mapProviderVerdictToSignal(p.verdict),
    metric: p.score ?? 'Checked',
    detail: p.summary,
    correlatedInCount: 0,
    lookupUrl: p.lookupUrl,
  }));

  if (workingDnsbl.length > 0) {
    signalRows.push({
      id: 'dnsbl',
      name: 'DNSBL Blocklists',
      category: 'DNS Blocklist Zones',
      signalState:
        listedDnsbl.length >= 2
          ? 'malicious'
          : listedDnsbl.length === 1
          ? 'suspicious'
          : 'clean',
      metric: `${listedDnsbl.length} / ${workingDnsbl.length} listed`,
      detail:
        listedDnsbl.length > 0
          ? `Listed on: ${listedDnsbl.map((d) => d.provider).join(', ')}`
          : `Clean across ${workingDnsbl.length} queried blocklist zones`,
      correlatedInCount: 0,
    });
  }

  if (threatReports.communityFeeds.length > 0) {
    signalRows.push({
      id: 'community_feeds',
      name: 'C2 & Attacker Feeds',
      category: 'Blocklist Feeds',
      signalState: listedCommunity.length > 0 ? 'malicious' : 'clean',
      metric: `${listedCommunity.length} / ${threatReports.communityFeeds.length} hits`,
      detail:
        listedCommunity.length > 0
          ? listedCommunity.map((f) => `${f.feed}: ${f.detail}`).join(' · ')
          : 'Not listed on Abuse.ch Feodo Tracker or CINS Army',
      correlatedInCount: 0,
    });
  }

  signalRows.push({
    id: 'privacy_classifiers',
    name: 'Privacy & Network Type',
    category: 'Anonymizer & Routing',
    signalState: privacy.isTor
      ? 'malicious'
      : privacy.isVpn || privacy.isProxy
      ? 'suspicious'
      : privacy.isAnycast
      ? 'benign'
      : 'clean',
    metric: privacy.usageType ?? (privacy.isAnonymous ? 'Anonymous' : 'Direct'),
    detail: [
      privacy.vpnOperator?.name ? `Operator: ${privacy.vpnOperator.name}` : null,
      privacy.isAnycast ? 'Anycast' : null,
      privacy.isHosting ? 'Hosting/Datacenter' : null,
      privacy.isMobile ? 'Mobile Carrier' : null,
    ]
      .filter(Boolean)
      .join(' · ') || 'No anonymizer or tunnel indicators',
    correlatedInCount: 0,
  });

  if (network.whoisComUrl || network.rdapHandle || network.asn) {
    signalRows.push({
      id: 'whois_rdap',
      name: 'WHOIS / RDAP / BGP',
      category: 'Registry Provenance',
      signalState: 'benign',
      metric: network.asn ?? network.rir ?? 'Registry',
      detail: [
        network.org ?? network.isp,
        network.announcedPrefix,
        network.rir,
        network.domainWhois ? `Domain: ${network.domainWhois.domain}` : null,
      ]
        .filter(Boolean)
        .join(' · '),
      correlatedInCount: 0,
      lookupUrl: network.whoisComUrl ?? undefined,
    });
  }

  const findings: CorrelationFinding[] = [];

  // Rule 1: Multi-Engine Malicious / Abuse Consensus
  const maliciousEngines = liveProviders.filter((p) => p.verdict === 'malicious');
  const suspiciousEngines = liveProviders.filter((p) => p.verdict === 'suspicious');
  const benignOrCleanEngines = liveProviders.filter(
    (p) => p.verdict === 'benign' || p.verdict === 'clean'
  );

  if (
    maliciousEngines.length > 0 ||
    listedCommunity.length > 0 ||
    listedDnsbl.length >= 2 ||
    (reputation.riskScore !== null && reputation.riskScore >= 60)
  ) {
    const sourcesUsed = [
      ...maliciousEngines.map((p) => p.name),
      ...suspiciousEngines.map((p) => p.name),
      ...(listedDnsbl.length > 0 ? ['DNSBL Blocklists'] : []),
      ...(listedCommunity.length > 0 ? ['C2 & Attacker Feeds'] : []),
    ];
    const evidence: string[] = [];
    if (reputation.riskScore !== null) {
      evidence.push(
        `Composite risk score ${reputation.riskScore}/100 (${reputation.riskLevel}) from ${reputation.riskSource ?? 'active engines'}`
      );
    }
    for (const eng of maliciousEngines) {
      evidence.push(`${eng.name}: ${eng.score ?? 'Malicious'} — ${eng.summary}`);
    }
    for (const eng of suspiciousEngines) {
      evidence.push(`${eng.name}: ${eng.score ?? 'Suspicious'} — ${eng.summary}`);
    }
    if (listedDnsbl.length > 0) {
      evidence.push(
        `Listed on ${listedDnsbl.length} DNSBL zone(s): ${listedDnsbl.map((d) => d.provider).join(', ')}`
      );
    }
    if (listedCommunity.length > 0) {
      evidence.push(listedCommunity.map((f) => `${f.feed}: ${f.detail}`).join('; '));
    }

    findings.push({
      id: 'multi-engine-threat-consensus',
      domain: 'reputation',
      severity: 'critical',
      confidence:
        maliciousEngines.length >= 2 || listedCommunity.length > 0 || listedDnsbl.length >= 2
          ? 'High'
          : 'Medium',
      title: 'Corroborated Threat & Abuse Consensus',
      summary: `${maliciousEngines.length} malicious and ${suspiciousEngines.length} suspicious engine verdicts corroborated across active threat feeds.`,
      contributingSources: Array.from(new Set(sourcesUsed)),
      evidence,
      targetSection: 'threats',
    });
  } else if (benignOrCleanEngines.length >= 2 && suspiciousEngines.length === 0) {
    const sourcesUsed = [
      ...benignOrCleanEngines.map((p) => p.name),
      ...(workingDnsbl.length > 0 ? ['DNSBL Blocklists'] : []),
      ...(threatReports.communityFeeds.length > 0 ? ['C2 & Attacker Feeds'] : []),
    ];
    const evidence: string[] = [];
    if (reputation.riskScore !== null) {
      evidence.push(`Composite risk score ${reputation.riskScore}/100 (${reputation.riskLevel})`);
    }
    for (const eng of benignOrCleanEngines) {
      evidence.push(`${eng.name}: ${eng.score ?? 'Clean'} — ${eng.summary}`);
    }
    if (workingDnsbl.length > 0) {
      evidence.push(`0 listings across ${workingDnsbl.length} DNSBL blocklist zones`);
    }
    if (threatReports.communityFeeds.length > 0) {
      evidence.push('Not present on Feodo Tracker or CINS Army blocklists');
    }

    findings.push({
      id: 'multi-engine-clean-consensus',
      domain: 'reputation',
      severity:
        greynoise.riot || otxValidatedBenign || privacy.isAnycast ? 'verified' : 'info',
      confidence: benignOrCleanEngines.length >= 3 ? 'High' : 'Medium',
      title:
        greynoise.riot || otxValidatedBenign
          ? 'Cross-Engine Verified Benign Infrastructure'
          : 'Multi-Engine Clean Reputation Consensus',
      summary: `${benignOrCleanEngines.length} working TI engines and ${workingDnsbl.length} DNSBL checks report clean or benign status with zero malicious flags.`,
      contributingSources: Array.from(new Set(sourcesUsed)),
      evidence,
      targetSection: 'privacy',
    });
  }

  // Rule 2: Conflict / Discrepancy Detection across Working TI
  if (otx.available && otx.pulseCount > 0 && otxValidatedBenign) {
    const conflictSources = [
      'AlienVault OTX',
      ...(gn ? ['GreyNoise'] : []),
      ...(vt ? ['VirusTotal'] : []),
      ...(abuse ? ['AbuseIPDB'] : []),
    ];
    findings.push({
      id: 'conflict-otx-allowlist-vs-pulses',
      domain: 'reputation',
      severity: 'conflict',
      confidence: 'High',
      title: 'OTX Threat Pulses Offset by Benign Infrastructure Allowlist',
      summary: `AlienVault OTX lists ${otx.pulseCount} pulse(s), but OTX validation (${otxAllowlistStrings[0]}) and live engines confirm benign shared infrastructure.`,
      contributingSources: conflictSources,
      evidence: [
        `OTX Validations: ${otxAllowlistStrings.join(' · ')}`,
        ...(greynoise.available && greynoise.riot
          ? [`GreyNoise RIOT: Verified service (${greynoise.name ?? 'common infrastructure'})`]
          : []),
        ...(vt ? [`VirusTotal: ${vt.score ?? vt.verdict}`] : []),
        ...(abuse ? [`AbuseIPDB: ${abuse.score ?? abuse.verdict}`] : []),
        'Public resolvers and CDNs often appear as incidental IOC references in malware sandbox traffic logs.',
      ],
      targetSection: 'threats',
    });
  } else if (
    (maliciousEngines.length > 0 || suspiciousEngines.length > 0) &&
    benignOrCleanEngines.length >= 3
  ) {
    const flaggedList = [...maliciousEngines, ...suspiciousEngines];
    findings.push({
      id: 'conflict-engine-divergence',
      domain: 'reputation',
      severity: 'conflict',
      confidence: 'Medium',
      title: 'Engine Divergence Between Flagged and Clean TI Sources',
      summary: `${flaggedList.map((e) => e.name).join(', ')} flagged elevated signals while ${benignOrCleanEngines.length} other working engines reported clean or benign.`,
      contributingSources: [
        ...flaggedList.map((e) => e.name),
        ...benignOrCleanEngines.slice(0, 3).map((e) => e.name),
      ],
      evidence: [
        ...flaggedList.map((e) => `Flagged — ${e.name}: ${e.score ?? e.verdict} (${e.summary})`),
        ...benignOrCleanEngines
          .slice(0, 4)
          .map((e) => `Clean/Benign — ${e.name}: ${e.score ?? e.verdict}`),
      ],
      targetSection: 'threats',
    });
  }

  // Rule 3: Anonymizer, VPN, Tor & Infrastructure Layer Correlation
  const torDnsblHit = listedDnsbl.some((d) => d.zone === 'tor.dan.me.uk');
  const vpnPorts = openPorts.filter((p) => [500, 1194, 51820].includes(p.port));
  const torPorts = openPorts.filter((p) => [9001, 9030, 9050].includes(p.port));

  if (privacy.isTor || torDnsblHit || torPorts.length > 0) {
    const torSources = [
      'Privacy & Network Type',
      ...(torDnsblHit ? ['DNSBL Blocklists'] : []),
      ...(torPorts.length > 0 && shodan ? ['Shodan'] : []),
      ...(abuse ? ['AbuseIPDB'] : []),
      ...(crip ? ['Criminal IP'] : []),
    ];
    findings.push({
      id: 'tor-multi-layer-correlation',
      domain: 'anonymizer',
      severity: 'critical',
      confidence: 'High',
      title: 'Multi-Layer Tor Exit / Relay Confirmation',
      summary:
        'Tor exit status is corroborated across anonymizer classification, DNSBL exit registries, or relay telemetry.',
      contributingSources: Array.from(new Set(torSources)),
      evidence: [
        `Privacy classifier: ${privacy.usageType ?? 'Tor Exit Node'}`,
        ...(torDnsblHit ? ['DNSBL tor.dan.me.uk: Listed as active Tor exit node'] : []),
        ...(torPorts.length > 0
          ? [`Tor routing port(s) observed: ${torPorts.map((p) => `${p.port}/${p.service}`).join(', ')}`]
          : []),
        ...(network.ptrRecords[0] ? [`Reverse DNS: ${network.ptrRecords[0]}`] : []),
        ...(abuse ? [`AbuseIPDB telemetry: ${abuse.score ?? abuse.summary}`] : []),
      ],
      targetSection: 'privacy',
    });
  } else if (privacy.isVpn || privacy.isProxy || vpnPorts.length > 0) {
    const vpnSources = [
      'Privacy & Network Type',
      'WHOIS / RDAP / BGP',
      ...(vpnPorts.length > 0 ? ['Shodan'] : []),
      ...(ipqs ? ['IPQS'] : []),
      ...(crip ? ['Criminal IP'] : []),
    ];
    const hasAbuseSignals =
      reputation.isAbuser ||
      maliciousEngines.length > 0 ||
      listedDnsbl.length > 0;

    findings.push({
      id: 'vpn-proxy-infrastructure-correlation',
      domain: 'anonymizer',
      severity: hasAbuseSignals ? 'warning' : 'info',
      confidence: privacy.vpnOperator || vpnPorts.length > 0 ? 'High' : 'Medium',
      title: hasAbuseSignals
        ? 'Anonymizer Egress With Correlated Abuse Activity'
        : 'Commercial / Clean VPN or Proxy Egress Profile',
      summary: privacy.vpnOperator
        ? `Identified as ${privacy.vpnOperator.name} (${privacy.usageType ?? 'VPN'}) routed via ${network.org ?? network.asn ?? 'hosting ASN'}${hasAbuseSignals ? ' with active abuse reports.' : ' with low abuse telemetry.'}`
        : `VPN/proxy indicators align with ${network.org ?? 'datacenter routing'}${vpnPorts.length > 0 ? ` and tunnel port(s) ${vpnPorts.map((p) => p.port).join(', ')}` : ''}.`,
      contributingSources: Array.from(new Set(vpnSources)),
      evidence: [
        ...(privacy.vpnOperator
          ? [
              `VPN Provider: ${privacy.vpnOperator.name}${privacy.vpnOperator.protocols.length > 0 ? ` (${privacy.vpnOperator.protocols.join(', ')})` : ''}`,
            ]
          : [`Usage classification: ${privacy.usageType ?? 'VPN / Proxy'}`]),
        ...(network.asn || network.org
          ? [`Autonomous system: ${network.asn ?? '—'} · ${network.org ?? 'Unknown'}`]
          : []),
        ...(vpnPorts.length > 0
          ? [`Tunnel ports indexed: ${vpnPorts.map((p) => `${p.port}/${p.service}`).join(', ')}`]
          : []),
        ...(abuse ? [`AbuseIPDB: ${abuse.score ?? abuse.summary}`] : []),
        ...(vt ? [`VirusTotal: ${vt.score ?? vt.summary}`] : []),
      ],
      targetSection: 'privacy',
    });
  }

  // Rule 4: Attack Surface (Shodan + Censys + CVEs) Correlated with Live Threat Activity
  const highExposurePorts = openPorts.filter((p) => p.exposure === 'high');
  const elevatedPorts = openPorts.filter((p) => p.exposure === 'elevated');
  const hasSurfaceExposure =
    openPorts.length > 0 || vulnerabilities.length > 0 || cpes.length > 0 || Boolean(censys && !/No exposed/i.test(censys.summary));

  if (hasSurfaceExposure) {
    const surfaceSources = [
      ...(shodan ? ['Shodan'] : []),
      ...(censys ? ['Censys'] : []),
      ...(greynoise.available ? ['GreyNoise'] : []),
      ...(abuse ? ['AbuseIPDB'] : []),
    ];

    const isExpectedInfra =
      (greynoise.riot || otxValidatedBenign || privacy.isAnycast) &&
      highExposurePorts.length === 0 &&
      vulnerabilities.length === 0 &&
      !reputation.isAbuser;

    const hasRiskySurface =
      highExposurePorts.length > 0 ||
      vulnerabilities.length > 0 ||
      (elevatedPorts.length > 0 && (greynoise.noise || reputation.isAbuser));

    const evidence: string[] = [];
    if (openPorts.length > 0) {
      evidence.push(
        `Shodan indexed ${openPorts.length} port(s): ${openPorts.slice(0, 8).map((p) => `${p.port}/${p.service}`).join(', ')}`
      );
    }
    if (censys) {
      evidence.push(`Censys host view: ${censys.score ?? censys.summary}`);
    }
    if (cpes.length > 0) {
      evidence.push(
        `Software fingerprints: ${cpes.slice(0, 4).map((c) => `${c.vendor} ${c.product}${c.version ? ` ${c.version}` : ''}`).join(' · ')}`
      );
    }
    if (vulnerabilities.length > 0) {
      evidence.push(
        `${vulnerabilities.length} mapped CVE(s): ${vulnerabilities.slice(0, 5).map((v) => v.cveId).join(', ')}${vulnerabilities.length > 5 ? '…' : ''}`
      );
    }
    if (greynoise.available && greynoise.noise) {
      evidence.push(
        `GreyNoise confirms active internet scanning (${greynoise.classification}${greynoise.name ? ` · ${greynoise.name}` : ''})`
      );
    }

    findings.push({
      id: 'attack-surface-correlation',
      domain: 'surface',
      severity: isExpectedInfra ? 'verified' : hasRiskySurface ? 'warning' : 'info',
      confidence: shodan && censys ? 'High' : 'Medium',
      title: isExpectedInfra
        ? 'Expected Public Service Ports on Verified Infrastructure'
        : hasRiskySurface
        ? 'Exposed Services & Vulnerabilities Correlated With Host Telemetry'
        : 'Indexed Network Surface Telemetry',
      summary: isExpectedInfra
        ? `Observed services (${openPorts.map((p) => p.port).join(', ') || 'Censys indexed'}) match standard public DNS/CDN infrastructure with zero mapped CVEs.`
        : hasRiskySurface
        ? `${highExposurePorts.length} high-risk port(s) and ${vulnerabilities.length} CVE(s) mapped across Shodan/Censys${greynoise.noise || reputation.isAbuser ? ' alongside active scanning or abuse reports.' : '.'}`
        : `Attack surface engines indexed ${openPorts.length} port(s) and ${cpes.length} software fingerprint(s).`,
      contributingSources: Array.from(new Set(surfaceSources)),
      evidence,
      targetSection: 'ports',
    });
  }

  // Rule 5: OTX Threat Campaign & Malware Attribution Correlation
  if (
    otx.available &&
    otx.pulseCount > 0 &&
    !otxValidatedBenign &&
    (otxContext.malwareFamilies.length > 0 ||
      otxContext.attackIds.length > 0 ||
      otxContext.adversaries.length > 0 ||
      otx.malwareCount > 0)
  ) {
    findings.push({
      id: 'otx-campaign-attribution',
      domain: 'threat_context',
      severity: otx.malwareCount > 0 || otxContext.malwareFamilies.length > 0 ? 'critical' : 'warning',
      confidence: otx.pulses.length >= 2 ? 'High' : 'Medium',
      title: 'Threat Campaign, Malware & ATT&CK Attribution',
      summary: `AlienVault OTX correlates ${otx.pulseCount} threat pulse(s) linking ${otxContext.malwareFamilies.length} malware family/families and ${otxContext.attackIds.length} MITRE ATT&CK technique(s).`,
      contributingSources: [
        'AlienVault OTX',
        ...(pulsedive.available && pulsedive.threats.length > 0 ? ['Pulsedive'] : []),
      ],
      evidence: [
        ...(otx.malwareCount > 0 ? [`Associated malware samples: ${otx.malwareCount}`] : []),
        ...(otxContext.adversaries.length > 0
          ? [`Adversaries: ${otxContext.adversaries.join(', ')}`]
          : []),
        ...(otxContext.malwareFamilies.length > 0
          ? [`Malware families: ${otxContext.malwareFamilies.join(', ')}`]
          : []),
        ...(otxContext.attackIds.length > 0
          ? [`MITRE ATT&CK: ${otxContext.attackIds.slice(0, 6).join(', ')}`]
          : []),
        ...(otxContext.targetedIndustries.length > 0
          ? [`Targeted sectors: ${otxContext.targetedIndustries.slice(0, 5).join(', ')}`]
          : []),
      ],
      targetSection: 'threats',
    });
  }

  // Rule 6: Network Identity, PTR, WHOIS/RDAP & Geolocation Cross-Check
  const geoCountry = normalizeText(geolocation.countryCode);
  const rdapCountry = normalizeText(network.rdapCountry);
  const crossBorder =
    Boolean(geoCountry && rdapCountry && geoCountry !== rdapCountry) && !privacy.isAnycast;

  const domainMatchesPtr =
    resolvedFromHostname && network.hostnames.length > 0
      ? network.hostnames.some((h) =>
          h.toLowerCase().includes(resolvedFromHostname.toLowerCase()) ||
          resolvedFromHostname.toLowerCase().includes(h.toLowerCase())
        )
      : null;

  const identityEvidence: string[] = [];
  if (network.asn || network.org) {
    identityEvidence.push(
      `BGP/ASN: ${network.asn ?? '—'} · ${network.org ?? network.isp ?? 'Unknown Org'}${network.announcedPrefix ? ` (${network.announcedPrefix})` : ''}`
    );
  }
  if (network.rir || network.rdapHandle) {
    identityEvidence.push(
      `Registry: ${network.rir ?? 'Unknown RIR'}${network.rdapHandle ? ` · Handle ${network.rdapHandle}` : ''}${network.rdapCountry ? ` (${network.rdapCountry})` : ''}`
    );
  }
  if (geolocation.countryCode || geolocation.city) {
    identityEvidence.push(
      `Geolocation: ${[geolocation.city, geolocation.region, geolocation.countryCode].filter(Boolean).join(', ')}`
    );
  }
  if (network.ptrRecords.length > 0) {
    identityEvidence.push(`Reverse DNS (PTR): ${network.ptrRecords.slice(0, 3).join(', ')}`);
  } else {
    identityEvidence.push('No reverse DNS (PTR) record published for this IP');
  }
  if (network.domainWhois) {
    identityEvidence.push(
      `Domain WHOIS (${network.domainWhois.domain}): Registrar ${network.domainWhois.registrar ?? 'N/A'}${network.domainWhois.abuseEmail ? ` · Abuse ${network.domainWhois.abuseEmail}` : ''}`
    );
  }

  if (identityEvidence.length > 0) {
    const identityTitle =
      crossBorder
        ? 'Cross-Border Registry Allocation vs. IP Geolocation'
        : domainMatchesPtr === true
        ? 'Forward Domain, IP, and Reverse DNS Provenance Aligned'
        : privacy.isAnycast
        ? 'Global Anycast Routing Confirmed Across Geo & Registry Feeds'
        : 'Network Ownership, WHOIS & Geolocation Correlation';

    const identitySummary = crossBorder
      ? `RDAP/WHOIS registration country (${network.rdapCountry}) differs from observed IP geolocation (${geolocation.countryCode}), common in leased blocks or multi-region cloud hosting.`
      : domainMatchesPtr === true
      ? `Hostname ${resolvedFromHostname} resolves to ${ip} and matches reverse DNS/host banners (${network.hostnames[0]}).`
      : privacy.isAnycast
      ? `${network.org ?? network.asn ?? 'Network'} operates globally distributed Anycast routing across ${network.rir ?? 'RIR'} allocation ${network.announcedPrefix ?? ip}.`
      : `ASN ${network.asn ?? 'N/A'} (${network.org ?? 'Unknown'}), ${network.rir ?? 'WHOIS'} registry, and ${geolocation.countryCode ?? 'geolocation'} telemetry align cleanly.`;

    findings.push({
      id: 'identity-whois-geo-alignment',
      domain: 'identity',
      severity: crossBorder ? 'warning' : 'info',
      confidence: network.asn && (network.whoisComUrl || network.rdapHandle) ? 'High' : 'Medium',
      title: identityTitle,
      summary: identitySummary,
      contributingSources: [
        'WHOIS / RDAP / BGP',
        ...(sources.some((s) => s.name === 'IPinfo' && s.ok) ? ['IPinfo'] : []),
        ...(network.domainWhois ? ['Domain WHOIS'] : []),
        ...(shodan ? ['Shodan'] : []),
      ],
      evidence: identityEvidence,
      targetSection: 'geolocation',
    });
  }

  // Count how many findings each signal row participates in
  const rowCounts = new Map<string, number>();
  for (const f of findings) {
    for (const srcName of f.contributingSources) {
      rowCounts.set(srcName, (rowCounts.get(srcName) ?? 0) + 1);
    }
  }
  for (const row of signalRows) {
    row.correlatedInCount = rowCounts.get(row.name) ?? 0;
  }

  // Consensus computation across core classification engines
  const decisiveProviders = liveProviders.filter((p) => p.verdict !== 'unobserved');
  const totalDecisive = decisiveProviders.length;

  let consensusLabel = 'Moderate / Informational Telemetry';
  let consensusTone: CorrelationAnalysis['consensusTone'] = 'neutral';
  let consensusSummary = 'Working TI feeds provide network and geolocation context without severe flags.';
  let agreementRatio: CorrelationAnalysis['agreementRatio'] = null;

  const conflictsCount = findings.filter((f) => f.severity === 'conflict').length;
  const highConfidenceCount = findings.filter((f) => f.confidence === 'High').length;

  if (maliciousEngines.length >= 2 || listedCommunity.length > 0 || listedDnsbl.length >= 2) {
    const matching = maliciousEngines.length + suspiciousEngines.length;
    const total = Math.max(totalDecisive, matching);
    agreementRatio = total > 0 ? { matching, total, percent: Math.round((matching / total) * 100) } : null;
    consensusLabel = 'High-Risk Threat Consensus';
    consensusTone = 'critical';
    consensusSummary = `${matching} of ${total} active TI engines and blocklist feeds corroborate malicious or high-risk abuse behavior.`;
  } else if (privacy.isTor || privacy.isVpn || privacy.isProxy) {
    consensusLabel = privacy.isTor ? 'Tor Anonymizer Consensus' : 'Anonymizer / VPN Consensus';
    consensusTone = 'warning';
    consensusSummary = `Anonymizing infrastructure confirmed across privacy classifiers and ${network.org ?? network.asn ?? 'network routing'} (${benignOrCleanEngines.length} clean/benign reputation checks).`;
    if (totalDecisive > 0) {
      const cleanCount = benignOrCleanEngines.length;
      agreementRatio = {
        matching: maliciousEngines.length + suspiciousEngines.length > 0 ? maliciousEngines.length + suspiciousEngines.length : cleanCount,
        total: totalDecisive,
        percent: Math.round(
          ((maliciousEngines.length + suspiciousEngines.length > 0
            ? maliciousEngines.length + suspiciousEngines.length
            : cleanCount) /
            totalDecisive) *
            100
        ),
      };
    }
  } else if (conflictsCount > 0) {
    const cleanCount = benignOrCleanEngines.length;
    agreementRatio =
      totalDecisive > 0
        ? { matching: cleanCount, total: totalDecisive, percent: Math.round((cleanCount / totalDecisive) * 100) }
        : null;
    consensusLabel = 'Allowlisted / Mixed Signals';
    consensusTone = otxValidatedBenign || greynoise.riot ? 'verified' : 'warning';
    consensusSummary = `${cleanCount} of ${totalDecisive} active engines report benign/clean, with ${conflictsCount} cross-feed discrepancy noted below.`;
  } else if (benignOrCleanEngines.length >= 2 && suspiciousEngines.length === 0) {
    agreementRatio =
      totalDecisive > 0
        ? {
            matching: benignOrCleanEngines.length,
            total: totalDecisive,
            percent: Math.round((benignOrCleanEngines.length / totalDecisive) * 100),
          }
        : null;
    consensusLabel =
      greynoise.riot || otxValidatedBenign || privacy.isAnycast
        ? 'Verified Infrastructure Consensus'
        : 'Clean Reputation Consensus';
    consensusTone = greynoise.riot || otxValidatedBenign || privacy.isAnycast ? 'verified' : 'clean';
    consensusSummary = `${benignOrCleanEngines.length} of ${totalDecisive} decisive TI engines agree on clean or verified benign status.`;
  } else if (suspiciousEngines.length > 0) {
    agreementRatio =
      totalDecisive > 0
        ? {
            matching: suspiciousEngines.length,
            total: totalDecisive,
            percent: Math.round((suspiciousEngines.length / totalDecisive) * 100),
          }
        : null;
    consensusLabel = 'Elevated Exposure Signals';
    consensusTone = 'warning';
    consensusSummary = `${suspiciousEngines.length} working TI engine(s) report elevated exposure or scanner activity.`;
  }

  // Sort findings by priority: critical -> conflict -> warning -> verified -> info
  const order: Record<CorrelationSeverity, number> = {
    critical: 0,
    conflict: 1,
    warning: 2,
    verified: 3,
    info: 4,
  };
  findings.sort((a, b) => order[a.severity] - order[b.severity]);

  return {
    workingEngineCount: liveProviders.length,
    totalTelemetrySourcesCount: signalRows.length,
    consensusLabel,
    consensusTone,
    consensusSummary,
    agreementRatio,
    findings,
    conflictsCount,
    highConfidenceCount,
    signalRows,
    otxContext,
    identityAlignment: {
      asn: network.asn,
      org: network.org ?? network.isp,
      rir: network.rir,
      rdapCountry: network.rdapCountry,
      geoCountry: geolocation.countryCode,
      ptrCount: network.ptrRecords.length,
      hostnameCount: network.hostnames.length,
      crossBorder,
      domainMatchesPtr,
    },
  };
}

export function buildCorrelationMarkdown(
  report: IpIntelligenceReport,
  analysis: CorrelationAnalysis
): string {
  const lines: string[] = [
    `# Correlated Threat Telemetry: ${report.ip}`,
    `- **Consensus**: ${analysis.consensusLabel} — ${analysis.consensusSummary}`,
    `- **Working TI Sources**: ${analysis.workingEngineCount} active engines · ${analysis.totalTelemetrySourcesCount} telemetry layers`,
    `- **Findings**: ${analysis.findings.length} (${analysis.highConfidenceCount} high-confidence, ${analysis.conflictsCount} conflicts)`,
    '',
    '## Cross-Engine Correlation Findings',
  ];

  for (const finding of analysis.findings) {
    lines.push(
      `### ${finding.title} (${finding.confidence} confidence · ${finding.contributingSources.join(', ')})`,
      finding.summary,
      ...finding.evidence.map((e) => `- ${e}`),
      ''
    );
  }

  if (analysis.signalRows.length > 0) {
    lines.push('## Working TI Signal Matrix');
    for (const row of analysis.signalRows) {
      lines.push(`- **${row.name}** [${row.signalState.toUpperCase()}] (${row.metric}): ${row.detail}`);
    }
  }

  return lines.join('\n');
}
