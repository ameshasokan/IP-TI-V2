import type {
  AppliedCustomField,
  CustomProviderExecutionResult,
  IocMatchHit,
} from './admin';

export type ThreatVerdictLevel =
  | 'clean'
  | 'benign_service'
  | 'anonymizer'
  | 'elevated'
  | 'high_risk'
  | 'reserved';

export interface ThreatVerdict {
  level: ThreatVerdictLevel;
  label: string;
  summary: string;
  reasons: string[];
}

export interface VpnOperatorInfo {
  name: string;
  url: string | null;
  anonymity: string | null;
  popularity: string | null;
  protocols: string[];
  loggingPolicy: string | null;
  adFiltering: string | null;
  anonymousPayments: string | null;
}

export interface PrivacyDetection {
  isAnonymous: boolean;
  isVpn: boolean;
  isProxy: boolean;
  isTor: boolean;
  isRelay: boolean;
  isHosting: boolean;
  isMobile: boolean;
  isAnycast: boolean;
  usageType: string | null;
  serviceName: string | null;
  vpnOperator: VpnOperatorInfo | null;
}

export interface ReputationSummary {
  riskScore: number | null;
  riskSource: string | null;
  riskLevel: 'low' | 'moderate' | 'high' | 'critical' | 'unknown';
  isAbuser: boolean;
  isScanner: boolean;
  isCompromised: boolean;
  subnetDevices: number | null;
}

export interface GeolocationInfo {
  continent: string | null;
  continentCode: string | null;
  country: string | null;
  countryCode: string | null;
  region: string | null;
  regionCode: string | null;
  city: string | null;
  postal: string | null;
  latitude: number | null;
  longitude: number | null;
  isEu: boolean | null;
  callingCode: string | null;
  currencyCode: string | null;
  currencyName: string | null;
  timezoneId: string | null;
  timezoneAbbr: string | null;
  timezoneUtcOffset: string | null;
}

export interface DomainWhoisInfo {
  domain: string;
  whoisComUrl: string;
  registrar: string | null;
  ianaId: string | null;
  registeredOn: string | null;
  expiresOn: string | null;
  updatedOn: string | null;
  status: string[];
  nameServers: string[];
  abuseEmail: string | null;
  abusePhone: string | null;
  registrantState: string | null;
  registrantCountry: string | null;
}

export interface NetworkInfo {
  asn: string | null;
  asName: string | null;
  org: string | null;
  isp: string | null;
  domain: string | null;
  announcedPrefix: string | null;
  abuseEmail: string | null;
  rir: string | null;
  whoisServer: string | null;
  whoisComUrl: string | null;
  whoisDescr: string[];
  whoisMaintainer: string | null;
  whoisTechContacts: string[];
  whoisGeofeedUrl: string | null;
  whoisRawRecord: string | null;
  domainWhois: DomainWhoisInfo | null;
  rdapHandle: string | null;
  rdapParentHandle: string | null;
  rdapName: string | null;
  rdapType: string | null;
  rdapCountry: string | null;
  rdapOrg: string | null;
  rdapAddress: string | null;
  rdapRegisteredAt: string | null;
  rdapUpdatedAt: string | null;
  rdapRemarks: string[];
  rdapUrl: string | null;
  rdapRange: string | null;
  rdapCidrs: string[];
  rdapStatus: string[];
  ptrRecords: string[];
  hostnames: string[];
  tags: string[];
}

export type PortExposure = 'standard' | 'elevated' | 'high';

export interface OpenPortEntry {
  port: number;
  protocol: string;
  service: string;
  category: string;
  exposure: PortExposure;
  note: string;
}

export interface ParsedCpe {
  raw: string;
  part: string;
  vendor: string;
  product: string;
  version: string | null;
}

export interface VulnerabilityEntry {
  cveId: string;
  year: number | null;
  nvdUrl: string;
}

export interface GreyNoiseReport {
  available: boolean;
  noise: boolean;
  riot: boolean;
  classification: 'benign' | 'malicious' | 'unknown';
  name: string | null;
  lastSeen: string | null;
  message: string;
  link: string | null;
}

export interface PulsediveReport {
  available: boolean;
  risk: string | null;
  riskRecommended: string | null;
  lastSeen: string | null;
  threats: Array<{ name: string; category: string; risk: string }>;
  feeds: Array<{ name: string; organization: string; category: string }>;
  riskFactors: Array<{ description: string; risk: string }>;
  url: string;
}

export interface CommunityFeedHit {
  feed: string;
  listed: boolean;
  detail: string;
}

export type ProviderStatus = 'live' | 'needs_key' | 'portal_only' | 'unavailable';
export type ProviderVerdict =
  | 'malicious'
  | 'suspicious'
  | 'benign'
  | 'clean'
  | 'unobserved'
  | 'unconfigured';

export interface ProviderEngineResult {
  id: string;
  name: string;
  website: string;
  lookupUrl: string;
  status: ProviderStatus;
  verdict: ProviderVerdict;
  score: string | null;
  summary: string;
  highlights: string[];
  secretName?: string;
}

export interface DnsblCheck {
  zone: string;
  provider: string;
  category: string;
  status: 'listed' | 'clean' | 'unavailable';
  responseCodes: string[];
}

export interface OtxPulseReport {
  id: string;
  name: string;
  description: string;
  author: string;
  tlp: string;
  created: string;
  modified: string;
  tags: string[];
  adversary: string | null;
  malwareFamilies: string[];
  attackIds: string[];
  targetedCountries: string[];
  industries: string[];
  indicatorCount: number;
  url: string;
}

export interface OtxValidation {
  source: string;
  name: string;
  message: string;
}

export interface ThreatIntelReports {
  providers: ProviderEngineResult[];
  pulsedive: PulsediveReport;
  communityFeeds: CommunityFeedHit[];
  greynoise: GreyNoiseReport;
  dnsbl: {
    checked: number;
    listedCount: number;
    checks: DnsblCheck[];
  };
  otx: {
    available: boolean;
    pulseCount: number;
    malwareCount: number;
    reputation: number | null;
    validations: OtxValidation[];
    pulses: OtxPulseReport[];
    otxUrl: string;
  };
}

export interface SourceStatus {
  name: string;
  ok: boolean;
  note: string;
}

export interface IpIntelligenceReport {
  ip: string;
  ipVersion: 4 | 6;
  queriedInput: string;
  resolvedFromHostname: string | null;
  isPrivateOrReserved: boolean;
  reservedRange: string | null;
  reservedReason: string | null;
  queriedAt: string;
  cached: boolean;
  verdict: ThreatVerdict;
  privacy: PrivacyDetection;
  reputation: ReputationSummary;
  geolocation: GeolocationInfo;
  network: NetworkInfo;
  openPorts: OpenPortEntry[];
  cpes: ParsedCpe[];
  vulnerabilities: VulnerabilityEntry[];
  threatReports: ThreatIntelReports;
  sources: SourceStatus[];
  // Strictly populated only when the caller holds a verified Admin session
  iocMatches?: IocMatchHit[];
  customProviderResults?: CustomProviderExecutionResult[];
  customFieldsApplied?: AppliedCustomField[];
}

export interface LookupHistoryItem {
  ip: string;
  queriedInput: string;
  countryCode: string | null;
  city: string | null;
  verdictLevel: ThreatVerdictLevel;
  verdictLabel: string;
  isVpnOrProxy: boolean;
  riskScore: number | null;
  openPortCount: number;
  pulseCount: number;
  queriedAt: string;
}

export interface ProviderQuotaInfo {
  used: number | null;
  remaining: number | null;
  limit: number | null;
  period: string | null;
  resetsAt: string | null;
  plan: string | null;
  note: string | null;
  source: 'live_api' | 'response_header' | 'tracked';
  updatedAt: string | null;
}

export interface ProviderUsageEntry {
  id: string;
  name: string;
  category: 'threat_intel' | 'geo_privacy' | 'network';
  tier: 'keyed' | 'public';
  configured: boolean;
  keyEnvVar: string | null;
  dashboardUrl: string;
  totalCalls: number;
  successCalls: number;
  errorCalls: number;
  rateLimitedCalls: number;
  avgLatencyMs: number | null;
  lastStatus: number | null;
  lastCalledAt: string | null;
  lastError: string | null;
  quota: ProviderQuotaInfo;
}

export interface LookupUsageEvent {
  ip: string;
  cached: boolean;
  upstreamCalls: number;
  durationMs: number;
  timestamp: string;
}

export interface ApiUsageSnapshot {
  generatedAt: string;
  trackingStartedAt: string;
  probedAt: string | null;
  summary: {
    totalLookups: number;
    liveLookups: number;
    cacheHits: number;
    estimatedCallsSaved: number;
    activeCacheEntries: number;
    totalOutboundCalls: number;
    totalSuccessCalls: number;
    totalErrorCalls: number;
    totalRateLimitedCalls: number;
    configuredKeyedCount: number;
    totalKeyedCount: number;
  };
  providers: ProviderUsageEntry[];
  recentLookups: LookupUsageEvent[];
}

export interface BatchLookupItemResult {
  input: string;
  ok: boolean;
  report?: IpIntelligenceReport;
  error?: string;
}

export interface BatchLookupResponse {
  total: number;
  succeeded: number;
  failed: number;
  durationMs: number;
  results: BatchLookupItemResult[];
}
