import type { ThreatVerdictLevel } from './threatIntel';

export type AccentPreset = 'obsidian' | 'cobalt' | 'emerald' | 'amber' | 'crimson';
export type TlpLevel =
  | 'TLP:CLEAR'
  | 'TLP:GREEN'
  | 'TLP:AMBER'
  | 'TLP:AMBER+STRICT'
  | 'TLP:RED';
export type PapLevel = 'PAP:WHITE' | 'PAP:GREEN' | 'PAP:AMBER' | 'PAP:RED';

export type NavTabId =
  | 'overview'
  | 'threat_reports'
  | 'provider_matrix'
  | 'network_whois'
  | 'correlated'
  | 'privacy'
  | 'api_usage'
  | 'forensics'
  | 'vuln_intel'
  | 'incident_osint'
  | 'admin';

export interface NavTabConfig {
  id: NavTabId;
  label: string;
  visible: boolean;
  order: number;
}

export interface SampleTargetConfig {
  ip: string;
  label: string;
  tag: string;
}

export interface SiteUiLabels {
  searchButtonLabel: string;
  myIpButtonLabel: string;
  samplesButtonLabel: string;
  exportJsonButtonLabel: string;
  exportCsvButtonLabel: string;
  copyMarkdownButtonLabel: string;
  refreshButtonLabel: string;
  adminButtonLabel: string;
  jsonToggleLabel: string;
  searchPlaceholder: string;
  emptyStateHeading: string;
  emptyStateBody: string;
  footerText: string;
}

export type CustomUiElementType =
  | 'callout'
  | 'button_link'
  | 'metric_card'
  | 'info_field'
  | 'heading_text'
  | 'input_field';

export type CustomUiElementPlacement =
  | 'top_bar'
  | 'home_empty'
  | 'report_top'
  | 'report_bottom'
  | 'sidebar'
  | 'footer';

export type CustomUiElementTone =
  | 'neutral'
  | 'accent'
  | 'info'
  | 'success'
  | 'warning'
  | 'danger';

export type UiIconName =
  | 'crosshair'
  | 'shield'
  | 'shield_check'
  | 'shield_alert'
  | 'radar'
  | 'globe'
  | 'activity'
  | 'terminal'
  | 'lock'
  | 'key'
  | 'eye'
  | 'flame'
  | 'cpu'
  | 'zap'
  | 'layers'
  | 'server'
  | 'search'
  | 'locate'
  | 'download'
  | 'refresh'
  | 'copy'
  | 'spreadsheet'
  | 'compass'
  | 'bell'
  | 'bookmark'
  | 'sparkles'
  | 'link'
  | 'external'
  | 'info'
  | 'check'
  | 'warning'
  | 'alert'
  | 'none';

export type ButtonRadiusPreset = 'none' | 'sm' | 'md' | 'lg' | 'full';

export interface SiteUiStyle {
  brandIcon: UiIconName;
  searchButtonIcon: UiIconName;
  myIpButtonIcon: UiIconName;
  exportJsonButtonIcon: UiIconName;
  adminButtonIcon: UiIconName;
  refreshButtonIcon: UiIconName;
  copyMarkdownButtonIcon: UiIconName;
  exportCsvButtonIcon: UiIconName;
  primaryButtonColor: string;
  primaryButtonTextColor: string;
  headerActionColor: string;
  headerActionTextColor: string;
  buttonRadius: ButtonRadiusPreset;
}

export interface CustomUiElement {
  id: string;
  type: CustomUiElementType;
  placement: CustomUiElementPlacement;
  title: string;
  content: string;
  actionLabel: string;
  actionUrl: string;
  tone: CustomUiElementTone;
  icon?: UiIconName;
  buttonColor?: string;
  visible: boolean;
  order: number;
}

export interface SiteDesignConfig {
  brandName: string;
  brandSubtitle: string;
  accentPreset: AccentPreset;
  announcementText: string;
  showAnnouncementBanner: boolean;
  showTelemetryRibbon: boolean;
  navTabs: NavTabConfig[];
  sampleTargets: SampleTargetConfig[];
  uiLabels: SiteUiLabels;
  uiStyle: SiteUiStyle;
  customElements: CustomUiElement[];
  updatedByUid?: string;
  updatedAt?: string;
}

export interface AdminUserRecord {
  uid: string;
  email: string;
  displayName: string;
  role: 'owner' | 'analyst';
  active: boolean;
  addedByUid: string;
  createdAt?: string;
  updatedAt?: string;
}

export type IocIndicatorType = 'ip' | 'cidr' | 'asn' | 'domain' | 'hash';
export type IocAction = 'block' | 'flag' | 'allow' | 'monitor';
export type IocSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface IocRuleRecord {
  id: string;
  indicator: string;
  indicatorType: IocIndicatorType;
  action: IocAction;
  severity: IocSeverity;
  tlp: TlpLevel;
  reason: string;
  ticketRef: string;
  enabled: boolean;
  createdByUid?: string;
  createdAt?: string;
  updatedAt?: string;
}

export type CustomProviderCategory =
  | 'Threat Intel'
  | 'Geo & Privacy'
  | 'Network & WHOIS'
  | 'Internal Feed';
export type CustomProviderAuthScheme = 'none' | 'bearer' | 'header' | 'query';

export interface CustomProviderRecord {
  id: string;
  name: string;
  category: CustomProviderCategory;
  urlTemplate: string;
  method: 'GET' | 'POST';
  authHeaderName: string;
  authScheme: CustomProviderAuthScheme;
  verdictPath: string;
  scorePath: string;
  summaryPath: string;
  timeoutMs: number;
  enabled: boolean;
  hasSecret?: boolean;
  secretPreview?: string | null;
  createdByUid?: string;
  createdAt?: string;
  updatedAt?: string;
}

export type CustomFieldSection = 'api' | 'security' | 'design' | 'workflow' | 'metadata';
export type CustomFieldType = 'string' | 'number' | 'boolean' | 'url' | 'secret';

export interface CustomConfigFieldRecord {
  id: string;
  key: string;
  label: string;
  section: CustomFieldSection;
  fieldType: CustomFieldType;
  value: string;
  description: string;
  includeInReports: boolean;
  enabled: boolean;
  hasSecret?: boolean;
  secretPreview?: string | null;
  createdByUid?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface TeamPolicyRecord {
  cacheTtlMinutes: number;
  redactExportsByDefault: boolean;
  enableCustomProviders: boolean;
  requireTlpBanner: boolean;
  autoFlagWatchlistMatches: boolean;
  updatedByUid?: string;
  updatedAt?: string;
}

export type SocCaseStatus = 'open' | 'in_progress' | 'contained' | 'closed';

export interface SocCaseTask {
  id: string;
  title: string;
  done: boolean;
  owner?: string;
}

export interface SocCaseRecord {
  id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  tlp: TlpLevel;
  pap: PapLevel;
  status: SocCaseStatus;
  assigneeEmail: string;
  summary: string;
  observables: string[];
  tags: string[];
  tasks: SocCaseTask[];
  createdByUid?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface AuditLogRecord {
  id: string;
  actorUid: string;
  actorEmail: string;
  action: string;
  targetType: string;
  targetId: string;
  summary: string;
  createdAt: string;
}

export interface BuiltInKeyStatus {
  envVar: string;
  providerId: string;
  providerName: string;
  configured: boolean;
  source: 'env' | 'runtime_override' | 'none';
  maskedPreview: string | null;
}

export interface AdminStatusResponse {
  admin: {
    uid: string;
    email: string;
    role: string;
  };
  builtInKeys: BuiltInKeyStatus[];
  customProviderSecrets: Record<string, { configured: boolean; maskedPreview: string | null }>;
  customFieldSecrets: Record<string, { configured: boolean; maskedPreview: string | null }>;
  policy: TeamPolicyRecord;
  activeCacheEntries: number;
  syncedCounts: {
    iocRules: number;
    customProviders: number;
    customFields: number;
    admins: number;
  };
}

export interface AdminWorkspaceSnapshot {
  status: AdminStatusResponse;
  design: SiteDesignConfig;
  policy: TeamPolicyRecord;
  iocRules: IocRuleRecord[];
  customProviders: CustomProviderRecord[];
  customFields: CustomConfigFieldRecord[];
  admins: AdminUserRecord[];
  auditLogs: AuditLogRecord[];
  cases: SocCaseRecord[];
}

export interface IocMatchHit {
  ruleId: string;
  indicator: string;
  indicatorType: IocIndicatorType;
  action: IocAction;
  severity: IocSeverity;
  tlp: TlpLevel;
  reason: string;
  ticketRef: string;
}

export interface CustomProviderExecutionResult {
  id: string;
  name: string;
  category: string;
  ok: boolean;
  statusCode: number;
  latencyMs: number;
  verdict: string | null;
  score: string | null;
  summary: string | null;
  error?: string;
}

export interface AppliedCustomField {
  key: string;
  label: string;
  section: string;
  fieldType: CustomFieldType;
  value: string;
}

export interface CveDetailRecord {
  cveId: string;
  summary: string;
  cvss: number | null;
  cvssVersion: string | null;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
  epssScore: number | null;
  epssPercentile: number | null;
  kev: boolean;
  ransomwareCampaign: boolean | null;
  publishedTime: string | null;
  references: string[];
  nvdUrl: string;
  source: string;
}

export interface IocEnrichmentReport {
  indicator: string;
  indicatorType: 'hash' | 'url' | 'domain';
  queriedAt: string;
  verdictLevel: ThreatVerdictLevel;
  verdictLabel: string;
  summary: string;
  vtStats: {
    available: boolean;
    malicious: number;
    suspicious: number;
    harmless: number;
    undetected: number;
    reputation: number | null;
    permalink: string | null;
    fileType?: string | null;
    meaningfulName?: string | null;
    signer?: string | null;
  };
  otxStats: {
    available: boolean;
    pulseCount: number;
    pulses: Array<{ id: string; name: string; created: string; tags: string[]; url: string }>;
    otxUrl: string;
  };
  dnsRecords?: {
    a: string[];
    aaaa: string[];
    mx: string[];
    txt: string[];
  };
  iocMatches?: IocMatchHit[];
}
