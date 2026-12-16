import crypto from 'node:crypto';
import type {
  AccentPreset,
  AdminStatusResponse,
  AdminUserRecord,
  AdminWorkspaceSnapshot,
  AppliedCustomField,
  AuditLogRecord,
  BuiltInKeyStatus,
  ButtonRadiusPreset,
  CustomConfigFieldRecord,
  CustomProviderExecutionResult,
  CustomProviderRecord,
  CustomUiElement,
  CustomUiElementPlacement,
  CustomUiElementTone,
  CustomUiElementType,
  IocMatchHit,
  IocRuleRecord,
  NavTabConfig,
  NavTabId,
  PapLevel,
  SiteDesignConfig,
  SiteUiLabels,
  SiteUiStyle,
  SocCaseRecord,
  SocCaseStatus,
  TeamPolicyRecord,
  TlpLevel,
  UiIconName,
} from '../src/types/admin.ts';
import { getSyncedAdminsCount, updateSyncedActiveAdmins } from './firebaseAuth.ts';
import {
  clearRuntimeKeyOverride,
  getRuntimeEnv,
  getRuntimeKeyOrigin,
  maskSecretValue,
  setRuntimeKeyOverride,
} from './runtimeEnv.ts';
import { safeOutboundFetch, validateOutboundHttpsUrl } from './ssrfGuard.ts';

export const BUILT_IN_KEY_CATALOG: Array<{
  envVar: string;
  providerId: string;
  providerName: string;
}> = [
  { envVar: 'ABUSEIPDB_API_KEY', providerId: 'abuseipdb', providerName: 'AbuseIPDB' },
  { envVar: 'VIRUSTOTAL_API_KEY', providerId: 'virustotal', providerName: 'VirusTotal' },
  { envVar: 'CRIMINALIP_API_KEY', providerId: 'criminalip', providerName: 'Criminal IP' },
  { envVar: 'IPQS_API_KEY', providerId: 'ipqs', providerName: 'IPQualityScore' },
  { envVar: 'SHODAN_API_KEY', providerId: 'shodan_api', providerName: 'Shodan API' },
  { envVar: 'CENSYS_API_ID', providerId: 'censys', providerName: 'Censys API ID (v2)' },
  { envVar: 'CENSYS_API_SECRET', providerId: 'censys', providerName: 'Censys PAT / Secret' },
  { envVar: 'GREYNOISE_API_KEY', providerId: 'greynoise', providerName: 'GreyNoise' },
  { envVar: 'OTX_API_KEY', providerId: 'otx', providerName: 'AlienVault OTX' },
  { envVar: 'GEMINI_API_KEY', providerId: 'gemini', providerName: 'AI Synthesis Engine' },
];

const ALLOWED_BUILTIN_ENV_VARS = new Set(BUILT_IN_KEY_CATALOG.map((item) => item.envVar));

const DEFAULT_TEAM_POLICY: TeamPolicyRecord = {
  cacheTtlMinutes: 5,
  redactExportsByDefault: false,
  enableCustomProviders: true,
  requireTlpBanner: false,
  autoFlagWatchlistMatches: true,
};

const DEFAULT_NAV_TABS: NavTabConfig[] = [
  { id: 'overview', label: 'Overview', visible: true, order: 0 },
  { id: 'threat_reports', label: 'Threat Intel', visible: true, order: 1 },
  { id: 'provider_matrix', label: 'Provider Matrix', visible: true, order: 2 },
  { id: 'network_whois', label: 'Network & WHOIS', visible: true, order: 3 },
  { id: 'correlated', label: 'Correlated', visible: true, order: 4 },
  { id: 'privacy', label: 'Privacy & Risk', visible: true, order: 5 },
  { id: 'vuln_intel', label: 'Nmap, Nessus & VT', visible: true, order: 6 },
  { id: 'forensics', label: 'Forensics & SIEM', visible: true, order: 7 },
  { id: 'incident_osint', label: 'TheHive & Maltego', visible: true, order: 8 },
  { id: 'api_usage', label: 'API Usage', visible: true, order: 9 },
  { id: 'admin', label: 'Admin Console', visible: true, order: 10 },
];

const DEFAULT_UI_LABELS: SiteUiLabels = {
  searchButtonLabel: 'Search IP',
  myIpButtonLabel: 'My IP',
  samplesButtonLabel: 'Samples',
  exportJsonButtonLabel: 'Export JSON',
  exportCsvButtonLabel: 'Export CSV',
  copyMarkdownButtonLabel: 'Copy Markdown',
  refreshButtonLabel: 'Refresh Live',
  adminButtonLabel: 'Admin',
  jsonToggleLabel: 'JSON',
  searchPlaceholder: 'IPv4, IPv6, or domain (e.g. 185.220.101.1)',
  emptyStateHeading:
    'Enter an IP address to inspect reputation, VPN status, and threat intelligence',
  emptyStateBody:
    'Query live geolocation, VPN/Proxy/Tor/Hosting detection, reputation risk score, open ports, CVEs, DNSBL blocklists, and multi-engine threat intelligence.',
  footerText: '',
};

const VALID_ELEMENT_TYPES: CustomUiElementType[] = [
  'callout',
  'button_link',
  'metric_card',
  'info_field',
  'heading_text',
  'input_field',
];
const VALID_ELEMENT_PLACEMENTS: CustomUiElementPlacement[] = [
  'top_bar',
  'home_empty',
  'report_top',
  'report_bottom',
  'sidebar',
  'footer',
];
const VALID_ELEMENT_TONES: CustomUiElementTone[] = [
  'neutral',
  'accent',
  'info',
  'success',
  'warning',
  'danger',
];

function sanitizeActionUrl(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim().slice(0, 300);
  if (!trimmed) return '';
  if (trimmed.startsWith('/') || trimmed.startsWith('#')) {
    return trimmed.startsWith('//') ? '' : trimmed;
  }
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:' ? parsed.toString() : '';
  } catch {
    return '';
  }
}

function normalizeUiLabels(raw: unknown, fallback: SiteUiLabels): SiteUiLabels {
  const src = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  const str = (key: keyof SiteUiLabels, maxLen: number): string => {
    const val = src[key];
    if (typeof val !== 'string') return fallback[key];
    const trimmed = val.trim().slice(0, maxLen);
    if (key === 'footerText') return trimmed;
    return trimmed || DEFAULT_UI_LABELS[key];
  };
  return {
    searchButtonLabel: str('searchButtonLabel', 40),
    myIpButtonLabel: str('myIpButtonLabel', 32),
    samplesButtonLabel: str('samplesButtonLabel', 32),
    exportJsonButtonLabel: str('exportJsonButtonLabel', 40),
    exportCsvButtonLabel: str('exportCsvButtonLabel', 40),
    copyMarkdownButtonLabel: str('copyMarkdownButtonLabel', 40),
    refreshButtonLabel: str('refreshButtonLabel', 40),
    adminButtonLabel: str('adminButtonLabel', 32),
    jsonToggleLabel: str('jsonToggleLabel', 24),
    searchPlaceholder: str('searchPlaceholder', 120),
    emptyStateHeading: str('emptyStateHeading', 180),
    emptyStateBody: str('emptyStateBody', 320),
    footerText: str('footerText', 240),
  };
}

const DEFAULT_UI_STYLE: SiteUiStyle = {
  brandIcon: 'crosshair',
  searchButtonIcon: 'none',
  myIpButtonIcon: 'locate',
  exportJsonButtonIcon: 'download',
  adminButtonIcon: 'lock',
  refreshButtonIcon: 'refresh',
  copyMarkdownButtonIcon: 'copy',
  exportCsvButtonIcon: 'spreadsheet',
  primaryButtonColor: '#0369a1',
  primaryButtonTextColor: '#ffffff',
  headerActionColor: '#0f172a',
  headerActionTextColor: '#ffffff',
  buttonRadius: 'md',
};

const VALID_ICON_NAMES: UiIconName[] = [
  'crosshair',
  'shield',
  'shield_check',
  'shield_alert',
  'radar',
  'globe',
  'activity',
  'terminal',
  'lock',
  'key',
  'eye',
  'flame',
  'cpu',
  'zap',
  'layers',
  'server',
  'search',
  'locate',
  'download',
  'refresh',
  'copy',
  'spreadsheet',
  'compass',
  'bell',
  'bookmark',
  'sparkles',
  'link',
  'external',
  'info',
  'check',
  'warning',
  'alert',
  'none',
];
const VALID_BUTTON_RADII: ButtonRadiusPreset[] = ['none', 'sm', 'md', 'lg', 'full'];
const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;

function sanitizeHexColor(raw: unknown, fallback: string): string {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  return HEX_COLOR_RE.test(trimmed) ? trimmed.toLowerCase() : fallback;
}

function sanitizeOptionalHexColor(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  return HEX_COLOR_RE.test(trimmed) ? trimmed.toLowerCase() : '';
}

function sanitizeIconName(raw: unknown, fallback: UiIconName): UiIconName {
  return VALID_ICON_NAMES.includes(raw as UiIconName) ? (raw as UiIconName) : fallback;
}

function normalizeUiStyle(raw: unknown, fallback: SiteUiStyle): SiteUiStyle {
  const src = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  return {
    brandIcon: sanitizeIconName(src.brandIcon, fallback.brandIcon),
    searchButtonIcon: sanitizeIconName(src.searchButtonIcon, fallback.searchButtonIcon),
    myIpButtonIcon: sanitizeIconName(src.myIpButtonIcon, fallback.myIpButtonIcon),
    exportJsonButtonIcon: sanitizeIconName(src.exportJsonButtonIcon, fallback.exportJsonButtonIcon),
    adminButtonIcon: sanitizeIconName(src.adminButtonIcon, fallback.adminButtonIcon),
    refreshButtonIcon: sanitizeIconName(src.refreshButtonIcon, fallback.refreshButtonIcon),
    copyMarkdownButtonIcon: sanitizeIconName(
      src.copyMarkdownButtonIcon,
      fallback.copyMarkdownButtonIcon
    ),
    exportCsvButtonIcon: sanitizeIconName(src.exportCsvButtonIcon, fallback.exportCsvButtonIcon),
    primaryButtonColor: sanitizeHexColor(src.primaryButtonColor, fallback.primaryButtonColor),
    primaryButtonTextColor: sanitizeHexColor(
      src.primaryButtonTextColor,
      fallback.primaryButtonTextColor
    ),
    headerActionColor: sanitizeHexColor(src.headerActionColor, fallback.headerActionColor),
    headerActionTextColor: sanitizeHexColor(
      src.headerActionTextColor,
      fallback.headerActionTextColor
    ),
    buttonRadius: VALID_BUTTON_RADII.includes(src.buttonRadius as ButtonRadiusPreset)
      ? (src.buttonRadius as ButtonRadiusPreset)
      : fallback.buttonRadius,
  };
}

function normalizeCustomElements(raw: unknown): CustomUiElement[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === 'object')
    .slice(0, 16)
    .map((item, idx) => {
      const type = VALID_ELEMENT_TYPES.includes(item.type as CustomUiElementType)
        ? (item.type as CustomUiElementType)
        : 'callout';
      const placement = VALID_ELEMENT_PLACEMENTS.includes(
        item.placement as CustomUiElementPlacement
      )
        ? (item.placement as CustomUiElementPlacement)
        : 'report_top';
      const tone = VALID_ELEMENT_TONES.includes(item.tone as CustomUiElementTone)
        ? (item.tone as CustomUiElementTone)
        : 'neutral';
      const rawId = typeof item.id === 'string' ? item.id.replace(/[^a-zA-Z0-9_-]/g, '') : '';
      return {
        id: rawId.slice(0, 48) || `block_${idx + 1}`,
        type,
        placement,
        title: typeof item.title === 'string' ? item.title.trim().slice(0, 80) : '',
        content: typeof item.content === 'string' ? item.content.trim().slice(0, 320) : '',
        actionLabel:
          typeof item.actionLabel === 'string' ? item.actionLabel.trim().slice(0, 40) : '',
        actionUrl: sanitizeActionUrl(item.actionUrl),
        tone,
        icon: sanitizeIconName(item.icon, 'none'),
        buttonColor: sanitizeOptionalHexColor(item.buttonColor),
        visible: typeof item.visible === 'boolean' ? item.visible : true,
        order: typeof item.order === 'number' && Number.isFinite(item.order) ? item.order : idx,
      };
    })
    .sort((a, b) => a.order - b.order);
}

const DEFAULT_SITE_DESIGN: SiteDesignConfig = {
  brandName: 'MY - TI',
  brandSubtitle: 'Cyber Threat Intelligence, Forensics & Incident Workbench',
  accentPreset: 'obsidian',
  announcementText: '',
  showAnnouncementBanner: false,
  showTelemetryRibbon: true,
  navTabs: DEFAULT_NAV_TABS,
  sampleTargets: [
    { ip: '1.1.1.1', label: '1.1.1.1', tag: 'Cloudflare' },
    { ip: '8.8.8.8', label: '8.8.8.8', tag: 'Google DNS' },
    { ip: '185.220.101.1', label: '185.220.101.1', tag: 'Tor Exit' },
    { ip: '193.32.126.66', label: '193.32.126.66', tag: 'Sample Host' },
  ],
  uiLabels: DEFAULT_UI_LABELS,
  uiStyle: DEFAULT_UI_STYLE,
  customElements: [],
};

const VALID_ACCENT_PRESETS: AccentPreset[] = ['obsidian', 'cobalt', 'emerald', 'amber', 'crimson'];
const VALID_TLP_LEVELS: TlpLevel[] = ['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED'];
const VALID_PAP_LEVELS: PapLevel[] = ['PAP:WHITE', 'PAP:GREEN', 'PAP:AMBER', 'PAP:RED'];
const VALID_NAV_IDS: NavTabId[] = DEFAULT_NAV_TABS.map((t) => t.id);

let activeSiteDesign: SiteDesignConfig = {
  ...DEFAULT_SITE_DESIGN,
  navTabs: DEFAULT_NAV_TABS.map((t) => ({ ...t })),
  sampleTargets: DEFAULT_SITE_DESIGN.sampleTargets.map((s) => ({ ...s })),
  uiLabels: { ...DEFAULT_UI_LABELS },
  uiStyle: { ...DEFAULT_UI_STYLE },
  customElements: [],
};
let activePolicy: TeamPolicyRecord = { ...DEFAULT_TEAM_POLICY };
let syncedIocRules: IocRuleRecord[] = [];
let syncedCustomProviders: CustomProviderRecord[] = [];
let syncedCustomFields: CustomConfigFieldRecord[] = [];
let syncedAdminUsers: AdminUserRecord[] = [];
let serverAuditLogs: AuditLogRecord[] = [];
let serverSocCases: SocCaseRecord[] = [];

// Write-only server runtime secrets (never serialized out in plaintext)
const customProviderSecrets = new Map<string, string>();
const customFieldSecrets = new Map<string, string>();

// Runtime telemetry for dynamic custom providers
const customProviderTelemetry = new Map<
  string,
  {
    totalCalls: number;
    successCalls: number;
    errorCalls: number;
    totalLatencyMs: number;
    lastStatus: number | null;
    lastCalledAt: string | null;
    lastError: string | null;
  }
>();

export function getTeamPolicy(): TeamPolicyRecord {
  return { ...activePolicy };
}

export function getTeamCacheTtlMs(): number {
  const mins = Math.max(1, Math.min(1440, activePolicy.cacheTtlMinutes || 5));
  return mins * 60 * 1000;
}

export function getAllRegisteredSecretValues(): string[] {
  const values: string[] = [];
  for (const item of BUILT_IN_KEY_CATALOG) {
    const val = getRuntimeEnv(item.envVar);
    if (val && val.length >= 6) values.push(val);
  }
  for (const val of customProviderSecrets.values()) {
    if (val && val.length >= 6) values.push(val);
  }
  for (const val of customFieldSecrets.values()) {
    if (val && val.length >= 6) values.push(val);
  }
  return values;
}

export function applyAdminSecretsMutation(payload: {
  builtInKeys?: Record<string, string | null>;
  customProviderSecrets?: Record<string, string | null>;
  customFieldSecrets?: Record<string, string | null>;
}): { updated: number; cleared: number } {
  let updated = 0;
  let cleared = 0;

  if (payload.builtInKeys && typeof payload.builtInKeys === 'object') {
    for (const [envVar, rawVal] of Object.entries(payload.builtInKeys)) {
      if (!ALLOWED_BUILTIN_ENV_VARS.has(envVar)) continue;
      if (rawVal === null || rawVal === '') {
        clearRuntimeKeyOverride(envVar);
        cleared += 1;
      } else if (typeof rawVal === 'string') {
        const cleaned = rawVal.trim();
        if (cleaned.length > 512) {
          throw new Error(`API key for ${envVar} exceeds maximum allowed length.`);
        }
        setRuntimeKeyOverride(envVar, cleaned);
        updated += 1;
      }
    }
  }

  if (payload.customProviderSecrets && typeof payload.customProviderSecrets === 'object') {
    for (const [providerId, rawVal] of Object.entries(payload.customProviderSecrets)) {
      if (!/^[a-zA-Z0-9_\-]{1,128}$/.test(providerId)) continue;
      if (rawVal === null || rawVal === '') {
        customProviderSecrets.delete(providerId);
        cleared += 1;
      } else if (typeof rawVal === 'string') {
        const cleaned = rawVal.trim();
        if (cleaned.length > 512) {
          throw new Error('Custom provider secret exceeds maximum allowed length.');
        }
        customProviderSecrets.set(providerId, cleaned);
        updated += 1;
      }
    }
  }

  if (payload.customFieldSecrets && typeof payload.customFieldSecrets === 'object') {
    for (const [fieldKey, rawVal] of Object.entries(payload.customFieldSecrets)) {
      if (!/^[a-zA-Z0-9_.\-]{1,64}$/.test(fieldKey)) continue;
      if (rawVal === null || rawVal === '') {
        customFieldSecrets.delete(fieldKey);
        cleared += 1;
      } else if (typeof rawVal === 'string') {
        const cleaned = rawVal.trim();
        if (cleaned.length > 512) {
          throw new Error(`Custom secret field ${fieldKey} exceeds maximum allowed length.`);
        }
        customFieldSecrets.set(fieldKey, cleaned);
        updated += 1;
      }
    }
  }

  return { updated, cleared };
}

export async function syncAdminConfigurationState(payload: {
  policy?: Partial<TeamPolicyRecord>;
  iocRules?: unknown[];
  customProviders?: unknown[];
  customFields?: unknown[];
  admins?: unknown[];
}): Promise<void> {
  if (payload.policy && typeof payload.policy === 'object') {
    const p = payload.policy;
    const ttl =
      typeof p.cacheTtlMinutes === 'number' && Number.isFinite(p.cacheTtlMinutes)
        ? Math.max(1, Math.min(1440, Math.round(p.cacheTtlMinutes)))
        : activePolicy.cacheTtlMinutes;
    activePolicy = {
      cacheTtlMinutes: ttl,
      redactExportsByDefault:
        typeof p.redactExportsByDefault === 'boolean'
          ? p.redactExportsByDefault
          : activePolicy.redactExportsByDefault,
      enableCustomProviders:
        typeof p.enableCustomProviders === 'boolean'
          ? p.enableCustomProviders
          : activePolicy.enableCustomProviders,
      requireTlpBanner:
        typeof p.requireTlpBanner === 'boolean'
          ? p.requireTlpBanner
          : activePolicy.requireTlpBanner,
      autoFlagWatchlistMatches:
        typeof p.autoFlagWatchlistMatches === 'boolean'
          ? p.autoFlagWatchlistMatches
          : activePolicy.autoFlagWatchlistMatches,
    };
  }

  if (Array.isArray(payload.iocRules)) {
    const validRules: IocRuleRecord[] = [];
    for (const raw of payload.iocRules.slice(0, 500)) {
      if (!raw || typeof raw !== 'object') continue;
      const r = raw as Record<string, unknown>;
      if (typeof r.id !== 'string' || typeof r.indicator !== 'string') continue;
      const indicatorType = r.indicatorType;
      const action = r.action;
      const severity = r.severity;
      const tlp = r.tlp;
      if (
        !['ip', 'cidr', 'asn', 'domain', 'hash'].includes(String(indicatorType)) ||
        !['block', 'flag', 'allow', 'monitor'].includes(String(action)) ||
        !['critical', 'high', 'medium', 'low', 'info'].includes(String(severity))
      ) {
        continue;
      }
      validRules.push({
        id: r.id.slice(0, 128),
        indicator: r.indicator.trim().slice(0, 160),
        indicatorType: indicatorType as IocRuleRecord['indicatorType'],
        action: action as IocActionType,
        severity: severity as IocRuleRecord['severity'],
        tlp: (['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED'].includes(
          String(tlp)
        )
          ? tlp
          : 'TLP:AMBER') as IocRuleRecord['tlp'],
        reason: typeof r.reason === 'string' ? r.reason.slice(0, 300) : '',
        ticketRef: typeof r.ticketRef === 'string' ? r.ticketRef.slice(0, 64) : '',
        enabled: r.enabled !== false,
      });
    }
    syncedIocRules = validRules;
  }

  if (Array.isArray(payload.customProviders)) {
    const validProviders: CustomProviderRecord[] = [];
    for (const raw of payload.customProviders.slice(0, 40)) {
      if (!raw || typeof raw !== 'object') continue;
      const p = raw as Record<string, unknown>;
      if (typeof p.id !== 'string' || typeof p.name !== 'string' || typeof p.urlTemplate !== 'string') {
        continue;
      }
      // Verify SSRF safety on the URL template host using a benign placeholder IP
      const testRendered = p.urlTemplate.replace(/\{ip\}/gi, '1.1.1.1');
      try {
        await validateOutboundHttpsUrl(testRendered);
      } catch {
        continue;
      }
      validProviders.push({
        id: p.id.slice(0, 128),
        name: p.name.trim().slice(0, 64),
        category: (
          ['Threat Intel', 'Geo & Privacy', 'Network & WHOIS', 'Internal Feed'].includes(
            String(p.category)
          )
            ? p.category
            : 'Threat Intel'
        ) as CustomProviderRecord['category'],
        urlTemplate: p.urlTemplate.trim().slice(0, 400),
        method: p.method === 'POST' ? 'POST' : 'GET',
        authHeaderName: typeof p.authHeaderName === 'string' ? p.authHeaderName.slice(0, 64) : '',
        authScheme: (
          ['none', 'bearer', 'header', 'query'].includes(String(p.authScheme))
            ? p.authScheme
            : 'none'
        ) as CustomProviderRecord['authScheme'],
        verdictPath: typeof p.verdictPath === 'string' ? p.verdictPath.slice(0, 120) : '',
        scorePath: typeof p.scorePath === 'string' ? p.scorePath.slice(0, 120) : '',
        summaryPath: typeof p.summaryPath === 'string' ? p.summaryPath.slice(0, 120) : '',
        timeoutMs:
          typeof p.timeoutMs === 'number' && Number.isFinite(p.timeoutMs)
            ? Math.max(500, Math.min(15_000, Math.round(p.timeoutMs)))
            : 5000,
        enabled: p.enabled !== false,
      });
    }
    syncedCustomProviders = validProviders;
  }

  if (Array.isArray(payload.customFields)) {
    const validFields: CustomConfigFieldRecord[] = [];
    for (const raw of payload.customFields.slice(0, 100)) {
      if (!raw || typeof raw !== 'object') continue;
      const f = raw as Record<string, unknown>;
      if (typeof f.id !== 'string' || typeof f.key !== 'string' || typeof f.label !== 'string') {
        continue;
      }
      const fieldType = ['string', 'number', 'boolean', 'url', 'secret'].includes(
        String(f.fieldType)
      )
        ? (f.fieldType as CustomConfigFieldRecord['fieldType'])
        : 'string';
      validFields.push({
        id: f.id.slice(0, 128),
        key: f.key.trim().slice(0, 64),
        label: f.label.trim().slice(0, 80),
        section: (
          ['api', 'security', 'design', 'workflow', 'metadata'].includes(String(f.section))
            ? f.section
            : 'metadata'
        ) as CustomConfigFieldRecord['section'],
        fieldType,
        // Never hold plaintext value inside metadata if type === 'secret'
        value: fieldType === 'secret' ? '' : typeof f.value === 'string' ? f.value.slice(0, 500) : '',
        description: typeof f.description === 'string' ? f.description.slice(0, 200) : '',
        includeInReports: Boolean(f.includeInReports),
        enabled: f.enabled !== false,
      });
    }
    syncedCustomFields = validFields;
  }

  if (Array.isArray(payload.admins)) {
    const normalizedAdmins: Array<{
      uid: string;
      email: string;
      role: 'owner' | 'analyst';
      active: boolean;
    }> = [];
    for (const raw of payload.admins.slice(0, 100)) {
      if (!raw || typeof raw !== 'object') continue;
      const a = raw as Partial<AdminUserRecord>;
      if (typeof a.uid === 'string' && typeof a.email === 'string') {
        normalizedAdmins.push({
          uid: a.uid.trim(),
          email: a.email.trim().toLowerCase(),
          role: a.role === 'owner' ? 'owner' : 'analyst',
          active: a.active !== false,
        });
      }
    }
    updateSyncedActiveAdmins(normalizedAdmins);
  }
}

type IocActionType = IocRuleRecord['action'];

function ipv4ToUint32(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    num = (num << 8) | octet;
  }
  return num >>> 0;
}

function matchIpv4Cidr(ip: string, cidr: string): boolean {
  const slashIdx = cidr.indexOf('/');
  if (slashIdx <= 0) return false;
  const networkStr = cidr.slice(0, slashIdx).trim();
  const prefixLen = Number(cidr.slice(slashIdx + 1).trim());
  if (!Number.isInteger(prefixLen) || prefixLen < 0 || prefixLen > 32) return false;
  const ipNum = ipv4ToUint32(ip);
  const netNum = ipv4ToUint32(networkStr);
  if (ipNum === null || netNum === null) return false;
  if (prefixLen === 0) return true;
  const mask = (~0 << (32 - prefixLen)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

export function evaluateIocRulesForTarget(input: {
  ip?: string | null;
  hostname?: string | null;
  asn?: string | null;
  hash?: string | null;
}): IocMatchHit[] {
  const matches: IocMatchHit[] = [];
  const ipNorm = input.ip?.trim().toLowerCase() ?? '';
  const hostNorm = input.hostname?.trim().toLowerCase().replace(/\.$/, '') ?? '';
  const asnDigits = input.asn ? input.asn.replace(/[^0-9]/g, '') : '';
  const hashNorm = input.hash?.trim().toLowerCase() ?? '';

  for (const rule of syncedIocRules) {
    if (!rule.enabled) continue;
    const ind = rule.indicator.trim().toLowerCase();
    if (!ind) continue;

    let hit = false;
    if (rule.indicatorType === 'ip' && ipNorm && ind === ipNorm) {
      hit = true;
    } else if (rule.indicatorType === 'cidr' && ipNorm && !ipNorm.includes(':')) {
      hit = matchIpv4Cidr(ipNorm, ind);
    } else if (rule.indicatorType === 'asn' && asnDigits) {
      const ruleAsnDigits = ind.replace(/[^0-9]/g, '');
      hit = Boolean(ruleAsnDigits && ruleAsnDigits === asnDigits);
    } else if (rule.indicatorType === 'domain' && hostNorm) {
      const domainClean = ind.replace(/\.$/, '');
      hit = hostNorm === domainClean || hostNorm.endsWith(`.${domainClean}`);
    } else if (rule.indicatorType === 'hash' && hashNorm && ind === hashNorm) {
      hit = true;
    }

    if (hit) {
      matches.push({
        ruleId: rule.id,
        indicator: rule.indicator,
        indicatorType: rule.indicatorType,
        action: rule.action,
        severity: rule.severity,
        tlp: rule.tlp,
        reason: rule.reason,
        ticketRef: rule.ticketRef,
      });
    }
  }
  return matches;
}

export function getAppliedNonSecretCustomFields(): AppliedCustomField[] {
  return syncedCustomFields
    .filter((f) => f.enabled && f.fieldType !== 'secret' && f.includeInReports)
    .map((f) => ({
      key: f.key,
      label: f.label,
      section: f.section,
      fieldType: f.fieldType,
      value: f.value,
    }));
}

function extractJsonPath(root: unknown, dotPath: string): string | null {
  const pathClean = dotPath.trim();
  if (!pathClean || !root || typeof root !== 'object') return null;
  const parts = pathClean.split('.').filter(Boolean);
  let cursor: unknown = root;
  for (const seg of parts) {
    if (seg === '__proto__' || seg === 'constructor' || seg === 'prototype') {
      return null;
    }
    if (Array.isArray(cursor)) {
      const idx = Number(seg);
      if (!Number.isInteger(idx) || idx < 0 || idx >= cursor.length) return null;
      cursor = cursor[idx];
    } else if (cursor && typeof cursor === 'object') {
      if (!Object.prototype.hasOwnProperty.call(cursor, seg)) return null;
      cursor = (cursor as Record<string, unknown>)[seg];
    } else {
      return null;
    }
  }
  if (cursor === null || cursor === undefined) return null;
  if (typeof cursor === 'string' || typeof cursor === 'number' || typeof cursor === 'boolean') {
    return String(cursor).slice(0, 200);
  }
  return null;
}

export async function executeSingleCustomProvider(
  provider: CustomProviderRecord,
  ip: string,
  overrideSecret?: string
): Promise<CustomProviderExecutionResult> {
  const secret =
    typeof overrideSecret === 'string' && overrideSecret.trim()
      ? overrideSecret.trim()
      : customProviderSecrets.get(provider.id) ?? '';

  const encodedIp = encodeURIComponent(ip.trim());
  let targetUrl = provider.urlTemplate.replace(/\{ip\}/gi, encodedIp);
  const headers: Record<string, string> = {};

  if (provider.authScheme !== 'none' && !secret) {
    return {
      id: provider.id,
      name: provider.name,
      category: provider.category,
      ok: false,
      statusCode: 0,
      latencyMs: 0,
      verdict: null,
      score: null,
      summary: null,
      error: 'Authentication secret is not configured in server runtime memory.',
    };
  }

  if (provider.authScheme === 'bearer') {
    headers.Authorization = `Bearer ${secret}`;
  } else if (provider.authScheme === 'header') {
    const headerName = provider.authHeaderName.trim() || 'X-API-Key';
    headers[headerName] = secret;
  } else if (provider.authScheme === 'query') {
    const paramName = provider.authHeaderName.trim() || 'apikey';
    const u = new URL(targetUrl);
    u.searchParams.set(paramName, secret);
    targetUrl = u.toString();
  }

  const telemetry = customProviderTelemetry.get(provider.id) ?? {
    totalCalls: 0,
    successCalls: 0,
    errorCalls: 0,
    totalLatencyMs: 0,
    lastStatus: null,
    lastCalledAt: null,
    lastError: null,
  };
  customProviderTelemetry.set(provider.id, telemetry);

  try {
    const res = await safeOutboundFetch(targetUrl, {
      method: provider.method,
      headers,
      body: provider.method === 'POST' ? JSON.stringify({ indicator: ip.trim() }) : undefined,
      timeoutMs: provider.timeoutMs,
    });

    telemetry.totalCalls += 1;
    telemetry.totalLatencyMs += res.latencyMs;
    telemetry.lastStatus = res.status;
    telemetry.lastCalledAt = new Date().toISOString();

    if (!res.ok) {
      telemetry.errorCalls += 1;
      telemetry.lastError = `HTTP ${res.status}`;
      return {
        id: provider.id,
        name: provider.name,
        category: provider.category,
        ok: false,
        statusCode: res.status,
        latencyMs: res.latencyMs,
        verdict: null,
        score: null,
        summary: null,
        error: `Upstream returned HTTP ${res.status}`,
      };
    }

    telemetry.successCalls += 1;
    telemetry.lastError = null;

    let parsedJson: unknown = null;
    try {
      parsedJson = JSON.parse(res.text);
    } catch {
      parsedJson = null;
    }

    const verdict = extractJsonPath(parsedJson, provider.verdictPath);
    const score = extractJsonPath(parsedJson, provider.scorePath);
    const summary =
      extractJsonPath(parsedJson, provider.summaryPath) ??
      (parsedJson ? 'Custom HTTP API responded with structured JSON.' : `HTTP ${res.status} text payload`);

    return {
      id: provider.id,
      name: provider.name,
      category: provider.category,
      ok: true,
      statusCode: res.status,
      latencyMs: res.latencyMs,
      verdict,
      score,
      summary,
    };
  } catch (err) {
    telemetry.totalCalls += 1;
    telemetry.errorCalls += 1;
    telemetry.lastCalledAt = new Date().toISOString();
    const safeMsg = err instanceof Error ? err.message : 'Request failed';
    telemetry.lastError = safeMsg;
    return {
      id: provider.id,
      name: provider.name,
      category: provider.category,
      ok: false,
      statusCode: 0,
      latencyMs: 0,
      verdict: null,
      score: null,
      summary: null,
      error: safeMsg,
    };
  }
}

export async function runCustomProvidersForIp(
  ip: string
): Promise<CustomProviderExecutionResult[]> {
  if (!activePolicy.enableCustomProviders) return [];
  const enabled = syncedCustomProviders.filter((p) => p.enabled).slice(0, 8);
  if (enabled.length === 0) return [];
  return Promise.all(enabled.map((p) => executeSingleCustomProvider(p, ip)));
}

export function getCustomProvidersForUsageSnapshot(): Array<{
  id: string;
  name: string;
  configured: boolean;
  totalCalls: number;
  successCalls: number;
  errorCalls: number;
  avgLatencyMs: number | null;
  lastStatus: number | null;
  lastCalledAt: string | null;
  lastError: string | null;
  urlTemplate: string;
}> {
  return syncedCustomProviders
    .filter((p) => p.enabled)
    .map((p) => {
      const stats = customProviderTelemetry.get(p.id);
      const hasSecret =
        p.authScheme === 'none' || Boolean(customProviderSecrets.get(p.id));
      return {
        id: `custom_${p.id}`,
        name: p.name,
        configured: hasSecret,
        totalCalls: stats?.totalCalls ?? 0,
        successCalls: stats?.successCalls ?? 0,
        errorCalls: stats?.errorCalls ?? 0,
        avgLatencyMs:
          stats && stats.totalCalls > 0
            ? Math.round(stats.totalLatencyMs / stats.totalCalls)
            : null,
        lastStatus: stats?.lastStatus ?? null,
        lastCalledAt: stats?.lastCalledAt ?? null,
        lastError: stats?.lastError ?? null,
        urlTemplate: p.urlTemplate,
      };
    });
}

export function recordServerAuditLog(entry: {
  actorUid: string;
  actorEmail: string;
  action: string;
  targetType: string;
  targetId: string;
  summary: string;
}): AuditLogRecord {
  const item: AuditLogRecord = {
    id: `log-${crypto.randomUUID().slice(0, 12)}`,
    actorUid: entry.actorUid.slice(0, 128),
    actorEmail: entry.actorEmail.toLowerCase().slice(0, 160),
    action: entry.action.slice(0, 64),
    targetType: entry.targetType.slice(0, 48),
    targetId: entry.targetId.slice(0, 128),
    summary: entry.summary.slice(0, 240),
    createdAt: new Date().toISOString(),
  };
  serverAuditLogs = [item, ...serverAuditLogs].slice(0, 200);
  return item;
}

export function getPublicSiteDesign(): SiteDesignConfig {
  return {
    ...activeSiteDesign,
    navTabs: activeSiteDesign.navTabs.map((t) => ({ ...t })),
    sampleTargets: activeSiteDesign.sampleTargets.map((s) => ({ ...s })),
    uiLabels: { ...activeSiteDesign.uiLabels },
    uiStyle: { ...activeSiteDesign.uiStyle },
    customElements: activeSiteDesign.customElements.map((e) => ({ ...e })),
  };
}

export function updatePublicSiteDesign(
  raw: Partial<SiteDesignConfig>,
  actor: { uid: string; email: string }
): SiteDesignConfig {
  const brandName =
    typeof raw.brandName === 'string' && raw.brandName.trim()
      ? raw.brandName.trim().slice(0, 64)
      : activeSiteDesign.brandName;
  const brandSubtitle =
    typeof raw.brandSubtitle === 'string'
      ? raw.brandSubtitle.trim().slice(0, 140)
      : activeSiteDesign.brandSubtitle;
  const accentPreset: AccentPreset = VALID_ACCENT_PRESETS.includes(raw.accentPreset as AccentPreset)
    ? (raw.accentPreset as AccentPreset)
    : activeSiteDesign.accentPreset;
  const announcementText =
    typeof raw.announcementText === 'string'
      ? raw.announcementText.trim().slice(0, 240)
      : activeSiteDesign.announcementText;

  let navTabs = activeSiteDesign.navTabs;
  if (Array.isArray(raw.navTabs) && raw.navTabs.length > 0) {
    const incomingMap = new Map<string, Partial<NavTabConfig>>();
    for (const t of raw.navTabs.slice(0, 12)) {
      if (t && typeof t.id === 'string' && VALID_NAV_IDS.includes(t.id)) {
        incomingMap.set(t.id, t);
      }
    }
    navTabs = DEFAULT_NAV_TABS.map((defTab) => {
      const ov = incomingMap.get(defTab.id);
      if (!ov) return { ...defTab };
      return {
        id: defTab.id,
        label:
          typeof ov.label === 'string' && ov.label.trim()
            ? ov.label.trim().slice(0, 32)
            : defTab.label,
        visible: defTab.id === 'admin' ? true : typeof ov.visible === 'boolean' ? ov.visible : defTab.visible,
        order: typeof ov.order === 'number' && Number.isFinite(ov.order) ? ov.order : defTab.order,
      };
    }).sort((a, b) => a.order - b.order);
  }

  let sampleTargets = activeSiteDesign.sampleTargets;
  if (Array.isArray(raw.sampleTargets)) {
    sampleTargets = raw.sampleTargets
      .filter((s) => s && typeof s.ip === 'string' && s.ip.trim())
      .slice(0, 8)
      .map((s) => ({
        ip: s.ip.trim().slice(0, 64),
        label: (s.label || s.ip).trim().slice(0, 32),
        tag: (s.tag || 'Target').trim().slice(0, 24),
      }));
  }

  const uiLabels = raw.uiLabels
    ? normalizeUiLabels(raw.uiLabels, activeSiteDesign.uiLabels)
    : activeSiteDesign.uiLabels;
  const uiStyle = raw.uiStyle
    ? normalizeUiStyle(raw.uiStyle, activeSiteDesign.uiStyle)
    : activeSiteDesign.uiStyle;
  const customElements = Array.isArray(raw.customElements)
    ? normalizeCustomElements(raw.customElements)
    : activeSiteDesign.customElements;

  activeSiteDesign = {
    brandName,
    brandSubtitle,
    accentPreset,
    announcementText,
    showAnnouncementBanner:
      typeof raw.showAnnouncementBanner === 'boolean'
        ? raw.showAnnouncementBanner
        : activeSiteDesign.showAnnouncementBanner,
    showTelemetryRibbon:
      typeof raw.showTelemetryRibbon === 'boolean'
        ? raw.showTelemetryRibbon
        : activeSiteDesign.showTelemetryRibbon,
    navTabs,
    sampleTargets,
    uiLabels,
    uiStyle,
    customElements,
    updatedByUid: actor.uid,
    updatedAt: new Date().toISOString(),
  };

  recordServerAuditLog({
    actorUid: actor.uid,
    actorEmail: actor.email,
    action: 'UPDATE_SITE_DESIGN',
    targetType: 'site_settings',
    targetId: 'design',
    summary: `Updated site branding (${activeSiteDesign.brandName}), accent (${activeSiteDesign.accentPreset}), ${activeSiteDesign.customElements.length} custom blocks & labels`,
  });

  return getPublicSiteDesign();
}

export function updateServerTeamPolicy(
  raw: Partial<TeamPolicyRecord>,
  actor: { uid: string; email: string }
): TeamPolicyRecord {
  const ttl =
    typeof raw.cacheTtlMinutes === 'number' && Number.isFinite(raw.cacheTtlMinutes)
      ? Math.max(1, Math.min(1440, Math.round(raw.cacheTtlMinutes)))
      : activePolicy.cacheTtlMinutes;
  activePolicy = {
    cacheTtlMinutes: ttl,
    redactExportsByDefault:
      typeof raw.redactExportsByDefault === 'boolean'
        ? raw.redactExportsByDefault
        : activePolicy.redactExportsByDefault,
    enableCustomProviders:
      typeof raw.enableCustomProviders === 'boolean'
        ? raw.enableCustomProviders
        : activePolicy.enableCustomProviders,
    requireTlpBanner:
      typeof raw.requireTlpBanner === 'boolean'
        ? raw.requireTlpBanner
        : activePolicy.requireTlpBanner,
    autoFlagWatchlistMatches:
      typeof raw.autoFlagWatchlistMatches === 'boolean'
        ? raw.autoFlagWatchlistMatches
        : activePolicy.autoFlagWatchlistMatches,
    updatedByUid: actor.uid,
    updatedAt: new Date().toISOString(),
  };

  recordServerAuditLog({
    actorUid: actor.uid,
    actorEmail: actor.email,
    action: 'UPDATE_TEAM_POLICY',
    targetType: 'team_policy',
    targetId: 'default',
    summary: `Updated SOC policy (cacheTtl=${activePolicy.cacheTtlMinutes}m, redact=${activePolicy.redactExportsByDefault})`,
  });

  return getTeamPolicy();
}

export function upsertServerIocRule(
  raw: Partial<IocRuleRecord>,
  actor: { uid: string; email: string },
  existingId?: string
): IocRuleRecord {
  const targetId = existingId && /^[a-zA-Z0-9_\-]{1,128}$/.test(existingId) ? existingId : null;
  const existing = targetId ? syncedIocRules.find((r) => r.id === targetId) : undefined;

  const indicator =
    typeof raw.indicator === 'string' && raw.indicator.trim()
      ? raw.indicator.trim().slice(0, 160)
      : existing?.indicator ?? '';
  if (!indicator) {
    throw new Error('IOC indicator is required.');
  }

  const indicatorType = ['ip', 'cidr', 'asn', 'domain', 'hash'].includes(String(raw.indicatorType))
    ? (raw.indicatorType as IocRuleRecord['indicatorType'])
    : existing?.indicatorType ?? 'ip';
  const action = ['block', 'flag', 'allow', 'monitor'].includes(String(raw.action))
    ? (raw.action as IocActionType)
    : existing?.action ?? 'flag';
  const severity = ['critical', 'high', 'medium', 'low', 'info'].includes(String(raw.severity))
    ? (raw.severity as IocRuleRecord['severity'])
    : existing?.severity ?? 'medium';
  const tlp = VALID_TLP_LEVELS.includes(raw.tlp as TlpLevel)
    ? (raw.tlp as TlpLevel)
    : existing?.tlp ?? 'TLP:AMBER';

  const now = new Date().toISOString();
  const next: IocRuleRecord = {
    id: existing?.id ?? targetId ?? `ioc-${crypto.randomUUID().slice(0, 12)}`,
    indicator,
    indicatorType,
    action,
    severity,
    tlp,
    reason: typeof raw.reason === 'string' ? raw.reason.trim().slice(0, 300) : existing?.reason ?? '',
    ticketRef:
      typeof raw.ticketRef === 'string' ? raw.ticketRef.trim().slice(0, 64) : existing?.ticketRef ?? '',
    enabled: typeof raw.enabled === 'boolean' ? raw.enabled : existing?.enabled ?? true,
    createdByUid: existing?.createdByUid ?? actor.uid,
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
  };

  syncedIocRules = [next, ...syncedIocRules.filter((r) => r.id !== next.id)].slice(0, 500);
  recordServerAuditLog({
    actorUid: actor.uid,
    actorEmail: actor.email,
    action: existing ? 'UPDATE_IOC_RULE' : 'CREATE_IOC_RULE',
    targetType: 'ioc_rule',
    targetId: next.id,
    summary: `${existing ? 'Updated' : 'Added'} IOC rule ${next.indicatorType}:${next.indicator} (${next.action}/${next.severity})`,
  });
  return next;
}

export function deleteServerIocRule(id: string, actor: { uid: string; email: string }): boolean {
  const target = syncedIocRules.find((r) => r.id === id);
  if (!target) return false;
  syncedIocRules = syncedIocRules.filter((r) => r.id !== id);
  recordServerAuditLog({
    actorUid: actor.uid,
    actorEmail: actor.email,
    action: 'DELETE_IOC_RULE',
    targetType: 'ioc_rule',
    targetId: id,
    summary: `Removed IOC rule ${target.indicatorType}:${target.indicator}`,
  });
  return true;
}

export async function upsertServerCustomProvider(
  raw: Partial<CustomProviderRecord>,
  actor: { uid: string; email: string },
  existingId?: string,
  secret?: string
): Promise<CustomProviderRecord> {
  const targetId = existingId && /^[a-zA-Z0-9_\-]{1,128}$/.test(existingId) ? existingId : null;
  const existing = targetId ? syncedCustomProviders.find((p) => p.id === targetId) : undefined;

  const name = typeof raw.name === 'string' ? raw.name.trim().slice(0, 64) : existing?.name ?? '';
  const urlTemplate =
    typeof raw.urlTemplate === 'string' ? raw.urlTemplate.trim().slice(0, 400) : existing?.urlTemplate ?? '';
  if (!name || !urlTemplate) {
    throw new Error('Provider name and HTTPS URL template are required.');
  }

  const testRendered = urlTemplate.replace(/\{ip\}/gi, '1.1.1.1');
  await validateOutboundHttpsUrl(testRendered);

  const id = existing?.id ?? targetId ?? `cp-${crypto.randomUUID().slice(0, 12)}`;
  if (typeof secret === 'string' && secret.trim()) {
    const cleaned = secret.trim();
    if (cleaned.length > 512) {
      throw new Error('Custom provider secret exceeds maximum allowed length.');
    }
    customProviderSecrets.set(id, cleaned);
  }

  const now = new Date().toISOString();
  const next: CustomProviderRecord = {
    id,
    name,
    category: ['Threat Intel', 'Geo & Privacy', 'Network & WHOIS', 'Internal Feed'].includes(
      String(raw.category)
    )
      ? (raw.category as CustomProviderRecord['category'])
      : existing?.category ?? 'Threat Intel',
    urlTemplate,
    method: raw.method === 'POST' ? 'POST' : existing?.method ?? 'GET',
    authHeaderName:
      typeof raw.authHeaderName === 'string'
        ? raw.authHeaderName.trim().slice(0, 64)
        : existing?.authHeaderName ?? '',
    authScheme: ['none', 'bearer', 'header', 'query'].includes(String(raw.authScheme))
      ? (raw.authScheme as CustomProviderRecord['authScheme'])
      : existing?.authScheme ?? 'none',
    verdictPath:
      typeof raw.verdictPath === 'string'
        ? raw.verdictPath.trim().slice(0, 120)
        : existing?.verdictPath ?? '',
    scorePath:
      typeof raw.scorePath === 'string'
        ? raw.scorePath.trim().slice(0, 120)
        : existing?.scorePath ?? '',
    summaryPath:
      typeof raw.summaryPath === 'string'
        ? raw.summaryPath.trim().slice(0, 120)
        : existing?.summaryPath ?? '',
    timeoutMs:
      typeof raw.timeoutMs === 'number' && Number.isFinite(raw.timeoutMs)
        ? Math.max(500, Math.min(15000, Math.round(raw.timeoutMs)))
        : existing?.timeoutMs ?? 5000,
    enabled: typeof raw.enabled === 'boolean' ? raw.enabled : existing?.enabled ?? true,
    createdByUid: existing?.createdByUid ?? actor.uid,
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
  };

  syncedCustomProviders = [next, ...syncedCustomProviders.filter((p) => p.id !== id)].slice(0, 40);
  recordServerAuditLog({
    actorUid: actor.uid,
    actorEmail: actor.email,
    action: existing ? 'UPDATE_CUSTOM_PROVIDER' : 'CREATE_CUSTOM_PROVIDER',
    targetType: 'custom_provider',
    targetId: id,
    summary: `${existing ? 'Updated' : 'Created'} custom API provider "${next.name}"`,
  });
  return next;
}

export function deleteServerCustomProvider(
  id: string,
  actor: { uid: string; email: string }
): boolean {
  const existing = syncedCustomProviders.find((p) => p.id === id);
  if (!existing) return false;
  syncedCustomProviders = syncedCustomProviders.filter((p) => p.id !== id);
  customProviderSecrets.delete(id);
  recordServerAuditLog({
    actorUid: actor.uid,
    actorEmail: actor.email,
    action: 'DELETE_CUSTOM_PROVIDER',
    targetType: 'custom_provider',
    targetId: id,
    summary: `Deleted custom API provider "${existing.name}"`,
  });
  return true;
}

export function upsertServerCustomField(
  raw: Partial<CustomConfigFieldRecord>,
  actor: { uid: string; email: string },
  existingId?: string,
  secretValue?: string
): CustomConfigFieldRecord {
  const targetId = existingId && /^[a-zA-Z0-9_\-]{1,128}$/.test(existingId) ? existingId : null;
  const existing = targetId ? syncedCustomFields.find((f) => f.id === targetId) : undefined;

  const key = typeof raw.key === 'string' ? raw.key.trim().slice(0, 64) : existing?.key ?? '';
  const label = typeof raw.label === 'string' ? raw.label.trim().slice(0, 80) : existing?.label ?? '';
  if (!key || !/^[a-zA-Z0-9_.\-]+$/.test(key) || !label) {
    throw new Error('Field key (alphanumeric/._-) and display label are required.');
  }

  const fieldType = ['string', 'number', 'boolean', 'url', 'secret'].includes(String(raw.fieldType))
    ? (raw.fieldType as CustomConfigFieldRecord['fieldType'])
    : existing?.fieldType ?? 'string';

  if (fieldType === 'secret' && typeof secretValue === 'string' && secretValue.trim()) {
    const cleaned = secretValue.trim();
    if (cleaned.length > 512) {
      throw new Error(`Custom secret field ${key} exceeds maximum allowed length.`);
    }
    customFieldSecrets.set(key, cleaned);
  }

  const now = new Date().toISOString();
  const next: CustomConfigFieldRecord = {
    id: existing?.id ?? targetId ?? `cf-${crypto.randomUUID().slice(0, 12)}`,
    key,
    label,
    section: ['api', 'security', 'design', 'workflow', 'metadata'].includes(String(raw.section))
      ? (raw.section as CustomConfigFieldRecord['section'])
      : existing?.section ?? 'metadata',
    fieldType,
    value:
      fieldType === 'secret'
        ? ''
        : typeof raw.value === 'string'
        ? raw.value.trim().slice(0, 500)
        : existing?.value ?? '',
    description:
      typeof raw.description === 'string'
        ? raw.description.trim().slice(0, 200)
        : existing?.description ?? '',
    includeInReports:
      fieldType === 'secret'
        ? false
        : typeof raw.includeInReports === 'boolean'
        ? raw.includeInReports
        : existing?.includeInReports ?? false,
    enabled: typeof raw.enabled === 'boolean' ? raw.enabled : existing?.enabled ?? true,
    createdByUid: existing?.createdByUid ?? actor.uid,
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
  };

  syncedCustomFields = [next, ...syncedCustomFields.filter((f) => f.id !== next.id)].slice(0, 100);
  recordServerAuditLog({
    actorUid: actor.uid,
    actorEmail: actor.email,
    action: existing ? 'UPDATE_CUSTOM_FIELD' : 'CREATE_CUSTOM_FIELD',
    targetType: 'custom_field',
    targetId: next.id,
    summary: `${existing ? 'Updated' : 'Created'} custom field "${next.key}" (${next.section}/${next.fieldType})`,
  });
  return next;
}

export function deleteServerCustomField(
  id: string,
  actor: { uid: string; email: string }
): boolean {
  const existing = syncedCustomFields.find((f) => f.id === id);
  if (!existing) return false;
  syncedCustomFields = syncedCustomFields.filter((f) => f.id !== id);
  if (existing.fieldType === 'secret') {
    customFieldSecrets.delete(existing.key);
  }
  recordServerAuditLog({
    actorUid: actor.uid,
    actorEmail: actor.email,
    action: 'DELETE_CUSTOM_FIELD',
    targetType: 'custom_field',
    targetId: id,
    summary: `Deleted custom field "${existing.key}"`,
  });
  return true;
}

export function upsertServerAdminUser(
  raw: Partial<AdminUserRecord>,
  actor: { uid: string; email: string }
): AdminUserRecord {
  const uid = typeof raw.uid === 'string' ? raw.uid.trim() : '';
  const email = typeof raw.email === 'string' ? raw.email.trim().toLowerCase().slice(0, 160) : '';
  if (!uid || !/^[a-zA-Z0-9_\-]{1,128}$/.test(uid) || !email) {
    throw new Error('Valid Firebase UID and Google email are required.');
  }

  const existing = syncedAdminUsers.find((a) => a.uid === uid);
  const now = new Date().toISOString();
  const next: AdminUserRecord = {
    uid,
    email,
    displayName:
      typeof raw.displayName === 'string' && raw.displayName.trim()
        ? raw.displayName.trim().slice(0, 80)
        : email,
    role: raw.role === 'owner' ? 'owner' : 'analyst',
    active: raw.active !== false,
    addedByUid: existing?.addedByUid ?? actor.uid,
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
  };

  syncedAdminUsers = [next, ...syncedAdminUsers.filter((a) => a.uid !== uid)].slice(0, 100);
  updateSyncedActiveAdmins(syncedAdminUsers);
  recordServerAuditLog({
    actorUid: actor.uid,
    actorEmail: actor.email,
    action: 'ADD_ADMIN_USER',
    targetType: 'admin',
    targetId: uid,
    summary: `Authorized ${next.email} as ${next.role}`,
  });
  return next;
}

export function deleteServerAdminUser(
  uid: string,
  actor: { uid: string; email: string }
): boolean {
  if (uid === actor.uid) {
    throw new Error('You cannot revoke your own active session.');
  }
  const existing = syncedAdminUsers.find((a) => a.uid === uid);
  if (!existing) return false;
  syncedAdminUsers = syncedAdminUsers.filter((a) => a.uid !== uid);
  updateSyncedActiveAdmins(syncedAdminUsers);
  recordServerAuditLog({
    actorUid: actor.uid,
    actorEmail: actor.email,
    action: 'REMOVE_ADMIN_USER',
    targetType: 'admin',
    targetId: uid,
    summary: `Revoked admin access for ${existing.email}`,
  });
  return true;
}

export function getServerSocCases(): SocCaseRecord[] {
  return [...serverSocCases];
}

export function upsertServerSocCase(
  raw: Partial<SocCaseRecord>,
  actor: { uid: string; email: string },
  existingId?: string
): SocCaseRecord {
  const targetId = existingId && /^[a-zA-Z0-9_\-]{1,128}$/.test(existingId) ? existingId : null;
  const existing = targetId ? serverSocCases.find((c) => c.id === targetId) : undefined;

  const title = typeof raw.title === 'string' ? raw.title.trim().slice(0, 120) : existing?.title ?? '';
  if (!title) {
    throw new Error('Case title is required.');
  }

  const now = new Date().toISOString();
  const next: SocCaseRecord = {
    id: existing?.id ?? targetId ?? `case-${crypto.randomUUID().slice(0, 12)}`,
    title,
    severity: ['critical', 'high', 'medium', 'low'].includes(String(raw.severity))
      ? (raw.severity as SocCaseRecord['severity'])
      : existing?.severity ?? 'high',
    tlp: VALID_TLP_LEVELS.includes(raw.tlp as TlpLevel) ? (raw.tlp as TlpLevel) : existing?.tlp ?? 'TLP:AMBER',
    pap: VALID_PAP_LEVELS.includes(raw.pap as PapLevel) ? (raw.pap as PapLevel) : existing?.pap ?? 'PAP:AMBER',
    status: ['open', 'in_progress', 'contained', 'closed'].includes(String(raw.status))
      ? (raw.status as SocCaseStatus)
      : existing?.status ?? 'open',
    assigneeEmail:
      typeof raw.assigneeEmail === 'string'
        ? raw.assigneeEmail.trim().slice(0, 160)
        : existing?.assigneeEmail ?? '',
    summary:
      typeof raw.summary === 'string' ? raw.summary.trim().slice(0, 1500) : existing?.summary ?? '',
    observables: Array.isArray(raw.observables)
      ? raw.observables.slice(0, 25).map((o) => String(o).trim().slice(0, 160)).filter(Boolean)
      : existing?.observables ?? [],
    tags: Array.isArray(raw.tags)
      ? raw.tags.slice(0, 12).map((t) => String(t).trim().slice(0, 40)).filter(Boolean)
      : existing?.tags ?? [],
    tasks: Array.isArray(raw.tasks)
      ? raw.tasks.slice(0, 20).map((t) => ({
          id: String(t.id ?? `task-${crypto.randomUUID().slice(0, 8)}`).slice(0, 48),
          title: String(t.title ?? '').slice(0, 120),
          done: Boolean(t.done),
          owner: t.owner ? String(t.owner).slice(0, 80) : '',
        }))
      : existing?.tasks ?? [],
    createdByUid: existing?.createdByUid ?? actor.uid,
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
  };

  serverSocCases = [next, ...serverSocCases.filter((c) => c.id !== next.id)].slice(0, 100);
  recordServerAuditLog({
    actorUid: actor.uid,
    actorEmail: actor.email,
    action: existing ? 'UPDATE_SOC_CASE' : 'CREATE_SOC_CASE',
    targetType: 'soc_case',
    targetId: next.id,
    summary: `${existing ? 'Updated' : 'Created'} TheHive case "${next.title}" (${next.severity}/${next.status})`,
  });
  return next;
}

export function deleteServerSocCase(
  caseId: string,
  actor: { uid: string; email: string }
): boolean {
  const existing = serverSocCases.find((c) => c.id === caseId);
  if (!existing) return false;
  serverSocCases = serverSocCases.filter((c) => c.id !== caseId);
  recordServerAuditLog({
    actorUid: actor.uid,
    actorEmail: actor.email,
    action: 'DELETE_SOC_CASE',
    targetType: 'soc_case',
    targetId: caseId,
    summary: `Deleted incident case "${existing.title}"`,
  });
  return true;
}

export function getAdminStatusSnapshot(
  admin: { uid: string; email: string; role: string },
  activeCacheEntries: number
): AdminStatusResponse {
  const builtInKeys: BuiltInKeyStatus[] = BUILT_IN_KEY_CATALOG.map((item) => {
    const val = getRuntimeEnv(item.envVar);
    return {
      envVar: item.envVar,
      providerId: item.providerId,
      providerName: item.providerName,
      configured: Boolean(val),
      source: getRuntimeKeyOrigin(item.envVar),
      maskedPreview: val ? maskSecretValue(val) : null,
    };
  });

  const customProviderSecretMap: Record<
    string,
    { configured: boolean; maskedPreview: string | null }
  > = {};
  for (const [id, secret] of customProviderSecrets.entries()) {
    customProviderSecretMap[id] = {
      configured: Boolean(secret),
      maskedPreview: maskSecretValue(secret),
    };
  }

  const customFieldSecretMap: Record<
    string,
    { configured: boolean; maskedPreview: string | null }
  > = {};
  for (const [key, secret] of customFieldSecrets.entries()) {
    customFieldSecretMap[key] = {
      configured: Boolean(secret),
      maskedPreview: maskSecretValue(secret),
    };
  }

  return {
    admin,
    builtInKeys,
    customProviderSecrets: customProviderSecretMap,
    customFieldSecrets: customFieldSecretMap,
    policy: getTeamPolicy(),
    activeCacheEntries,
    syncedCounts: {
      iocRules: syncedIocRules.length,
      customProviders: syncedCustomProviders.length,
      customFields: syncedCustomFields.length,
      admins: getSyncedAdminsCount(),
    },
  };
}

export function getAdminWorkspaceSnapshot(
  admin: { uid: string; email: string; role: string },
  activeCacheEntries: number
): AdminWorkspaceSnapshot {
  return {
    status: getAdminStatusSnapshot(admin, activeCacheEntries),
    design: getPublicSiteDesign(),
    policy: getTeamPolicy(),
    iocRules: [...syncedIocRules],
    customProviders: [...syncedCustomProviders],
    customFields: [...syncedCustomFields],
    admins: [...syncedAdminUsers],
    auditLogs: [...serverAuditLogs],
    cases: [...serverSocCases],
  };
}
