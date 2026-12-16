import {
  addDoc,
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  updateDoc,
} from 'firebase/firestore';
import {
  auth,
  BOOTSTRAPPED_ADMIN_EMAILS,
  buildFirestoreErrorInfo,
  db,
  handleFirestoreError,
  OperationType,
} from '../firebase';
import type {
  AdminUserRecord,
  AuditLogRecord,
  ButtonRadiusPreset,
  CustomConfigFieldRecord,
  CustomProviderRecord,
  CustomUiElement,
  CustomUiElementPlacement,
  CustomUiElementTone,
  CustomUiElementType,
  IocRuleRecord,
  NavTabConfig,
  SiteDesignConfig,
  SiteUiLabels,
  SiteUiStyle,
  SocCaseRecord,
  TeamPolicyRecord,
  UiIconName,
} from '../types/admin';

export const DEFAULT_NAV_TABS: NavTabConfig[] = [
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

export const DEFAULT_UI_LABELS: SiteUiLabels = {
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

function sanitizeUrl(raw: unknown): string {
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

export function normalizeUiLabels(raw: unknown): SiteUiLabels {
  const src = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  const str = (key: keyof SiteUiLabels, maxLen: number): string => {
    const val = src[key];
    if (typeof val !== 'string') return DEFAULT_UI_LABELS[key];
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

export const DEFAULT_UI_STYLE: SiteUiStyle = {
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

export function normalizeUiStyle(raw: unknown): SiteUiStyle {
  const src = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  return {
    brandIcon: sanitizeIconName(src.brandIcon, DEFAULT_UI_STYLE.brandIcon),
    searchButtonIcon: sanitizeIconName(src.searchButtonIcon, DEFAULT_UI_STYLE.searchButtonIcon),
    myIpButtonIcon: sanitizeIconName(src.myIpButtonIcon, DEFAULT_UI_STYLE.myIpButtonIcon),
    exportJsonButtonIcon: sanitizeIconName(
      src.exportJsonButtonIcon,
      DEFAULT_UI_STYLE.exportJsonButtonIcon
    ),
    adminButtonIcon: sanitizeIconName(src.adminButtonIcon, DEFAULT_UI_STYLE.adminButtonIcon),
    refreshButtonIcon: sanitizeIconName(src.refreshButtonIcon, DEFAULT_UI_STYLE.refreshButtonIcon),
    copyMarkdownButtonIcon: sanitizeIconName(
      src.copyMarkdownButtonIcon,
      DEFAULT_UI_STYLE.copyMarkdownButtonIcon
    ),
    exportCsvButtonIcon: sanitizeIconName(
      src.exportCsvButtonIcon,
      DEFAULT_UI_STYLE.exportCsvButtonIcon
    ),
    primaryButtonColor: sanitizeHexColor(
      src.primaryButtonColor,
      DEFAULT_UI_STYLE.primaryButtonColor
    ),
    primaryButtonTextColor: sanitizeHexColor(
      src.primaryButtonTextColor,
      DEFAULT_UI_STYLE.primaryButtonTextColor
    ),
    headerActionColor: sanitizeHexColor(src.headerActionColor, DEFAULT_UI_STYLE.headerActionColor),
    headerActionTextColor: sanitizeHexColor(
      src.headerActionTextColor,
      DEFAULT_UI_STYLE.headerActionTextColor
    ),
    buttonRadius: VALID_BUTTON_RADII.includes(src.buttonRadius as ButtonRadiusPreset)
      ? (src.buttonRadius as ButtonRadiusPreset)
      : DEFAULT_UI_STYLE.buttonRadius,
  };
}

export function normalizeCustomElements(raw: unknown): CustomUiElement[] {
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
        actionUrl: sanitizeUrl(item.actionUrl),
        tone,
        icon: sanitizeIconName(item.icon, 'none'),
        buttonColor: sanitizeOptionalHexColor(item.buttonColor),
        visible: typeof item.visible === 'boolean' ? item.visible : true,
        order: typeof item.order === 'number' && Number.isFinite(item.order) ? item.order : idx,
      };
    })
    .sort((a, b) => a.order - b.order);
}

export const DEFAULT_SITE_DESIGN: SiteDesignConfig = {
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

export const DEFAULT_TEAM_POLICY: TeamPolicyRecord = {
  cacheTtlMinutes: 5,
  redactExportsByDefault: false,
  enableCustomProviders: true,
  requireTlpBanner: false,
  autoFlagWatchlistMatches: true,
};

function tsToIso(val: unknown): string {
  if (val instanceof Timestamp) {
    return val.toDate().toISOString();
  }
  if (typeof val === 'string') return val;
  return new Date().toISOString();
}

export async function checkCurrentUserAdminAccess(): Promise<{
  isAdmin: boolean;
  role: 'owner' | 'analyst' | null;
}> {
  const user = auth.currentUser;
  if (!user || !user.emailVerified || !user.email) {
    return { isAdmin: false, role: null };
  }
  const emailLower = user.email.trim().toLowerCase();
  if (BOOTSTRAPPED_ADMIN_EMAILS.has(emailLower)) {
    return { isAdmin: true, role: 'owner' };
  }
  const path = `admins/${user.uid}`;
  try {
    const snap = await getDoc(doc(db, 'admins', user.uid));
    if (snap.exists()) {
      const data = snap.data() as Partial<AdminUserRecord>;
      if (data.active === true) {
        return { isAdmin: true, role: data.role === 'owner' ? 'owner' : 'analyst' };
      }
    }
    return { isAdmin: false, role: null };
  } catch {
    return { isAdmin: false, role: null };
  }
}

export async function loadPublicSiteDesignConfig(): Promise<SiteDesignConfig> {
  const path = 'site_settings/design';
  try {
    const snap = await getDoc(doc(db, 'site_settings', 'design'));
    if (!snap.exists()) return DEFAULT_SITE_DESIGN;
    const raw = snap.data() as Partial<SiteDesignConfig>;
    const mergedTabs: NavTabConfig[] = DEFAULT_NAV_TABS.map((defTab) => {
      const override = Array.isArray(raw.navTabs)
        ? raw.navTabs.find((t) => t && t.id === defTab.id)
        : undefined;
      return override
        ? {
            id: defTab.id,
            label:
              typeof override.label === 'string' && override.label.trim()
                ? override.label.trim().slice(0, 32)
                : defTab.label,
            visible: typeof override.visible === 'boolean' ? override.visible : defTab.visible,
            order: typeof override.order === 'number' ? override.order : defTab.order,
          }
        : defTab;
    }).sort((a, b) => a.order - b.order);

    const sampleTargets =
      Array.isArray(raw.sampleTargets) && raw.sampleTargets.length > 0
        ? raw.sampleTargets
            .filter((s) => s && typeof s.ip === 'string' && s.ip.trim())
            .slice(0, 8)
            .map((s) => ({
              ip: s.ip.trim().slice(0, 64),
              label: (s.label || s.ip).trim().slice(0, 32),
              tag: (s.tag || 'Target').trim().slice(0, 24),
            }))
        : DEFAULT_SITE_DESIGN.sampleTargets;

    return {
      brandName:
        typeof raw.brandName === 'string' && raw.brandName.trim()
          ? raw.brandName.trim().slice(0, 64)
          : DEFAULT_SITE_DESIGN.brandName,
      brandSubtitle:
        typeof raw.brandSubtitle === 'string'
          ? raw.brandSubtitle.slice(0, 140)
          : DEFAULT_SITE_DESIGN.brandSubtitle,
      accentPreset: raw.accentPreset ?? DEFAULT_SITE_DESIGN.accentPreset,
      announcementText:
        typeof raw.announcementText === 'string' ? raw.announcementText.slice(0, 240) : '',
      showAnnouncementBanner: Boolean(raw.showAnnouncementBanner),
      showTelemetryRibbon:
        typeof raw.showTelemetryRibbon === 'boolean' ? raw.showTelemetryRibbon : true,
      navTabs: mergedTabs,
      sampleTargets,
      uiLabels: normalizeUiLabels(raw.uiLabels),
      uiStyle: normalizeUiStyle(raw.uiStyle),
      customElements: normalizeCustomElements(raw.customElements),
      updatedByUid: raw.updatedByUid,
      updatedAt: raw.updatedAt ? tsToIso(raw.updatedAt) : undefined,
    };
  } catch (err) {
    // Do not break public UI boot if rules haven't published yet; emit diagnostic structured JSON
    console.warn(
      'Public design config load fallback:',
      JSON.stringify(buildFirestoreErrorInfo(err, OperationType.GET, path))
    );
    return DEFAULT_SITE_DESIGN;
  }
}

export async function saveSiteDesignConfig(config: SiteDesignConfig): Promise<void> {
  const uid = auth.currentUser?.uid;
  if (!uid) throw new Error('Signed-in admin session required.');
  const path = 'site_settings/design';
  try {
    await setDoc(doc(db, 'site_settings', 'design'), {
      brandName: config.brandName.trim().slice(0, 64) || 'MY - TI',
      brandSubtitle: config.brandSubtitle.trim().slice(0, 140),
      accentPreset: config.accentPreset,
      announcementText: config.announcementText.trim().slice(0, 240),
      showAnnouncementBanner: Boolean(config.showAnnouncementBanner),
      showTelemetryRibbon: Boolean(config.showTelemetryRibbon),
      navTabs: config.navTabs.slice(0, 12).map((t, i) => ({
        id: t.id,
        label: t.label.trim().slice(0, 32) || t.id,
        visible: Boolean(t.visible),
        order: typeof t.order === 'number' ? t.order : i,
      })),
      sampleTargets: config.sampleTargets.slice(0, 8).map((s) => ({
        ip: s.ip.trim().slice(0, 64),
        label: s.label.trim().slice(0, 32),
        tag: s.tag.trim().slice(0, 24),
      })),
      uiLabels: normalizeUiLabels(config.uiLabels),
      uiStyle: normalizeUiStyle(config.uiStyle),
      customElements: normalizeCustomElements(config.customElements),
      updatedByUid: uid,
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, path);
  }
}

export async function listIocRules(): Promise<IocRuleRecord[]> {
  const path = 'ioc_rules';
  try {
    const q = query(collection(db, path), orderBy('updatedAt', 'desc'), limit(200));
    const snap = await getDocs(q);
    return snap.docs.map((d) => {
      const data = d.data();
      return {
        id: d.id,
        indicator: String(data.indicator ?? ''),
        indicatorType: data.indicatorType ?? 'ip',
        action: data.action ?? 'flag',
        severity: data.severity ?? 'medium',
        tlp: data.tlp ?? 'TLP:AMBER',
        reason: String(data.reason ?? ''),
        ticketRef: String(data.ticketRef ?? ''),
        enabled: Boolean(data.enabled),
        createdByUid: data.createdByUid,
        createdAt: tsToIso(data.createdAt),
        updatedAt: tsToIso(data.updatedAt),
      };
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function createIocRule(
  rule: Omit<IocRuleRecord, 'id' | 'createdAt' | 'updatedAt' | 'createdByUid'>
): Promise<string> {
  const uid = auth.currentUser?.uid;
  if (!uid) throw new Error('Signed-in admin session required.');
  const path = 'ioc_rules';
  try {
    const docRef = await addDoc(collection(db, path), {
      indicator: rule.indicator.trim().slice(0, 160),
      indicatorType: rule.indicatorType,
      action: rule.action,
      severity: rule.severity,
      tlp: rule.tlp,
      reason: rule.reason.trim().slice(0, 300),
      ticketRef: rule.ticketRef.trim().slice(0, 64),
      enabled: Boolean(rule.enabled),
      createdByUid: uid,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    return docRef.id;
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function updateIocRule(
  ruleId: string,
  patch: Partial<Omit<IocRuleRecord, 'id' | 'createdAt' | 'updatedAt' | 'createdByUid'>>
): Promise<void> {
  const path = `ioc_rules/${ruleId}`;
  try {
    await updateDoc(doc(db, 'ioc_rules', ruleId), {
      ...patch,
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, path);
  }
}

export async function deleteIocRule(ruleId: string): Promise<void> {
  const path = `ioc_rules/${ruleId}`;
  try {
    await deleteDoc(doc(db, 'ioc_rules', ruleId));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, path);
  }
}

export async function listCustomProviders(): Promise<CustomProviderRecord[]> {
  const path = 'custom_providers';
  try {
    const q = query(collection(db, path), orderBy('updatedAt', 'desc'), limit(40));
    const snap = await getDocs(q);
    return snap.docs.map((d) => {
      const data = d.data();
      return {
        id: d.id,
        name: String(data.name ?? ''),
        category: data.category ?? 'Threat Intel',
        urlTemplate: String(data.urlTemplate ?? ''),
        method: data.method === 'POST' ? 'POST' : 'GET',
        authHeaderName: String(data.authHeaderName ?? ''),
        authScheme: data.authScheme ?? 'none',
        verdictPath: String(data.verdictPath ?? ''),
        scorePath: String(data.scorePath ?? ''),
        summaryPath: String(data.summaryPath ?? ''),
        timeoutMs: Number(data.timeoutMs ?? 5000),
        enabled: Boolean(data.enabled),
        createdByUid: data.createdByUid,
        createdAt: tsToIso(data.createdAt),
        updatedAt: tsToIso(data.updatedAt),
      };
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function saveCustomProvider(
  provider: Omit<CustomProviderRecord, 'id' | 'createdAt' | 'updatedAt' | 'createdByUid'>,
  existingId?: string
): Promise<string> {
  const uid = auth.currentUser?.uid;
  if (!uid) throw new Error('Signed-in admin session required.');
  const payload = {
    name: provider.name.trim().slice(0, 64),
    category: provider.category,
    urlTemplate: provider.urlTemplate.trim().slice(0, 400),
    method: provider.method,
    authHeaderName: provider.authHeaderName.trim().slice(0, 64),
    authScheme: provider.authScheme,
    verdictPath: provider.verdictPath.trim().slice(0, 120),
    scorePath: provider.scorePath.trim().slice(0, 120),
    summaryPath: provider.summaryPath.trim().slice(0, 120),
    timeoutMs: Math.max(500, Math.min(15000, Math.round(provider.timeoutMs || 5000))),
    enabled: Boolean(provider.enabled),
  };

  if (existingId) {
    const path = `custom_providers/${existingId}`;
    try {
      await updateDoc(doc(db, 'custom_providers', existingId), {
        ...payload,
        updatedAt: serverTimestamp(),
      });
      return existingId;
    } catch (err) {
      handleFirestoreError(err, OperationType.UPDATE, path);
    }
  } else {
    const path = 'custom_providers';
    try {
      const ref = await addDoc(collection(db, path), {
        ...payload,
        createdByUid: uid,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
      return ref.id;
    } catch (err) {
      handleFirestoreError(err, OperationType.CREATE, path);
    }
  }
}

export async function deleteCustomProvider(providerId: string): Promise<void> {
  const path = `custom_providers/${providerId}`;
  try {
    await deleteDoc(doc(db, 'custom_providers', providerId));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, path);
  }
}

export async function listCustomFields(): Promise<CustomConfigFieldRecord[]> {
  const path = 'custom_fields';
  try {
    const q = query(collection(db, path), orderBy('updatedAt', 'desc'), limit(100));
    const snap = await getDocs(q);
    return snap.docs.map((d) => {
      const data = d.data();
      return {
        id: d.id,
        key: String(data.key ?? ''),
        label: String(data.label ?? ''),
        section: data.section ?? 'metadata',
        fieldType: data.fieldType ?? 'string',
        value: data.fieldType === 'secret' ? '' : String(data.value ?? ''),
        description: String(data.description ?? ''),
        includeInReports: Boolean(data.includeInReports),
        enabled: Boolean(data.enabled),
        createdByUid: data.createdByUid,
        createdAt: tsToIso(data.createdAt),
        updatedAt: tsToIso(data.updatedAt),
      };
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function saveCustomField(
  field: Omit<CustomConfigFieldRecord, 'id' | 'createdAt' | 'updatedAt' | 'createdByUid'>,
  existingId?: string
): Promise<string> {
  const uid = auth.currentUser?.uid;
  if (!uid) throw new Error('Signed-in admin session required.');
  // Enforce zero plaintext secret storage in Firestore
  const safeValue =
    field.fieldType === 'secret' ? '' : field.value.trim().slice(0, 500);
  const payload = {
    key: field.key.trim().slice(0, 64),
    label: field.label.trim().slice(0, 80),
    section: field.section,
    fieldType: field.fieldType,
    value: safeValue,
    description: field.description.trim().slice(0, 200),
    includeInReports: field.fieldType === 'secret' ? false : Boolean(field.includeInReports),
    enabled: Boolean(field.enabled),
  };

  if (existingId) {
    const path = `custom_fields/${existingId}`;
    try {
      await updateDoc(doc(db, 'custom_fields', existingId), {
        ...payload,
        updatedAt: serverTimestamp(),
      });
      return existingId;
    } catch (err) {
      handleFirestoreError(err, OperationType.UPDATE, path);
    }
  } else {
    const path = 'custom_fields';
    try {
      const ref = await addDoc(collection(db, path), {
        ...payload,
        createdByUid: uid,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
      return ref.id;
    } catch (err) {
      handleFirestoreError(err, OperationType.CREATE, path);
    }
  }
}

export async function deleteCustomField(fieldId: string): Promise<void> {
  const path = `custom_fields/${fieldId}`;
  try {
    await deleteDoc(doc(db, 'custom_fields', fieldId));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, path);
  }
}

export async function loadTeamPolicy(): Promise<TeamPolicyRecord> {
  const path = 'team_policies/default';
  try {
    const snap = await getDoc(doc(db, 'team_policies', 'default'));
    if (!snap.exists()) return DEFAULT_TEAM_POLICY;
    const raw = snap.data() as Partial<TeamPolicyRecord>;
    return {
      cacheTtlMinutes: Number(raw.cacheTtlMinutes ?? 5),
      redactExportsByDefault: Boolean(raw.redactExportsByDefault),
      enableCustomProviders:
        typeof raw.enableCustomProviders === 'boolean' ? raw.enableCustomProviders : true,
      requireTlpBanner:
        typeof raw.requireTlpBanner === 'boolean' ? raw.requireTlpBanner : false,
      autoFlagWatchlistMatches:
        typeof raw.autoFlagWatchlistMatches === 'boolean' ? raw.autoFlagWatchlistMatches : true,
      updatedByUid: raw.updatedByUid,
      updatedAt: raw.updatedAt ? tsToIso(raw.updatedAt) : undefined,
    };
  } catch (err) {
    handleFirestoreError(err, OperationType.GET, path);
  }
}

export async function saveTeamPolicy(policy: TeamPolicyRecord): Promise<void> {
  const uid = auth.currentUser?.uid;
  if (!uid) throw new Error('Signed-in admin session required.');
  const path = 'team_policies/default';
  try {
    await setDoc(doc(db, 'team_policies', 'default'), {
      cacheTtlMinutes: Math.max(1, Math.min(1440, Math.round(policy.cacheTtlMinutes || 5))),
      redactExportsByDefault: Boolean(policy.redactExportsByDefault),
      enableCustomProviders: Boolean(policy.enableCustomProviders),
      requireTlpBanner: Boolean(policy.requireTlpBanner),
      autoFlagWatchlistMatches: Boolean(policy.autoFlagWatchlistMatches),
      updatedByUid: uid,
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, path);
  }
}

export async function listAdmins(): Promise<AdminUserRecord[]> {
  const path = 'admins';
  try {
    const q = query(collection(db, path), orderBy('updatedAt', 'desc'), limit(50));
    const snap = await getDocs(q);
    return snap.docs.map((d) => {
      const data = d.data();
      return {
        uid: String(data.uid ?? d.id),
        email: String(data.email ?? ''),
        displayName: String(data.displayName ?? ''),
        role: data.role === 'owner' ? 'owner' : 'analyst',
        active: Boolean(data.active),
        addedByUid: String(data.addedByUid ?? ''),
        createdAt: tsToIso(data.createdAt),
        updatedAt: tsToIso(data.updatedAt),
      };
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function saveAdminRecord(adminRec: {
  uid: string;
  email: string;
  displayName: string;
  role: 'owner' | 'analyst';
  active: boolean;
}, isNew: boolean): Promise<void> {
  const actorUid = auth.currentUser?.uid;
  if (!actorUid) throw new Error('Signed-in admin session required.');
  const uidClean = adminRec.uid.trim();
  const path = `admins/${uidClean}`;
  try {
    if (isNew) {
      await setDoc(doc(db, 'admins', uidClean), {
        uid: uidClean,
        email: adminRec.email.trim().toLowerCase().slice(0, 160),
        displayName: adminRec.displayName.trim().slice(0, 80),
        role: adminRec.role,
        active: Boolean(adminRec.active),
        addedByUid: actorUid,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } else {
      await updateDoc(doc(db, 'admins', uidClean), {
        email: adminRec.email.trim().toLowerCase().slice(0, 160),
        displayName: adminRec.displayName.trim().slice(0, 80),
        role: adminRec.role,
        active: Boolean(adminRec.active),
        updatedAt: serverTimestamp(),
      });
    }
  } catch (err) {
    handleFirestoreError(err, isNew ? OperationType.CREATE : OperationType.UPDATE, path);
  }
}

export async function deleteAdminRecord(uid: string): Promise<void> {
  const path = `admins/${uid}`;
  try {
    await deleteDoc(doc(db, 'admins', uid));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, path);
  }
}

export async function listSocCases(): Promise<SocCaseRecord[]> {
  const path = 'soc_cases';
  try {
    const q = query(collection(db, path), orderBy('updatedAt', 'desc'), limit(60));
    const snap = await getDocs(q);
    return snap.docs.map((d) => {
      const data = d.data();
      return {
        id: d.id,
        title: String(data.title ?? ''),
        severity: data.severity ?? 'medium',
        tlp: data.tlp ?? 'TLP:AMBER',
        pap: data.pap ?? 'PAP:AMBER',
        status: data.status ?? 'open',
        assigneeEmail: String(data.assigneeEmail ?? ''),
        summary: String(data.summary ?? ''),
        observables: Array.isArray(data.observables) ? data.observables.map(String) : [],
        tags: Array.isArray(data.tags) ? data.tags.map(String) : [],
        tasks: Array.isArray(data.tasks) ? data.tasks : [],
        createdByUid: data.createdByUid,
        createdAt: tsToIso(data.createdAt),
        updatedAt: tsToIso(data.updatedAt),
      };
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function saveSocCase(
  socCase: Omit<SocCaseRecord, 'id' | 'createdAt' | 'updatedAt' | 'createdByUid'>,
  existingId?: string
): Promise<string> {
  const uid = auth.currentUser?.uid;
  if (!uid) throw new Error('Signed-in admin session required.');
  const payload = {
    title: socCase.title.trim().slice(0, 120),
    severity: socCase.severity,
    tlp: socCase.tlp,
    pap: socCase.pap,
    status: socCase.status,
    assigneeEmail: socCase.assigneeEmail.trim().slice(0, 160),
    summary: socCase.summary.trim().slice(0, 1500),
    observables: socCase.observables.slice(0, 25).map((o) => String(o).slice(0, 160)),
    tags: socCase.tags.slice(0, 12).map((t) => String(t).slice(0, 40)),
    tasks: socCase.tasks.slice(0, 20).map((t) => ({
      id: String(t.id).slice(0, 48),
      title: String(t.title).slice(0, 120),
      done: Boolean(t.done),
      owner: t.owner ? String(t.owner).slice(0, 80) : '',
    })),
  };

  if (existingId) {
    const path = `soc_cases/${existingId}`;
    try {
      await updateDoc(doc(db, 'soc_cases', existingId), {
        ...payload,
        updatedAt: serverTimestamp(),
      });
      return existingId;
    } catch (err) {
      handleFirestoreError(err, OperationType.UPDATE, path);
    }
  } else {
    const path = 'soc_cases';
    try {
      const ref = await addDoc(collection(db, path), {
        ...payload,
        createdByUid: uid,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
      return ref.id;
    } catch (err) {
      handleFirestoreError(err, OperationType.CREATE, path);
    }
  }
}

export async function deleteSocCase(caseId: string): Promise<void> {
  const path = `soc_cases/${caseId}`;
  try {
    await deleteDoc(doc(db, 'soc_cases', caseId));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, path);
  }
}

export async function appendAuditLog(entry: {
  action: string;
  targetType: string;
  targetId: string;
  summary: string;
}): Promise<void> {
  const user = auth.currentUser;
  if (!user || !user.email) return;
  const path = 'audit_logs';
  try {
    await addDoc(collection(db, path), {
      actorUid: user.uid,
      actorEmail: user.email.toLowerCase().slice(0, 160),
      action: entry.action.slice(0, 64),
      targetType: entry.targetType.slice(0, 48),
      targetId: entry.targetId.slice(0, 128),
      summary: entry.summary.slice(0, 240),
      createdAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function listAuditLogs(): Promise<AuditLogRecord[]> {
  const path = 'audit_logs';
  try {
    const q = query(collection(db, path), orderBy('createdAt', 'desc'), limit(100));
    const snap = await getDocs(q);
    return snap.docs.map((d) => {
      const data = d.data();
      return {
        id: d.id,
        actorUid: String(data.actorUid ?? ''),
        actorEmail: String(data.actorEmail ?? ''),
        action: String(data.action ?? ''),
        targetType: String(data.targetType ?? ''),
        targetId: String(data.targetId ?? ''),
        summary: String(data.summary ?? ''),
        createdAt: tsToIso(data.createdAt),
      };
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}
