import type {
  AdminStatusResponse,
  AdminUserRecord,
  AppliedCustomField,
  BuiltInKeyStatus,
  CustomConfigFieldRecord,
  CustomProviderExecutionResult,
  CustomProviderRecord,
  IocMatchHit,
  IocRuleRecord,
  TeamPolicyRecord,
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
  requireTlpBanner: true,
  autoFlagWatchlistMatches: true,
};

let activePolicy: TeamPolicyRecord = { ...DEFAULT_TEAM_POLICY };
let syncedIocRules: IocRuleRecord[] = [];
let syncedCustomProviders: CustomProviderRecord[] = [];
let syncedCustomFields: CustomConfigFieldRecord[] = [];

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
