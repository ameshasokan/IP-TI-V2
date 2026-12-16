import { auth } from '../firebase';
import type {
  AdminStatusResponse,
  AdminUserRecord,
  CustomConfigFieldRecord,
  CustomProviderExecutionResult,
  CustomProviderRecord,
  CveDetailRecord,
  IocEnrichmentReport,
  IocRuleRecord,
  TeamPolicyRecord,
} from '../types/admin';

export async function getAuthBearerHeaders(): Promise<Record<string, string>> {
  const user = auth.currentUser;
  if (!user) return {};
  try {
    const token = await user.getIdToken();
    return token ? { Authorization: `Bearer ${token}` } : {};
  } catch {
    return {};
  }
}

async function parseJsonSafe<T>(res: Response): Promise<T> {
  const json = (await res.json()) as T & { error?: string };
  if (!res.ok) {
    throw new Error(json?.error || `HTTP ${res.status}`);
  }
  return json;
}

export async function fetchAdminStatus(): Promise<AdminStatusResponse> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch('/api/admin/status', {
    headers: { Accept: 'application/json', ...authHeaders },
  });
  return parseJsonSafe<AdminStatusResponse>(res);
}

export async function updateAdminSecrets(payload: {
  builtInKeys?: Record<string, string | null>;
  customProviderSecrets?: Record<string, string | null>;
  customFieldSecrets?: Record<string, string | null>;
}): Promise<{ updated: number; cleared: number; status: AdminStatusResponse }> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch('/api/admin/secrets', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'X-Requested-With': 'MY-TI-Admin',
      ...authHeaders,
    },
    body: JSON.stringify(payload),
  });
  return parseJsonSafe<{ updated: number; cleared: number; status: AdminStatusResponse }>(res);
}

export async function syncAdminStateToServer(payload: {
  policy?: TeamPolicyRecord;
  iocRules?: IocRuleRecord[];
  customProviders?: CustomProviderRecord[];
  customFields?: CustomConfigFieldRecord[];
  admins?: AdminUserRecord[];
}): Promise<{ ok: boolean; status: AdminStatusResponse }> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch('/api/admin/sync', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'X-Requested-With': 'MY-TI-Admin',
      ...authHeaders,
    },
    body: JSON.stringify(payload),
  });
  return parseJsonSafe<{ ok: boolean; status: AdminStatusResponse }>(res);
}

export async function testCustomProviderEndpoint(payload: {
  provider: CustomProviderRecord;
  testIp: string;
  overrideSecret?: string;
}): Promise<CustomProviderExecutionResult> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch('/api/admin/test-provider', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'X-Requested-With': 'MY-TI-Admin',
      ...authHeaders,
    },
    body: JSON.stringify(payload),
  });
  return parseJsonSafe<CustomProviderExecutionResult>(res);
}

export async function flushServerLookupCache(): Promise<{ ok: boolean; cleared: number }> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch('/api/admin/cache/clear', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'X-Requested-With': 'MY-TI-Admin',
      ...authHeaders,
    },
    body: JSON.stringify({}),
  });
  return parseJsonSafe<{ ok: boolean; cleared: number }>(res);
}

export async function fetchCveIntelligence(cveIds: string[]): Promise<CveDetailRecord[]> {
  if (cveIds.length === 0) return [];
  const res = await fetch(`/api/ti/cve?ids=${encodeURIComponent(cveIds.slice(0, 12).join(','))}`, {
    headers: { Accept: 'application/json' },
  });
  const data = await parseJsonSafe<{ vulnerabilities: CveDetailRecord[] }>(res);
  return data.vulnerabilities ?? [];
}

export async function analyzeIocViaServer(indicator: string): Promise<IocEnrichmentReport> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch('/api/ti/ioc', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'X-Requested-With': 'MY-TI-Workbench',
      ...authHeaders,
    },
    body: JSON.stringify({ indicator }),
  });
  return parseJsonSafe<IocEnrichmentReport>(res);
}
