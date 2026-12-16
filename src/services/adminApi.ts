import { auth } from '../firebase';
import type {
  AdminStatusResponse,
  AdminUserRecord,
  AdminWorkspaceSnapshot,
  CustomConfigFieldRecord,
  CustomProviderExecutionResult,
  CustomProviderRecord,
  CveDetailRecord,
  IocEnrichmentReport,
  IocRuleRecord,
  SiteDesignConfig,
  SocCaseRecord,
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

export async function fetchPublicSiteDesign(): Promise<SiteDesignConfig> {
  const res = await fetch('/api/site-design', {
    headers: { Accept: 'application/json' },
  });
  return parseJsonSafe<SiteDesignConfig>(res);
}

export async function fetchAdminStatus(): Promise<AdminStatusResponse> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch('/api/admin/status', {
    headers: { Accept: 'application/json', ...authHeaders },
  });
  return parseJsonSafe<AdminStatusResponse>(res);
}

export async function fetchAdminWorkspace(): Promise<AdminWorkspaceSnapshot> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch('/api/admin/workspace', {
    headers: { Accept: 'application/json', ...authHeaders },
  });
  return parseJsonSafe<AdminWorkspaceSnapshot>(res);
}

export async function saveSiteDesignViaServer(
  design: SiteDesignConfig
): Promise<{ ok: boolean; design: SiteDesignConfig; status: AdminStatusResponse }> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch('/api/admin/site-design', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'X-Requested-With': 'MY-TI-Admin',
      ...authHeaders,
    },
    body: JSON.stringify(design),
  });
  return parseJsonSafe<{ ok: boolean; design: SiteDesignConfig; status: AdminStatusResponse }>(res);
}

export async function saveTeamPolicyViaServer(
  policy: TeamPolicyRecord
): Promise<{ ok: boolean; policy: TeamPolicyRecord; status: AdminStatusResponse }> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch('/api/admin/policy', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'X-Requested-With': 'MY-TI-Admin',
      ...authHeaders,
    },
    body: JSON.stringify(policy),
  });
  return parseJsonSafe<{ ok: boolean; policy: TeamPolicyRecord; status: AdminStatusResponse }>(res);
}

export async function saveIocRuleViaServer(
  rule: Partial<IocRuleRecord>,
  id?: string
): Promise<{ ok: boolean; rule: IocRuleRecord; status: AdminStatusResponse }> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch('/api/admin/ioc-rules', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'X-Requested-With': 'MY-TI-Admin',
      ...authHeaders,
    },
    body: JSON.stringify({ rule, id }),
  });
  return parseJsonSafe<{ ok: boolean; rule: IocRuleRecord; status: AdminStatusResponse }>(res);
}

export async function deleteIocRuleViaServer(
  id: string
): Promise<{ ok: boolean; status: AdminStatusResponse }> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch(`/api/admin/ioc-rules/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    headers: {
      Accept: 'application/json',
      'X-Requested-With': 'MY-TI-Admin',
      ...authHeaders,
    },
  });
  return parseJsonSafe<{ ok: boolean; status: AdminStatusResponse }>(res);
}

export async function saveCustomProviderViaServer(
  provider: Omit<CustomProviderRecord, 'id' | 'createdAt' | 'updatedAt' | 'createdByUid'>,
  id?: string,
  secret?: string
): Promise<{ ok: boolean; provider: CustomProviderRecord; status: AdminStatusResponse }> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch('/api/admin/custom-providers', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'X-Requested-With': 'MY-TI-Admin',
      ...authHeaders,
    },
    body: JSON.stringify({ provider, id, secret }),
  });
  return parseJsonSafe<{ ok: boolean; provider: CustomProviderRecord; status: AdminStatusResponse }>(
    res
  );
}

export async function deleteCustomProviderViaServer(
  id: string
): Promise<{ ok: boolean; status: AdminStatusResponse }> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch(`/api/admin/custom-providers/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    headers: {
      Accept: 'application/json',
      'X-Requested-With': 'MY-TI-Admin',
      ...authHeaders,
    },
  });
  return parseJsonSafe<{ ok: boolean; status: AdminStatusResponse }>(res);
}

export async function saveCustomFieldViaServer(
  field: Omit<CustomConfigFieldRecord, 'id' | 'createdAt' | 'updatedAt' | 'createdByUid'>,
  id?: string,
  secret?: string
): Promise<{ ok: boolean; field: CustomConfigFieldRecord; status: AdminStatusResponse }> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch('/api/admin/custom-fields', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'X-Requested-With': 'MY-TI-Admin',
      ...authHeaders,
    },
    body: JSON.stringify({ field, id, secret }),
  });
  return parseJsonSafe<{ ok: boolean; field: CustomConfigFieldRecord; status: AdminStatusResponse }>(
    res
  );
}

export async function deleteCustomFieldViaServer(
  id: string
): Promise<{ ok: boolean; status: AdminStatusResponse }> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch(`/api/admin/custom-fields/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    headers: {
      Accept: 'application/json',
      'X-Requested-With': 'MY-TI-Admin',
      ...authHeaders,
    },
  });
  return parseJsonSafe<{ ok: boolean; status: AdminStatusResponse }>(res);
}

export async function saveAdminUserViaServer(admin: {
  uid: string;
  email: string;
  displayName: string;
  role: 'owner' | 'analyst';
  active: boolean;
}): Promise<{ ok: boolean; admin: AdminUserRecord; status: AdminStatusResponse }> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch('/api/admin/admins', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'X-Requested-With': 'MY-TI-Admin',
      ...authHeaders,
    },
    body: JSON.stringify(admin),
  });
  return parseJsonSafe<{ ok: boolean; admin: AdminUserRecord; status: AdminStatusResponse }>(res);
}

export async function deleteAdminUserViaServer(
  uid: string
): Promise<{ ok: boolean; status: AdminStatusResponse }> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch(`/api/admin/admins/${encodeURIComponent(uid)}`, {
    method: 'DELETE',
    headers: {
      Accept: 'application/json',
      'X-Requested-With': 'MY-TI-Admin',
      ...authHeaders,
    },
  });
  return parseJsonSafe<{ ok: boolean; status: AdminStatusResponse }>(res);
}

export async function fetchSocCasesViaServer(): Promise<SocCaseRecord[]> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch('/api/admin/cases', {
    headers: { Accept: 'application/json', ...authHeaders },
  });
  const data = await parseJsonSafe<{ cases: SocCaseRecord[] }>(res);
  return data.cases ?? [];
}

export async function saveSocCaseViaServer(
  socCase: Omit<SocCaseRecord, 'id' | 'createdAt' | 'updatedAt' | 'createdByUid'>,
  id?: string
): Promise<{ ok: boolean; socCase: SocCaseRecord; status: AdminStatusResponse }> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch('/api/admin/cases', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'X-Requested-With': 'MY-TI-Admin',
      ...authHeaders,
    },
    body: JSON.stringify({ socCase, id }),
  });
  return parseJsonSafe<{ ok: boolean; socCase: SocCaseRecord; status: AdminStatusResponse }>(res);
}

export async function deleteSocCaseViaServer(
  id: string
): Promise<{ ok: boolean; status: AdminStatusResponse }> {
  const authHeaders = await getAuthBearerHeaders();
  const res = await fetch(`/api/admin/cases/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    headers: {
      Accept: 'application/json',
      'X-Requested-With': 'MY-TI-Admin',
      ...authHeaders,
    },
  });
  return parseJsonSafe<{ ok: boolean; status: AdminStatusResponse }>(res);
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
