import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import type { User } from 'firebase/auth';
import {
  AlertCircle,
  ArrowDown,
  ArrowUp,
  Check,
  CheckCircle2,
  Copy,
  Database,
  Eye,
  EyeOff,
  FlaskConical,
  KeyRound,
  LayoutTemplate,
  ListChecks,
  Loader2,
  Lock,
  LogOut,
  Plus,
  RefreshCw,
  Save,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Trash2,
  Users,
} from 'lucide-react';
import { signInWithGooglePopup, signOutFirebase } from '../firebase';
import {
  deleteAdminUserViaServer,
  deleteCustomFieldViaServer,
  deleteCustomProviderViaServer,
  deleteIocRuleViaServer,
  fetchAdminWorkspace,
  fetchLocalAuthStatus,
  flushServerLookupCache,
  loginLocalAdmin,
  saveAdminUserViaServer,
  saveCustomFieldViaServer,
  saveCustomProviderViaServer,
  saveIocRuleViaServer,
  saveSiteDesignViaServer,
  saveTeamPolicyViaServer,
  setupLocalAdmin,
  testCustomProviderEndpoint,
  updateAdminSecrets,
  type LocalAdminSession,
  type LocalAuthStatus,
} from '../services/adminApi';
import {
  appendAuditLog,
  createIocRule,
  DEFAULT_NAV_TABS,
  DEFAULT_SITE_DESIGN,
  deleteAdminRecord,
  deleteCustomField,
  deleteCustomProvider,
  deleteIocRule,
  saveAdminRecord,
  saveCustomField,
  saveCustomProvider,
  saveSiteDesignConfig,
  saveTeamPolicy,
  updateIocRule,
} from '../services/adminFirestore';
import type {
  AccentPreset,
  AdminStatusResponse,
  AdminUserRecord,
  AuditLogRecord,
  CustomConfigFieldRecord,
  CustomFieldSection,
  CustomFieldType,
  CustomProviderAuthScheme,
  CustomProviderCategory,
  CustomProviderExecutionResult,
  CustomProviderRecord,
  IocAction,
  IocIndicatorType,
  IocRuleRecord,
  IocSeverity,
  SiteDesignConfig,
  TeamPolicyRecord,
  TlpLevel,
} from '../types/admin';
import {
  formatDateTimeUtc,
  formatWorkspaceError,
  isFirestorePermissionError,
} from '../utils/formatters';

interface AdminConsolePanelProps {
  currentUser: User | null;
  localAdminUser: LocalAdminSession | null;
  onLocalAdminSignedIn: (session: LocalAdminSession) => void;
  onLocalAdminSignedOut: () => Promise<void>;
  isAdmin: boolean;
  adminRole: 'owner' | 'analyst' | null;
  siteDesign: SiteDesignConfig;
  onSiteDesignUpdated: (next: SiteDesignConfig) => void;
  teamPolicy: TeamPolicyRecord;
  onTeamPolicyUpdated: (next: TeamPolicyRecord) => void;
}

type AdminSubTab = 'design' | 'apis' | 'fields' | 'soc' | 'team';

export function AdminConsolePanel({
  currentUser,
  localAdminUser,
  onLocalAdminSignedIn,
  onLocalAdminSignedOut,
  isAdmin,
  adminRole,
  siteDesign,
  onSiteDesignUpdated,
  teamPolicy,
  onTeamPolicyUpdated,
}: AdminConsolePanelProps) {
  const [subTab, setSubTab] = useState<AdminSubTab>('design');
  const [loading, setLoading] = useState(false);
  const [authBusy, setAuthBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedUid, setCopiedUid] = useState(false);
  const [localAuthStatus, setLocalAuthStatus] = useState<LocalAuthStatus | null>(null);
  const [loginUsername, setLoginUsername] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [showLoginPassword, setShowLoginPassword] = useState(false);

  const reportError = useCallback((err: unknown, fallback: string) => {
    if (isFirestorePermissionError(err)) {
      return;
    }
    const formatted = formatWorkspaceError(err, fallback);
    if (formatted.isFirestorePermissionError) {
      return;
    }
    setErrorMsg(formatted.message);
  }, []);

  // Server & Firestore state
  const [serverStatus, setServerStatus] = useState<AdminStatusResponse | null>(null);
  const [iocRules, setIocRules] = useState<IocRuleRecord[]>([]);
  const [customProviders, setCustomProviders] = useState<CustomProviderRecord[]>([]);
  const [customFields, setCustomFields] = useState<CustomConfigFieldRecord[]>([]);
  const [admins, setAdmins] = useState<AdminUserRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>([]);

  // 1. Design draft state
  const [designDraft, setDesignDraft] = useState<SiteDesignConfig>(siteDesign);
  const [savingDesign, setSavingDesign] = useState(false);

  useEffect(() => {
    setDesignDraft(siteDesign);
  }, [siteDesign]);

  // 2. Built-in API key write-only inputs
  const [keyDrafts, setKeyDrafts] = useState<Record<string, string>>({});
  const [showKeyDrafts, setShowKeyDrafts] = useState<Record<string, boolean>>({});
  const [savingKeyVar, setSavingKeyVar] = useState<string | null>(null);

  // Custom Provider Form
  const [cpEditingId, setCpEditingId] = useState<string | null>(null);
  const [cpName, setCpName] = useState('');
  const [cpCategory, setCpCategory] = useState<CustomProviderCategory>('Threat Intel');
  const [cpUrl, setCpUrl] = useState('');
  const [cpMethod, setCpMethod] = useState<'GET' | 'POST'>('GET');
  const [cpAuthScheme, setCpAuthScheme] = useState<CustomProviderAuthScheme>('bearer');
  const [cpAuthHeader, setCpAuthHeader] = useState('Authorization');
  const [cpSecret, setCpSecret] = useState('');
  const [cpVerdictPath, setCpVerdictPath] = useState('verdict');
  const [cpScorePath, setCpScorePath] = useState('score');
  const [cpSummaryPath, setCpSummaryPath] = useState('summary');
  const [cpTimeoutMs, setCpTimeoutMs] = useState(5000);
  const [cpEnabled, setCpEnabled] = useState(true);
  const [cpTestIp, setCpTestIp] = useState('1.1.1.1');
  const [cpTesting, setCpTesting] = useState(false);
  const [cpTestResult, setCpTestResult] = useState<CustomProviderExecutionResult | null>(null);

  // 3. Custom Fields Form
  const [cfEditingId, setCfEditingId] = useState<string | null>(null);
  const [cfKey, setCfKey] = useState('');
  const [cfLabel, setCfLabel] = useState('');
  const [cfSection, setCfSection] = useState<CustomFieldSection>('api');
  const [cfType, setCfType] = useState<CustomFieldType>('string');
  const [cfValue, setCfValue] = useState('');
  const [cfDesc, setCfDesc] = useState('');
  const [cfIncludeReports, setCfIncludeReports] = useState(true);
  const [cfEnabled, setCfEnabled] = useState(true);

  // 4. IOC Rules & Policy Form
  const [iocIndicator, setIocIndicator] = useState('');
  const [iocType, setIocType] = useState<IocIndicatorType>('ip');
  const [iocAction, setIocAction] = useState<IocAction>('block');
  const [iocSeverity, setIocSeverity] = useState<IocSeverity>('high');
  const [iocTlp, setIocTlp] = useState<TlpLevel>('TLP:AMBER');
  const [iocReason, setIocReason] = useState('');
  const [iocTicket, setIocTicket] = useState('');
  const [policyDraft, setPolicyDraft] = useState<TeamPolicyRecord>(teamPolicy);
  const [flushingCache, setFlushingCache] = useState(false);

  useEffect(() => {
    setPolicyDraft(teamPolicy);
  }, [teamPolicy]);

  // 5. Team RBAC Form & Audit Search
  const [adminUidInput, setAdminUidInput] = useState('');
  const [adminEmailInput, setAdminEmailInput] = useState('');
  const [adminNameInput, setAdminNameInput] = useState('');
  const [adminRoleInput, setAdminRoleInput] = useState<'owner' | 'analyst'>('analyst');
  const [auditSearch, setAuditSearch] = useState('');

  const loadAllAdminData = useCallback(async () => {
    if (!isAdmin) return;
    setLoading(true);
    setErrorMsg(null);
    try {
      const ws = await fetchAdminWorkspace();
      setServerStatus(ws.status);
      setIocRules(ws.iocRules);
      setCustomProviders(ws.customProviders);
      setCustomFields(ws.customFields);
      setAdmins(ws.admins);
      setAuditLogs(ws.auditLogs);
      setDesignDraft(ws.design);
      setPolicyDraft(ws.policy);
    } catch (err) {
      reportError(err, 'Failed to load admin console state from server.');
    } finally {
      setLoading(false);
    }
  }, [isAdmin, reportError]);

  useEffect(() => {
    if (isAdmin) {
      void loadAllAdminData();
      return;
    }
    let active = true;
    void fetchLocalAuthStatus()
      .then((status) => {
        if (active) setLocalAuthStatus(status);
      })
      .catch(() => {
        if (active) setLocalAuthStatus(null);
      });
    return () => {
      active = false;
    };
  }, [isAdmin, loadAllAdminData]);

  const handleLocalAuthSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const cleanedUser = loginUsername.trim();
    if (!cleanedUser || !loginPassword) {
      setErrorMsg('Enter both a username and password.');
      return;
    }
    setAuthBusy(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const session = localAuthStatus?.needsSetup
        ? await setupLocalAdmin(cleanedUser, loginPassword)
        : await loginLocalAdmin(cleanedUser, loginPassword);
      setLoginPassword('');
      setLocalAuthStatus((prev) =>
        prev ? { ...prev, claimed: true, needsSetup: false } : { envConfigured: false, claimed: true, needsSetup: false }
      );
      onLocalAdminSignedIn(session);
    } catch (err) {
      reportError(err, 'Sign-in failed. Check your credentials and try again.');
    } finally {
      setAuthBusy(false);
    }
  };

  const handleSignIn = async () => {
    setAuthBusy(true);
    setErrorMsg(null);
    try {
      await signInWithGooglePopup();
    } catch (err) {
      reportError(err, 'Sign-in cancelled or failed.');
    } finally {
      setAuthBusy(false);
    }
  };

  const handleSignOutAll = async () => {
    if (localAdminUser) {
      await onLocalAdminSignedOut();
    }
    if (currentUser) {
      await signOutFirebase();
    }
  };

  const handleCopyUid = async () => {
    if (!currentUser?.uid) return;
    try {
      await navigator.clipboard.writeText(currentUser.uid);
      setCopiedUid(true);
      window.setTimeout(() => setCopiedUid(false), 1800);
    } catch {
      // Ignore clipboard restriction
    }
  };

  // --- Design Handlers ---
  const moveNavTab = (index: number, delta: -1 | 1) => {
    setDesignDraft((prev) => {
      const sorted = [...prev.navTabs].sort((a, b) => a.order - b.order);
      const nextIdx = index + delta;
      if (nextIdx < 0 || nextIdx >= sorted.length) return prev;
      const copy = [...sorted];
      const [moved] = copy.splice(index, 1);
      copy.splice(nextIdx, 0, moved);
      return {
        ...prev,
        navTabs: copy.map((t, i) => ({ ...t, order: i })),
      };
    });
  };

  const handleSaveDesign = async (e: FormEvent) => {
    e.preventDefault();
    setSavingDesign(true);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      const res = await saveSiteDesignViaServer(designDraft);
      onSiteDesignUpdated(res.design);
      setServerStatus(res.status);
      const ws = await fetchAdminWorkspace();
      setAuditLogs(ws.auditLogs);
      setStatusMsg('Design & navigation configuration saved.');

      // Best-effort silent mirror when Firestore rules are active
      void saveSiteDesignConfig(designDraft).catch(() => {});
      void appendAuditLog({
        action: 'UPDATE_SITE_DESIGN',
        targetType: 'site_settings',
        targetId: 'design',
        summary: `Updated site branding (${designDraft.brandName}), accent (${designDraft.accentPreset}), TLP (${designDraft.tlpLevel}) & nav order`,
      }).catch(() => {});
    } catch (err) {
      reportError(err, 'Failed to save design settings.');
    } finally {
      setSavingDesign(false);
    }
  };

  // --- Built-in API Key Handlers ---
  const handleSaveBuiltInKey = async (envVar: string, clear = false) => {
    setSavingKeyVar(envVar);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      const val = clear ? null : (keyDrafts[envVar] ?? '').trim();
      if (!clear && !val) {
        setErrorMsg(`Enter a valid API key for ${envVar}.`);
        setSavingKeyVar(null);
        return;
      }
      const res = await updateAdminSecrets({
        builtInKeys: { [envVar]: val },
      });
      setServerStatus(res.status);
      setKeyDrafts((prev) => ({ ...prev, [envVar]: '' }));
      const ws = await fetchAdminWorkspace();
      setAuditLogs(ws.auditLogs);
      setStatusMsg(
        clear
          ? `Cleared runtime key override for ${envVar}.`
          : `Updated runtime API key for ${envVar} (write-only server vault).`
      );
      void appendAuditLog({
        action: clear ? 'CLEAR_API_KEY' : 'SET_API_KEY',
        targetType: 'secret',
        targetId: envVar,
        summary: `${clear ? 'Cleared runtime override' : 'Updated runtime secret'} for ${envVar}`,
      }).catch(() => {});
    } catch (err) {
      reportError(err, 'Failed to update API key.');
    } finally {
      setSavingKeyVar(null);
    }
  };

  // --- Custom HTTP Provider Handlers ---
  const resetCpForm = () => {
    setCpEditingId(null);
    setCpName('');
    setCpCategory('Threat Intel');
    setCpUrl('');
    setCpMethod('GET');
    setCpAuthScheme('bearer');
    setCpAuthHeader('Authorization');
    setCpSecret('');
    setCpVerdictPath('verdict');
    setCpScorePath('score');
    setCpSummaryPath('summary');
    setCpTimeoutMs(5000);
    setCpEnabled(true);
    setCpTestResult(null);
  };

  const handleSaveCustomProvider = async (e: FormEvent) => {
    e.preventDefault();
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      const providerPayload = {
        name: cpName,
        category: cpCategory,
        urlTemplate: cpUrl,
        method: cpMethod,
        authHeaderName: cpAuthHeader,
        authScheme: cpAuthScheme,
        verdictPath: cpVerdictPath,
        scorePath: cpScorePath,
        summaryPath: cpSummaryPath,
        timeoutMs: cpTimeoutMs,
        enabled: cpEnabled,
      };
      await saveCustomProviderViaServer(
        providerPayload,
        cpEditingId ?? undefined,
        cpSecret.trim() || undefined
      );
      const ws = await fetchAdminWorkspace();
      setCustomProviders(ws.customProviders);
      setServerStatus(ws.status);
      setAuditLogs(ws.auditLogs);
      setStatusMsg(`Saved custom API provider "${cpName}".`);
      resetCpForm();

      void saveCustomProvider(providerPayload, cpEditingId ?? undefined).catch(() => {});
    } catch (err) {
      reportError(err, 'Failed to save custom API provider.');
    }
  };

  const handleTestCustomProvider = async () => {
    setCpTesting(true);
    setCpTestResult(null);
    setErrorMsg(null);
    try {
      const res = await testCustomProviderEndpoint({
        provider: {
          id: cpEditingId ?? 'preview',
          name: cpName || 'Preview API',
          category: cpCategory,
          urlTemplate: cpUrl,
          method: cpMethod,
          authHeaderName: cpAuthHeader,
          authScheme: cpAuthScheme,
          verdictPath: cpVerdictPath,
          scorePath: cpScorePath,
          summaryPath: cpSummaryPath,
          timeoutMs: cpTimeoutMs,
          enabled: true,
        },
        testIp: cpTestIp.trim() || '1.1.1.1',
        overrideSecret: cpSecret.trim() || undefined,
      });
      setCpTestResult(res);
    } catch (err) {
      reportError(err, 'Endpoint test failed.');
    } finally {
      setCpTesting(false);
    }
  };

  const handleDeleteCustomProvider = async (id: string, name: string) => {
    setErrorMsg(null);
    try {
      await deleteCustomProviderViaServer(id);
      const ws = await fetchAdminWorkspace();
      setCustomProviders(ws.customProviders);
      setServerStatus(ws.status);
      setAuditLogs(ws.auditLogs);
      setStatusMsg(`Deleted custom API provider "${name}".`);
      void deleteCustomProvider(id).catch(() => {});
    } catch (err) {
      reportError(err, 'Failed to delete custom provider.');
    }
  };

  // --- Custom Config Fields Handlers ---
  const resetCfForm = () => {
    setCfEditingId(null);
    setCfKey('');
    setCfLabel('');
    setCfSection('api');
    setCfType('string');
    setCfValue('');
    setCfDesc('');
    setCfIncludeReports(true);
    setCfEnabled(true);
  };

  const handleSaveCustomField = async (e: FormEvent) => {
    e.preventDefault();
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      const fieldPayload = {
        key: cfKey,
        label: cfLabel,
        section: cfSection,
        fieldType: cfType,
        value: cfType === 'secret' ? '' : cfValue,
        description: cfDesc,
        includeInReports: cfType === 'secret' ? false : cfIncludeReports,
        enabled: cfEnabled,
      };
      await saveCustomFieldViaServer(
        fieldPayload,
        cfEditingId ?? undefined,
        cfType === 'secret' ? cfValue.trim() : undefined
      );
      const ws = await fetchAdminWorkspace();
      setCustomFields(ws.customFields);
      setServerStatus(ws.status);
      setAuditLogs(ws.auditLogs);
      setStatusMsg(`Saved custom configuration field "${cfKey}".`);
      resetCfForm();

      void saveCustomField(fieldPayload, cfEditingId ?? undefined).catch(() => {});
    } catch (err) {
      reportError(err, 'Failed to save custom field.');
    }
  };

  const handleDeleteCustomField = async (field: CustomConfigFieldRecord) => {
    setErrorMsg(null);
    try {
      await deleteCustomFieldViaServer(field.id);
      const ws = await fetchAdminWorkspace();
      setCustomFields(ws.customFields);
      setServerStatus(ws.status);
      setAuditLogs(ws.auditLogs);
      setStatusMsg(`Deleted custom configuration field "${field.key}".`);
      void deleteCustomField(field.id).catch(() => {});
    } catch (err) {
      reportError(err, 'Failed to delete field.');
    }
  };

  // --- IOC Watchlist & Policy Handlers ---
  const handleAddIocRule = async (e: FormEvent) => {
    e.preventDefault();
    if (!iocIndicator.trim()) return;
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const rulePayload = {
        indicator: iocIndicator.trim(),
        indicatorType: iocType,
        action: iocAction,
        severity: iocSeverity,
        tlp: iocTlp,
        reason: iocReason.trim(),
        ticketRef: iocTicket.trim(),
        enabled: true,
      };
      await saveIocRuleViaServer(rulePayload);
      const ws = await fetchAdminWorkspace();
      setIocRules(ws.iocRules);
      setServerStatus(ws.status);
      setAuditLogs(ws.auditLogs);
      setIocIndicator('');
      setIocReason('');
      setIocTicket('');
      setStatusMsg('Added IOC rule and synced with enrichment engine.');

      void createIocRule(rulePayload).catch(() => {});
    } catch (err) {
      reportError(err, 'Failed to create IOC rule.');
    }
  };

  const handleToggleIocRule = async (rule: IocRuleRecord) => {
    setErrorMsg(null);
    try {
      await saveIocRuleViaServer({ ...rule, enabled: !rule.enabled }, rule.id);
      const ws = await fetchAdminWorkspace();
      setIocRules(ws.iocRules);
      setServerStatus(ws.status);
      setAuditLogs(ws.auditLogs);
      void updateIocRule(rule.id, { enabled: !rule.enabled }).catch(() => {});
    } catch (err) {
      reportError(err, 'Failed to toggle rule.');
    }
  };

  const handleDeleteIocRule = async (rule: IocRuleRecord) => {
    setErrorMsg(null);
    try {
      await deleteIocRuleViaServer(rule.id);
      const ws = await fetchAdminWorkspace();
      setIocRules(ws.iocRules);
      setServerStatus(ws.status);
      setAuditLogs(ws.auditLogs);
      void deleteIocRule(rule.id).catch(() => {});
    } catch (err) {
      reportError(err, 'Failed to delete IOC rule.');
    }
  };

  const handleSavePolicy = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await saveTeamPolicyViaServer(policyDraft);
      onTeamPolicyUpdated(res.policy);
      setServerStatus(res.status);
      const ws = await fetchAdminWorkspace();
      setAuditLogs(ws.auditLogs);
      setStatusMsg('SOC team policy saved and applied.');
      void saveTeamPolicy(policyDraft).catch(() => {});
    } catch (err) {
      reportError(err, 'Failed to update SOC policy.');
    }
  };

  const handleFlushCache = async () => {
    setFlushingCache(true);
    setErrorMsg(null);
    try {
      const res = await flushServerLookupCache();
      const ws = await fetchAdminWorkspace();
      setServerStatus(ws.status);
      setAuditLogs(ws.auditLogs);
      setStatusMsg(`Flushed ${res.cleared} cached lookup entries from server memory.`);
    } catch (err) {
      reportError(err, 'Failed to flush cache.');
    } finally {
      setFlushingCache(false);
    }
  };

  // --- Team RBAC Handlers ---
  const handleAddAdmin = async (e: FormEvent) => {
    e.preventDefault();
    if (!adminUidInput.trim() || !adminEmailInput.trim()) return;
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const adminPayload = {
        uid: adminUidInput.trim(),
        email: adminEmailInput.trim().toLowerCase(),
        displayName: adminNameInput.trim() || adminEmailInput.trim(),
        role: adminRoleInput,
        active: true,
      };
      await saveAdminUserViaServer(adminPayload);
      const ws = await fetchAdminWorkspace();
      setAdmins(ws.admins);
      setServerStatus(ws.status);
      setAuditLogs(ws.auditLogs);
      setAdminUidInput('');
      setAdminEmailInput('');
      setAdminNameInput('');
      setStatusMsg('Added authorized team member.');
      void saveAdminRecord(adminPayload, true).catch(() => {});
    } catch (err) {
      reportError(err, 'Failed to add admin user.');
    }
  };

  const handleDeleteAdmin = async (a: AdminUserRecord) => {
    setErrorMsg(null);
    try {
      await deleteAdminUserViaServer(a.uid);
      const ws = await fetchAdminWorkspace();
      setAdmins(ws.admins);
      setServerStatus(ws.status);
      setAuditLogs(ws.auditLogs);
      void deleteAdminRecord(a.uid).catch(() => {});
    } catch (err) {
      reportError(err, 'Failed to remove admin.');
    }
  };

  const filteredLogs = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    if (!q) return auditLogs;
    return auditLogs.filter((l) =>
      `${l.action} ${l.actorEmail} ${l.targetType} ${l.summary}`.toLowerCase().includes(q)
    );
  }, [auditLogs, auditSearch]);

  // --- Gate when not authenticated or not admin ---
  if (!isAdmin || (!currentUser && !localAdminUser)) {
    const isFirstRunSetup = localAuthStatus?.needsSetup === true;
    return (
      <div className="rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] p-6 sm:p-8 max-w-md mx-auto space-y-5">
        <div className="text-center space-y-2">
          <div className="inline-flex items-center justify-center w-11 h-11 rounded-full bg-slate-100 dark:bg-zinc-900 text-slate-700 dark:text-zinc-200">
            <Lock className="w-5 h-5" aria-hidden="true" />
          </div>
          <div className="space-y-1">
            <h2 className="text-base font-semibold text-slate-900 dark:text-zinc-100">
              {isFirstRunSetup ? 'Set Up Admin Credentials' : 'Admin & SOC Console Sign-In'}
            </h2>
            <p className="text-xs text-slate-500 dark:text-zinc-400 leading-relaxed">
              {isFirstRunSetup
                ? 'First-run setup: choose your admin username and password (at least 8 characters). This setup locks automatically after creation.'
                : 'Sign in with your username and password or an authorized Google account to manage API keys, branding, custom fields, watchlists, and team access.'}
            </p>
          </div>
        </div>

        <form onSubmit={handleLocalAuthSubmit} className="space-y-3 text-left">
          <div className="space-y-1">
            <label
              htmlFor="admin-username"
              className="block text-[11px] font-medium text-slate-600 dark:text-zinc-400"
            >
              Username
            </label>
            <input
              id="admin-username"
              type="text"
              autoComplete="username"
              value={loginUsername}
              onChange={(e) => setLoginUsername(e.target.value)}
              placeholder="Enter admin username"
              required
              className="w-full h-9 px-3 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507] text-xs text-slate-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-sky-500/40"
            />
          </div>

          <div className="space-y-1">
            <label
              htmlFor="admin-password"
              className="block text-[11px] font-medium text-slate-600 dark:text-zinc-400"
            >
              Password
            </label>
            <div className="relative">
              <input
                id="admin-password"
                type={showLoginPassword ? 'text' : 'password'}
                autoComplete={isFirstRunSetup ? 'new-password' : 'current-password'}
                value={loginPassword}
                onChange={(e) => setLoginPassword(e.target.value)}
                placeholder={isFirstRunSetup ? 'Create a password (min 8 chars)' : 'Enter password'}
                minLength={isFirstRunSetup ? 8 : undefined}
                required
                className="w-full h-9 pl-3 pr-9 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507] text-xs text-slate-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-sky-500/40"
              />
              <button
                type="button"
                onClick={() => setShowLoginPassword((prev) => !prev)}
                aria-label={showLoginPassword ? 'Hide password' : 'Show password'}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-zinc-200 cursor-pointer"
              >
                {showLoginPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
              </button>
            </div>
          </div>

          <button
            type="submit"
            disabled={authBusy}
            className="w-full inline-flex items-center justify-center gap-2 h-9 px-4 rounded-lg bg-slate-900 dark:bg-sky-600 text-white text-xs font-medium hover:bg-slate-800 dark:hover:bg-sky-500 disabled:opacity-60 cursor-pointer"
          >
            {authBusy && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            <span>{isFirstRunSetup ? 'Create Admin Account & Sign In' : 'Sign In'}</span>
          </button>
        </form>

        <div className="flex items-center gap-2">
          <div className="h-px flex-1 bg-slate-200 dark:bg-zinc-800" />
          <span className="text-[10px] uppercase tracking-wider text-slate-400 dark:text-zinc-500">
            or
          </span>
          <div className="h-px flex-1 bg-slate-200 dark:bg-zinc-800" />
        </div>

        {currentUser ? (
          <div className="rounded-lg border border-amber-200 dark:border-amber-500/30 bg-amber-50/70 dark:bg-amber-500/[0.06] p-4 text-left space-y-2">
            <p className="text-xs font-semibold text-amber-800 dark:text-amber-300">
              Google Account Not Authorized
            </p>
            <p className="text-xs text-slate-700 dark:text-zinc-300">
              Signed in as <span className="font-mono">{currentUser.email}</span> (verified:{' '}
              {currentUser.emailVerified ? 'yes' : 'no'}). Ask a workspace owner to add your UID in{' '}
              <strong>Team RBAC</strong>:
            </p>
            <div className="flex items-center gap-2">
              <code className="flex-1 px-2.5 py-1.5 rounded bg-white dark:bg-[#050507] border border-slate-200 dark:border-zinc-800 font-mono text-[11px] truncate">
                {currentUser.uid}
              </code>
              <button
                type="button"
                onClick={handleCopyUid}
                className="inline-flex items-center gap-1 h-8 px-2.5 rounded border border-slate-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-xs cursor-pointer"
              >
                {copiedUid ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedUid ? 'Copied' : 'Copy UID'}</span>
              </button>
            </div>
            <button
              type="button"
              onClick={() => void signOutFirebase()}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-zinc-300 hover:underline cursor-pointer pt-1"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Sign out and switch account</span>
            </button>
          </div>
        ) : (
          <button
            type="button"
            onClick={handleSignIn}
            disabled={authBusy}
            className="w-full inline-flex items-center justify-center gap-2 h-9 px-4 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-slate-700 dark:text-zinc-200 text-xs font-medium hover:bg-slate-50 dark:hover:bg-zinc-800 disabled:opacity-60 cursor-pointer"
          >
            {authBusy && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            <span>Sign in with Google Admin Account</span>
          </button>
        )}

        {errorMsg && (
          <p className="text-xs text-red-600 dark:text-red-400 text-center">{errorMsg}</p>
        )}
      </div>
    );
  }

  const activeIdentityLabel = localAdminUser
    ? localAdminUser.username
    : currentUser?.email ?? 'Admin';

  return (
    <div className="space-y-4">
      {/* Authenticated Admin Header */}
      <div className="rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <div className="flex items-center gap-2 flex-wrap">
            <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
              Admin &amp; SOC Control Console
            </h2>
            <span className="px-2 py-0.5 rounded text-[10px] font-mono uppercase border border-emerald-200 dark:border-emerald-500/30 bg-emerald-50/70 dark:bg-emerald-500/[0.08] text-emerald-700 dark:text-emerald-400">
              {adminRole ?? 'owner'} · verified
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-zinc-400">
            <span className="font-mono">{activeIdentityLabel}</span>
            {currentUser && !localAdminUser && (
              <>
                <span aria-hidden="true">·</span>
                <button
                  type="button"
                  onClick={handleCopyUid}
                  className="inline-flex items-center gap-1 font-mono text-[11px] hover:text-slate-900 dark:hover:text-zinc-200 cursor-pointer"
                  title="Copy your Firebase UID"
                >
                  <span>UID: {currentUser.uid.slice(0, 10)}…</span>
                  {copiedUid ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
                </button>
              </>
            )}
            {serverStatus && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono text-[11px]">
                  {serverStatus.syncedCounts.iocRules} IOC rules · {serverStatus.syncedCounts.customProviders} custom APIs · {serverStatus.activeCacheEntries} cached IPs
                </span>
              </>
            )}
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void loadAllAdminData()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-slate-200 dark:border-zinc-800 text-xs font-medium text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Sync State</span>
          </button>
          <button
            type="button"
            onClick={() => void handleSignOutAll()}
            className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-slate-200 dark:border-zinc-800 text-xs font-medium text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Sign Out</span>
          </button>
        </div>
      </div>

      {/* Sub-tab Strip */}
      <div className="flex items-center gap-1.5 overflow-x-auto pb-0.5">
        {(
          [
            ['design', 'Design & Nav', LayoutTemplate],
            ['apis', 'API Keys & Custom APIs', KeyRound],
            ['fields', 'Custom Fields', Sliders],
            ['soc', 'IOC Watchlists & Policy', ShieldAlert],
            ['team', 'Team RBAC & Audit', Users],
          ] as Array<[AdminSubTab, string, typeof LayoutTemplate]>
        ).map(([id, label, Icon]) => (
          <button
            key={id}
            type="button"
            onClick={() => setSubTab(id)}
            className={`inline-flex items-center gap-1.5 h-9 px-3 rounded-lg text-xs font-medium border whitespace-nowrap shrink-0 cursor-pointer transition-colors ${
              subTab === id
                ? 'bg-slate-900 dark:bg-sky-600 text-white border-transparent'
                : 'bg-white dark:bg-[#0A0A0C] border-slate-200 dark:border-zinc-800 text-slate-700 dark:text-zinc-300 hover:bg-slate-50 dark:hover:bg-zinc-900'
            }`}
          >
            <Icon className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{label}</span>
          </button>
        ))}
      </div>

      {/* Feedback Banner */}
      {(statusMsg || errorMsg) && (
        <div
          role={errorMsg ? 'alert' : 'status'}
          className={`rounded-xl border px-4 py-2.5 text-xs flex flex-wrap items-center justify-between gap-2 ${
            errorMsg
              ? 'border-red-200 dark:border-red-900/60 bg-red-50/90 dark:bg-red-950/30 text-red-800 dark:text-red-300'
              : 'border-emerald-200 dark:border-emerald-500/30 bg-emerald-50/80 dark:bg-emerald-500/[0.08] text-emerald-800 dark:text-emerald-300'
          }`}
        >
          <div className="flex items-start gap-2 min-w-0 flex-1">
            {errorMsg ? (
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            ) : (
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
            )}
            <span className="break-words">{errorMsg ?? statusMsg}</span>
          </div>
        </div>
      )}

      {/* ============================================================ */}
      {/* SUBTAB 1: DESIGN & NAVIGATION CUSTOMIZER                     */}
      {/* ============================================================ */}
      {subTab === 'design' && (
        <form
          onSubmit={handleSaveDesign}
          className="rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] overflow-hidden"
        >
          <div className="px-4 py-3 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] flex items-center justify-between gap-2">
            <div>
              <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                Branding, Theme, TLP Banner &amp; Navigation Layout
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-zinc-400">
                Changes apply immediately across the active workspace runtime.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setDesignDraft(DEFAULT_SITE_DESIGN)}
                className="h-8 px-2.5 rounded-lg border border-slate-200 dark:border-zinc-800 text-xs text-slate-600 dark:text-zinc-300 hover:bg-slate-100 dark:hover:bg-zinc-900 cursor-pointer"
              >
                Reset Defaults
              </button>
              <button
                type="submit"
                disabled={savingDesign}
                className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 text-white text-xs font-medium cursor-pointer disabled:opacity-60"
              >
                {savingDesign ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Save className="w-3.5 h-3.5" />}
                <span>Save Layout</span>
              </button>
            </div>
          </div>

          <div className="p-4 space-y-5">
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3.5">
              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-slate-600 dark:text-zinc-400">
                  Workspace Brand Title
                </span>
                <input
                  type="text"
                  value={designDraft.brandName}
                  onChange={(e) => setDesignDraft((p) => ({ ...p, brandName: e.target.value }))}
                  className="w-full h-9 px-3 text-xs rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-slate-600 dark:text-zinc-400">
                  Accent Preset
                </span>
                <select
                  value={designDraft.accentPreset}
                  onChange={(e) =>
                    setDesignDraft((p) => ({ ...p, accentPreset: e.target.value as AccentPreset }))
                  }
                  className="w-full h-9 px-2.5 text-xs rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                >
                  <option value="obsidian">Obsidian Sky (Default)</option>
                  <option value="cobalt">Cobalt Blue</option>
                  <option value="emerald">Emerald Matrix</option>
                  <option value="amber">Amber Sentinel</option>
                  <option value="crimson">Crimson Red Team</option>
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-slate-600 dark:text-zinc-400">
                  Default TLP Banner Classification
                </span>
                <select
                  value={designDraft.tlpLevel}
                  onChange={(e) =>
                    setDesignDraft((p) => ({ ...p, tlpLevel: e.target.value as TlpLevel }))
                  }
                  className="w-full h-9 px-2.5 text-xs rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                >
                  <option value="TLP:CLEAR">TLP:CLEAR</option>
                  <option value="TLP:GREEN">TLP:GREEN</option>
                  <option value="TLP:AMBER">TLP:AMBER</option>
                  <option value="TLP:AMBER+STRICT">TLP:AMBER+STRICT</option>
                  <option value="TLP:RED">TLP:RED</option>
                </select>
              </label>

              <label className="md:col-span-2 block space-y-1">
                <span className="text-[11px] font-medium text-slate-600 dark:text-zinc-400">
                  Workspace Subtitle / Document Meta Description
                </span>
                <input
                  type="text"
                  value={designDraft.brandSubtitle}
                  onChange={(e) =>
                    setDesignDraft((p) => ({ ...p, brandSubtitle: e.target.value }))
                  }
                  className="w-full h-9 px-3 text-xs rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-slate-600 dark:text-zinc-400">
                  Operational Announcement Banner
                </span>
                <input
                  type="text"
                  value={designDraft.announcementText}
                  onChange={(e) =>
                    setDesignDraft((p) => ({ ...p, announcementText: e.target.value }))
                  }
                  placeholder="Optional SOC shift notice..."
                  className="w-full h-9 px-3 text-xs rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                />
              </label>
            </div>

            <div className="flex flex-wrap items-center gap-5 text-xs">
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={designDraft.showAnnouncementBanner}
                  onChange={(e) =>
                    setDesignDraft((p) => ({ ...p, showAnnouncementBanner: e.target.checked }))
                  }
                />
                <span>Show Announcement Banner</span>
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={designDraft.showTelemetryRibbon}
                  onChange={(e) =>
                    setDesignDraft((p) => ({ ...p, showTelemetryRibbon: e.target.checked }))
                  }
                />
                <span>Show Live Source Telemetry Counter in Hero</span>
              </label>
            </div>

            {/* Nav Tabs Order & Visibility */}
            <div className="pt-4 border-t border-slate-200 dark:border-zinc-800/80 space-y-2.5">
              <h4 className="text-xs font-semibold text-slate-800 dark:text-zinc-200">
                Navigation Tabs (Visibility, Labels &amp; Order)
              </h4>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                {[...designDraft.navTabs]
                  .sort((a, b) => a.order - b.order)
                  .map((tab, idx, arr) => (
                    <div
                      key={tab.id}
                      className="flex items-center gap-2 px-3 py-2 rounded-lg border border-slate-200/80 dark:border-zinc-800/80 bg-slate-50/70 dark:bg-[#050507]"
                    >
                      <input
                        type="checkbox"
                        checked={tab.visible || tab.id === 'admin'}
                        disabled={tab.id === 'admin'}
                        onChange={(e) =>
                          setDesignDraft((prev) => ({
                            ...prev,
                            navTabs: prev.navTabs.map((t) =>
                              t.id === tab.id ? { ...t, visible: e.target.checked } : t
                            ),
                          }))
                        }
                        title={tab.id === 'admin' ? 'Admin tab stays accessible' : 'Toggle visibility'}
                      />
                      <span className="font-mono text-[10px] text-slate-400 w-24 truncate">
                        {tab.id}
                      </span>
                      <input
                        type="text"
                        value={tab.label}
                        onChange={(e) =>
                          setDesignDraft((prev) => ({
                            ...prev,
                            navTabs: prev.navTabs.map((t) =>
                              t.id === tab.id ? { ...t, label: e.target.value } : t
                            ),
                          }))
                        }
                        className="flex-1 h-7 px-2 text-xs rounded border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C]"
                      />
                      <button
                        type="button"
                        onClick={() => moveNavTab(idx, -1)}
                        disabled={idx === 0}
                        aria-label="Move tab up"
                        className="p-1 text-slate-500 disabled:opacity-30 hover:text-slate-900 dark:hover:text-zinc-100 cursor-pointer"
                      >
                        <ArrowUp className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => moveNavTab(idx, 1)}
                        disabled={idx === arr.length - 1}
                        aria-label="Move tab down"
                        className="p-1 text-slate-500 disabled:opacity-30 hover:text-slate-900 dark:hover:text-zinc-100 cursor-pointer"
                      >
                        <ArrowDown className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  ))}
              </div>
              {designDraft.navTabs.length < DEFAULT_NAV_TABS.length && (
                <p className="text-[11px] text-slate-500">Click Reset Defaults to restore any new workspace tabs.</p>
              )}
            </div>

            {/* Quick Sample Targets */}
            <div className="pt-4 border-t border-slate-200 dark:border-zinc-800/80 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <h4 className="text-xs font-semibold text-slate-800 dark:text-zinc-200">
                  Quick Sample Targets Menu
                </h4>
                <button
                  type="button"
                  onClick={() =>
                    setDesignDraft((p) => ({
                      ...p,
                      sampleTargets: [
                        ...p.sampleTargets,
                        { ip: '9.9.9.9', label: 'Quad9 DNS', tag: 'Resolver' },
                      ].slice(0, 8),
                    }))
                  }
                  className="inline-flex items-center gap-1 h-7 px-2.5 rounded border border-slate-200 dark:border-zinc-800 text-[11px] cursor-pointer"
                >
                  <Plus className="w-3 h-3" />
                  <span>Add Target</span>
                </button>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                {designDraft.sampleTargets.map((target, idx) => (
                  <div
                    key={`${target.ip}-${idx}`}
                    className="flex items-center gap-2 p-2 rounded-lg border border-slate-200/80 dark:border-zinc-800/80 bg-slate-50/70 dark:bg-[#050507]"
                  >
                    <input
                      type="text"
                      value={target.ip}
                      placeholder="IP or Host"
                      onChange={(e) =>
                        setDesignDraft((p) => ({
                          ...p,
                          sampleTargets: p.sampleTargets.map((s, i) =>
                            i === idx ? { ...s, ip: e.target.value } : s
                          ),
                        }))
                      }
                      className="w-32 h-7 px-2 text-xs font-mono rounded border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C]"
                    />
                    <input
                      type="text"
                      value={target.label}
                      placeholder="Label"
                      onChange={(e) =>
                        setDesignDraft((p) => ({
                          ...p,
                          sampleTargets: p.sampleTargets.map((s, i) =>
                            i === idx ? { ...s, label: e.target.value } : s
                          ),
                        }))
                      }
                      className="flex-1 h-7 px-2 text-xs rounded border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C]"
                    />
                    <input
                      type="text"
                      value={target.tag}
                      placeholder="Tag"
                      onChange={(e) =>
                        setDesignDraft((p) => ({
                          ...p,
                          sampleTargets: p.sampleTargets.map((s, i) =>
                            i === idx ? { ...s, tag: e.target.value } : s
                          ),
                        }))
                      }
                      className="w-24 h-7 px-2 text-xs rounded border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C]"
                    />
                    <button
                      type="button"
                      onClick={() =>
                        setDesignDraft((p) => ({
                          ...p,
                          sampleTargets: p.sampleTargets.filter((_, i) => i !== idx),
                        }))
                      }
                      aria-label="Remove sample target"
                      className="p-1 text-slate-400 hover:text-red-500 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </form>
      )}

      {/* ============================================================ */}
      {/* SUBTAB 2: WRITE-ONLY API KEYS & CUSTOM HTTP TI BUILDER       */}
      {/* ============================================================ */}
      {subTab === 'apis' && (
        <div className="space-y-4">
          {/* Built-in Write-Only Runtime Keys */}
          <div className="rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                  Built-In Provider API Keys (Write-Only Server Memory Vault)
                </h3>
                <p className="text-[11px] text-slate-500 dark:text-zinc-400">
                  Plaintext secrets are never returned over HTTP, written to Firestore, or bundled in the frontend.
                </p>
              </div>
            </div>

            <div className="divide-y divide-slate-200 dark:divide-zinc-800/80">
              {!serverStatus ? (
                <div className="p-6 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-slate-500 dark:text-zinc-400">
                  <span>
                    {loading
                      ? 'Loading built-in provider key slots from server runtime...'
                      : 'Unable to fetch server runtime key status yet.'}
                  </span>
                  {!loading && (
                    <button
                      type="button"
                      onClick={() => void loadAllAdminData()}
                      className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-slate-200 dark:border-zinc-800 text-xs font-medium text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 cursor-pointer"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      <span>Retry Server Status</span>
                    </button>
                  )}
                </div>
              ) : (
                serverStatus.builtInKeys.map((item) => (
                  <div
                    key={item.envVar}
                    className="p-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                          {item.providerName}
                        </span>
                        <code className="text-[11px] font-mono text-slate-500 dark:text-zinc-400">
                          {item.envVar}
                        </code>
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-mono border ${
                            item.configured
                              ? 'border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-400 bg-emerald-50/70 dark:bg-emerald-500/[0.08]'
                              : 'border-slate-200 dark:border-zinc-800 text-slate-500 dark:text-zinc-400'
                          }`}
                        >
                          {item.configured
                            ? `${item.source} (${item.maskedPreview ?? 'active'})`
                            : 'unconfigured'}
                        </span>
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      <div className="relative flex-1 sm:w-64">
                        <input
                          type={showKeyDrafts[item.envVar] ? 'text' : 'password'}
                          value={keyDrafts[item.envVar] ?? ''}
                          onChange={(e) =>
                            setKeyDrafts((prev) => ({ ...prev, [item.envVar]: e.target.value }))
                          }
                          placeholder="Paste new API key..."
                          autoComplete="new-password"
                          className="w-full h-8 pl-2.5 pr-8 text-xs font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                        />
                        <button
                          type="button"
                          onClick={() =>
                            setShowKeyDrafts((p) => ({ ...p, [item.envVar]: !p[item.envVar] }))
                          }
                          aria-label="Toggle secret visibility"
                          className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 cursor-pointer"
                        >
                          {showKeyDrafts[item.envVar] ? (
                            <EyeOff className="w-3.5 h-3.5" />
                          ) : (
                            <Eye className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>
                      <button
                        type="button"
                        onClick={() => void handleSaveBuiltInKey(item.envVar, false)}
                        disabled={savingKeyVar === item.envVar}
                        className="h-8 px-3 rounded-lg bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 text-white text-xs font-medium cursor-pointer disabled:opacity-60"
                      >
                        {savingKeyVar === item.envVar ? 'Saving...' : 'Set Key'}
                      </button>
                      {item.source === 'runtime_override' && (
                        <button
                          type="button"
                          onClick={() => void handleSaveBuiltInKey(item.envVar, true)}
                          className="h-8 px-2.5 rounded-lg border border-slate-200 dark:border-zinc-800 text-xs text-slate-600 dark:text-zinc-300 hover:bg-slate-100 dark:hover:bg-zinc-900 cursor-pointer"
                        >
                          Clear
                        </button>
                      )}
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Custom HTTP Threat Intel API Builder */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            <form
              onSubmit={handleSaveCustomProvider}
              className="xl:col-span-6 rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] overflow-hidden"
            >
              <div className="px-4 py-3 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                  {cpEditingId ? 'Edit Custom Threat Intel API' : 'Add Custom Threat Intel API'}
                </h3>
                {cpEditingId && (
                  <button
                    type="button"
                    onClick={resetCpForm}
                    className="text-[11px] text-sky-700 dark:text-sky-400 hover:underline cursor-pointer"
                  >
                    New API
                  </button>
                )}
              </div>

              <div className="p-4 space-y-3 text-xs">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-500">Provider Name</span>
                    <input
                      type="text"
                      required
                      value={cpName}
                      onChange={(e) => setCpName(e.target.value)}
                      placeholder="e.g. Internal SOAR Feed"
                      className="w-full h-8 px-2.5 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-500">Category</span>
                    <select
                      value={cpCategory}
                      onChange={(e) => setCpCategory(e.target.value as CustomProviderCategory)}
                      className="w-full h-8 px-2 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                    >
                      <option value="Threat Intel">Threat Intel</option>
                      <option value="Geo & Privacy">Geo &amp; Privacy</option>
                      <option value="Network & WHOIS">Network &amp; WHOIS</option>
                      <option value="Internal Feed">Internal Feed</option>
                    </select>
                  </label>
                </div>

                <label className="block space-y-1">
                  <span className="text-[11px] text-slate-500">
                    HTTPS URL Template (use {'{ip}'} placeholder; SSRF-guarded)
                  </span>
                  <input
                    type="url"
                    required
                    value={cpUrl}
                    onChange={(e) => setCpUrl(e.target.value)}
                    placeholder="https://api.example.com/v1/ip/{ip}"
                    className="w-full h-8 px-2.5 font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                  />
                </label>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-500">Method</span>
                    <select
                      value={cpMethod}
                      onChange={(e) => setCpMethod(e.target.value as 'GET' | 'POST')}
                      className="w-full h-8 px-2 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                    >
                      <option value="GET">GET</option>
                      <option value="POST">POST (JSON {'{ip}'})</option>
                    </select>
                  </label>
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-500">Auth Scheme</span>
                    <select
                      value={cpAuthScheme}
                      onChange={(e) => setCpAuthScheme(e.target.value as CustomProviderAuthScheme)}
                      className="w-full h-8 px-2 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                    >
                      <option value="none">None</option>
                      <option value="bearer">Bearer Token</option>
                      <option value="header">Custom Header</option>
                      <option value="query">Query Param</option>
                    </select>
                  </label>
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-500">Header / Param Name</span>
                    <input
                      type="text"
                      value={cpAuthHeader}
                      onChange={(e) => setCpAuthHeader(e.target.value)}
                      placeholder="Authorization / key"
                      className="w-full h-8 px-2.5 font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                    />
                  </label>
                </div>

                <label className="block space-y-1">
                  <span className="text-[11px] text-slate-500">
                    Write-Only Secret / Token (stored in server RAM only)
                  </span>
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={cpSecret}
                    onChange={(e) => setCpSecret(e.target.value)}
                    placeholder={cpEditingId ? 'Leave blank to keep existing server secret' : 'Optional API key'}
                    className="w-full h-8 px-2.5 font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                  />
                </label>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-500">Verdict Dot-Path</span>
                    <input
                      type="text"
                      value={cpVerdictPath}
                      onChange={(e) => setCpVerdictPath(e.target.value)}
                      placeholder="data.verdict"
                      className="w-full h-8 px-2.5 font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-500">Score Dot-Path</span>
                    <input
                      type="text"
                      value={cpScorePath}
                      onChange={(e) => setCpScorePath(e.target.value)}
                      placeholder="data.score"
                      className="w-full h-8 px-2.5 font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-500">Summary Dot-Path</span>
                    <input
                      type="text"
                      value={cpSummaryPath}
                      onChange={(e) => setCpSummaryPath(e.target.value)}
                      placeholder="data.note"
                      className="w-full h-8 px-2.5 font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                    />
                  </label>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                  <div className="flex items-center gap-3">
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={cpEnabled}
                        onChange={(e) => setCpEnabled(e.target.checked)}
                      />
                      <span>Enabled</span>
                    </label>
                    <label className="inline-flex items-center gap-1.5">
                      <span className="text-slate-500">Timeout ms:</span>
                      <input
                        type="number"
                        min={500}
                        max={15000}
                        value={cpTimeoutMs}
                        onChange={(e) => setCpTimeoutMs(Number(e.target.value))}
                        className="w-20 h-7 px-2 font-mono rounded border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                      />
                    </label>
                  </div>

                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      value={cpTestIp}
                      onChange={(e) => setCpTestIp(e.target.value)}
                      placeholder="1.1.1.1"
                      className="w-24 h-8 px-2 font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                    />
                    <button
                      type="button"
                      onClick={() => void handleTestCustomProvider()}
                      disabled={cpTesting || !cpUrl}
                      className="inline-flex items-center gap-1 h-8 px-2.5 rounded-lg border border-slate-200 dark:border-zinc-800 hover:bg-slate-100 dark:hover:bg-zinc-900 cursor-pointer disabled:opacity-50"
                    >
                      {cpTesting ? <Loader2 className="w-3 h-3 animate-spin" /> : <FlaskConical className="w-3 h-3" />}
                      <span>Test</span>
                    </button>
                    <button
                      type="submit"
                      className="inline-flex items-center gap-1 h-8 px-3 rounded-lg bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 text-white font-medium cursor-pointer"
                    >
                      <Save className="w-3 h-3" />
                      <span>Save API</span>
                    </button>
                  </div>
                </div>

                {cpTestResult && (
                  <div className="rounded-lg border border-slate-200 dark:border-zinc-800 bg-slate-50 dark:bg-[#050507] p-2.5 font-mono text-[11px] space-y-1">
                    <div>
                      Status: HTTP {cpTestResult.statusCode} · {cpTestResult.latencyMs}ms ·{' '}
                      <span className={cpTestResult.ok ? 'text-emerald-500' : 'text-red-500'}>
                        {cpTestResult.ok ? 'OK' : cpTestResult.error ?? 'Failed'}
                      </span>
                    </div>
                    <div>
                      Verdict: {cpTestResult.verdict ?? '—'} · Score: {cpTestResult.score ?? '—'}
                    </div>
                  </div>
                )}
              </div>
            </form>

            {/* Saved Custom APIs List */}
            <div className="xl:col-span-6 rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                  Configured Custom Providers ({customProviders.length})
                </h3>
              </div>
              <div className="divide-y divide-slate-200 dark:divide-zinc-800/80">
                {customProviders.length === 0 ? (
                  <div className="p-6 text-center text-xs text-slate-500 dark:text-zinc-400">
                    No custom HTTPS feeds configured yet.
                  </div>
                ) : (
                  customProviders.map((cp) => {
                    const secState = serverStatus?.customProviderSecrets[cp.id];
                    return (
                      <div key={cp.id} className="p-3.5 flex items-start justify-between gap-3">
                        <div className="min-w-0 space-y-1">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                              {cp.name}
                            </span>
                            <span className="text-[10px] font-mono text-slate-500">
                              {cp.method} · {cp.category}
                            </span>
                            <span
                              className={`text-[10px] font-mono ${
                                cp.enabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'
                              }`}
                            >
                              {cp.enabled ? 'Enabled' : 'Disabled'}
                            </span>
                            {secState?.configured && (
                              <span className="text-[10px] font-mono text-sky-600 dark:text-sky-400">
                                Secret ({secState.maskedPreview})
                              </span>
                            )}
                          </div>
                          <p className="text-[11px] font-mono text-slate-500 dark:text-zinc-400 truncate">
                            {cp.urlTemplate}
                          </p>
                        </div>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <button
                            type="button"
                            onClick={() => {
                              setCpEditingId(cp.id);
                              setCpName(cp.name);
                              setCpCategory(cp.category);
                              setCpUrl(cp.urlTemplate);
                              setCpMethod(cp.method);
                              setCpAuthScheme(cp.authScheme);
                              setCpAuthHeader(cp.authHeaderName);
                              setCpSecret('');
                              setCpVerdictPath(cp.verdictPath);
                              setCpScorePath(cp.scorePath);
                              setCpSummaryPath(cp.summaryPath);
                              setCpTimeoutMs(cp.timeoutMs);
                              setCpEnabled(cp.enabled);
                            }}
                            className="h-7 px-2 rounded border border-slate-200 dark:border-zinc-800 text-[11px] cursor-pointer"
                          >
                            Edit
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDeleteCustomProvider(cp.id, cp.name)}
                            className="p-1.5 text-slate-400 hover:text-red-500 cursor-pointer"
                            aria-label={`Delete ${cp.name}`}
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ============================================================ */}
      {/* SUBTAB 3: UNLIMITED CUSTOM CONFIGURATION FIELDS              */}
      {/* ============================================================ */}
      {subTab === 'fields' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <form
            onSubmit={handleSaveCustomField}
            className="xl:col-span-5 rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] overflow-hidden"
          >
            <div className="px-4 py-3 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] flex items-center justify-between gap-2">
              <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                {cfEditingId ? 'Edit Custom Config Field' : 'Add Custom Config Field'}
              </h3>
              {cfEditingId && (
                <button
                  type="button"
                  onClick={resetCfForm}
                  className="text-[11px] text-sky-700 dark:text-sky-400 hover:underline cursor-pointer"
                >
                  New Field
                </button>
              )}
            </div>

            <div className="p-4 space-y-3 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="block space-y-1">
                  <span className="text-[11px] text-slate-500">Field Key (identifier)</span>
                  <input
                    type="text"
                    required
                    value={cfKey}
                    onChange={(e) => setCfKey(e.target.value)}
                    placeholder="soc_escalation_webhook"
                    className="w-full h-8 px-2.5 font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                  />
                </label>
                <label className="block space-y-1">
                  <span className="text-[11px] text-slate-500">Display Label</span>
                  <input
                    type="text"
                    required
                    value={cfLabel}
                    onChange={(e) => setCfLabel(e.target.value)}
                    placeholder="SOC Escalation Webhook"
                    className="w-full h-8 px-2.5 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                  />
                </label>
                <label className="block space-y-1">
                  <span className="text-[11px] text-slate-500">Section</span>
                  <select
                    value={cfSection}
                    onChange={(e) => setCfSection(e.target.value as CustomFieldSection)}
                    className="w-full h-8 px-2 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                  >
                    <option value="api">API Integration</option>
                    <option value="security">Security Control</option>
                    <option value="design">Design / UI</option>
                    <option value="workflow">SOC Workflow</option>
                    <option value="metadata">Report Metadata</option>
                  </select>
                </label>
                <label className="block space-y-1">
                  <span className="text-[11px] text-slate-500">Field Type</span>
                  <select
                    value={cfType}
                    onChange={(e) => setCfType(e.target.value as CustomFieldType)}
                    className="w-full h-8 px-2 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                  >
                    <option value="string">String</option>
                    <option value="number">Number</option>
                    <option value="boolean">Boolean (true/false)</option>
                    <option value="url">HTTPS URL</option>
                    <option value="secret">Write-Only Secret</option>
                  </select>
                </label>
              </div>

              <label className="block space-y-1">
                <span className="text-[11px] text-slate-500">
                  {cfType === 'secret'
                    ? 'Secret Value (stored strictly write-only in server memory, never in Firestore)'
                    : 'Field Value'}
                </span>
                <input
                  type={cfType === 'secret' ? 'password' : 'text'}
                  autoComplete={cfType === 'secret' ? 'new-password' : 'off'}
                  value={cfValue}
                  onChange={(e) => setCfValue(e.target.value)}
                  placeholder={cfType === 'secret' ? 'Enter write-only secret...' : 'Enter value...'}
                  className="w-full h-8 px-2.5 font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] text-slate-500">Description</span>
                <input
                  type="text"
                  value={cfDesc}
                  onChange={(e) => setCfDesc(e.target.value)}
                  placeholder="Purpose of this configuration field..."
                  className="w-full h-8 px-2.5 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                />
              </label>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <div className="flex items-center gap-3">
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={cfEnabled}
                      onChange={(e) => setCfEnabled(e.target.checked)}
                    />
                    <span>Enabled</span>
                  </label>
                  {cfType !== 'secret' && (
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={cfIncludeReports}
                        onChange={(e) => setCfIncludeReports(e.target.checked)}
                      />
                      <span>Attach to Admin Reports</span>
                    </label>
                  )}
                </div>

                <button
                  type="submit"
                  className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 text-white font-medium cursor-pointer"
                >
                  <Save className="w-3.5 h-3.5" />
                  <span>Save Field</span>
                </button>
              </div>
            </div>
          </form>

          <div className="xl:col-span-7 rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
              <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                Active Custom Fields ({customFields.length})
              </h3>
            </div>
            <div className="divide-y divide-slate-200 dark:divide-zinc-800/80">
              {customFields.length === 0 ? (
                <div className="p-6 text-center text-xs text-slate-500 dark:text-zinc-400">
                  Add arbitrary custom API parameters, SOC escalation tags, or write-only credentials.
                </div>
              ) : (
                customFields.map((f) => {
                  const sec = serverStatus?.customFieldSecrets[f.key];
                  return (
                    <div key={f.id} className="p-3.5 flex items-start justify-between gap-3">
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                            {f.label}
                          </span>
                          <code className="text-[11px] font-mono text-slate-500">{f.key}</code>
                          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded border border-slate-200 dark:border-zinc-800">
                            {f.section} · {f.fieldType}
                          </span>
                          {f.includeInReports && (
                            <span className="text-[10px] font-mono text-sky-600 dark:text-sky-400">
                              In Reports
                            </span>
                          )}
                        </div>
                        <p className="text-xs font-mono text-slate-700 dark:text-zinc-300 break-all">
                          {f.fieldType === 'secret'
                            ? sec?.configured
                              ? `Write-only secret (${sec.maskedPreview})`
                              : 'Secret unset'
                            : f.value || '—'}
                        </p>
                        {f.description && (
                          <p className="text-[11px] text-slate-500">{f.description}</p>
                        )}
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => {
                            setCfEditingId(f.id);
                            setCfKey(f.key);
                            setCfLabel(f.label);
                            setCfSection(f.section);
                            setCfType(f.fieldType);
                            setCfValue(f.fieldType === 'secret' ? '' : f.value);
                            setCfDesc(f.description);
                            setCfIncludeReports(f.includeInReports);
                            setCfEnabled(f.enabled);
                          }}
                          className="h-7 px-2 rounded border border-slate-200 dark:border-zinc-800 text-[11px] cursor-pointer"
                        >
                          Edit
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDeleteCustomField(f)}
                          className="p-1.5 text-slate-400 hover:text-red-500 cursor-pointer"
                          aria-label={`Delete ${f.key}`}
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}

      {/* ============================================================ */}
      {/* SUBTAB 4: SOC IOC WATCHLISTS & TEAM POLICIES                 */}
      {/* ============================================================ */}
      {subTab === 'soc' && (
        <div className="space-y-4">
          {/* Team Policy Form */}
          <form
            onSubmit={handleSavePolicy}
            className="rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] overflow-hidden"
          >
            <div className="px-4 py-3 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Database className="w-4 h-4 text-sky-600 dark:text-sky-400" />
                <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                  SOC Governance &amp; Cache Policies
                </h3>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleFlushCache()}
                  disabled={flushingCache}
                  className="h-8 px-2.5 rounded-lg border border-slate-200 dark:border-zinc-800 text-xs text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 cursor-pointer"
                >
                  {flushingCache ? 'Flushing...' : 'Flush Lookup Cache'}
                </button>
                <button
                  type="submit"
                  className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 text-white text-xs font-medium cursor-pointer"
                >
                  <Save className="w-3.5 h-3.5" />
                  <span>Save Policy</span>
                </button>
              </div>
            </div>

            <div className="p-4 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 text-xs">
              <label className="block space-y-1">
                <span className="text-[11px] text-slate-500">Server Lookup Cache TTL (minutes)</span>
                <input
                  type="number"
                  min={1}
                  max={1440}
                  value={policyDraft.cacheTtlMinutes}
                  onChange={(e) =>
                    setPolicyDraft((p) => ({ ...p, cacheTtlMinutes: Number(e.target.value) || 5 }))
                  }
                  className="w-full h-8 px-2.5 font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                />
              </label>

              <label className="flex items-center gap-2 pt-4 cursor-pointer">
                <input
                  type="checkbox"
                  checked={policyDraft.redactExportsByDefault}
                  onChange={(e) =>
                    setPolicyDraft((p) => ({ ...p, redactExportsByDefault: e.target.checked }))
                  }
                />
                <span>Redact sensitive geo/coordinates in CSV &amp; Markdown exports</span>
              </label>

              <label className="flex items-center gap-2 pt-4 cursor-pointer">
                <input
                  type="checkbox"
                  checked={policyDraft.enableCustomProviders}
                  onChange={(e) =>
                    setPolicyDraft((p) => ({ ...p, enableCustomProviders: e.target.checked }))
                  }
                />
                <span>Run custom HTTPS Threat Intel providers for admin lookups</span>
              </label>

              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={policyDraft.requireTlpBanner}
                  onChange={(e) =>
                    setPolicyDraft((p) => ({ ...p, requireTlpBanner: e.target.checked }))
                  }
                />
                <span>Enforce TLP classification banner in header</span>
              </label>

              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={policyDraft.autoFlagWatchlistMatches}
                  onChange={(e) =>
                    setPolicyDraft((p) => ({ ...p, autoFlagWatchlistMatches: e.target.checked }))
                  }
                />
                <span>Elevate verdict reasons for admin watchlist hits</span>
              </label>
            </div>
          </form>

          {/* Private IOC Watchlist Rules */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            <form
              onSubmit={handleAddIocRule}
              className="xl:col-span-5 rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] overflow-hidden"
            >
              <div className="px-4 py-3 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                  Add Private IOC Watchlist / Allowlist Rule
                </h3>
              </div>
              <div className="p-4 space-y-3 text-xs">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-500">Indicator</span>
                    <input
                      type="text"
                      required
                      value={iocIndicator}
                      onChange={(e) => setIocIndicator(e.target.value)}
                      placeholder="185.220.101.0/24 or AS205100"
                      className="w-full h-8 px-2.5 font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-500">Type</span>
                    <select
                      value={iocType}
                      onChange={(e) => setIocType(e.target.value as IocIndicatorType)}
                      className="w-full h-8 px-2 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                    >
                      <option value="ip">IP Address</option>
                      <option value="cidr">IPv4 CIDR</option>
                      <option value="asn">ASN (e.g. AS13335)</option>
                      <option value="domain">Domain</option>
                      <option value="hash">File Hash</option>
                    </select>
                  </label>
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-500">Action</span>
                    <select
                      value={iocAction}
                      onChange={(e) => setIocAction(e.target.value as IocAction)}
                      className="w-full h-8 px-2 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                    >
                      <option value="block">Block</option>
                      <option value="flag">Flag Alert</option>
                      <option value="monitor">Monitor</option>
                      <option value="allow">Allowlist</option>
                    </select>
                  </label>
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-500">Severity</span>
                    <select
                      value={iocSeverity}
                      onChange={(e) => setIocSeverity(e.target.value as IocSeverity)}
                      className="w-full h-8 px-2 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                    >
                      <option value="critical">Critical</option>
                      <option value="high">High</option>
                      <option value="medium">Medium</option>
                      <option value="low">Low</option>
                      <option value="info">Info</option>
                    </select>
                  </label>
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-500">TLP</span>
                    <select
                      value={iocTlp}
                      onChange={(e) => setIocTlp(e.target.value as TlpLevel)}
                      className="w-full h-8 px-2 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                    >
                      <option value="TLP:AMBER">TLP:AMBER</option>
                      <option value="TLP:AMBER+STRICT">TLP:AMBER+STRICT</option>
                      <option value="TLP:RED">TLP:RED</option>
                      <option value="TLP:GREEN">TLP:GREEN</option>
                    </select>
                  </label>
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-500">Ticket Ref</span>
                    <input
                      type="text"
                      value={iocTicket}
                      onChange={(e) => setIocTicket(e.target.value)}
                      placeholder="IR-2026-041"
                      className="w-full h-8 px-2.5 font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                    />
                  </label>
                </div>

                <label className="block space-y-1">
                  <span className="text-[11px] text-slate-500">Justification / Intel Note</span>
                  <input
                    type="text"
                    required
                    value={iocReason}
                    onChange={(e) => setIocReason(e.target.value)}
                    placeholder="Observed brute-force attempts against SSH bastion"
                    className="w-full h-8 px-2.5 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                  />
                </label>

                <button
                  type="submit"
                  className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 text-white font-medium cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Add Watchlist Rule</span>
                </button>
              </div>
            </form>

            <div className="xl:col-span-7 rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] flex items-center justify-between">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                  Private Watchlist Rules ({iocRules.length})
                </h3>
                <span className="text-[11px] text-slate-500">
                  Never returned to unauthenticated lookups
                </span>
              </div>
              <div className="divide-y divide-slate-200 dark:divide-zinc-800/80 max-h-[420px] overflow-y-auto">
                {iocRules.length === 0 ? (
                  <div className="p-6 text-center text-xs text-slate-500">
                    No IOC rules yet.
                  </div>
                ) : (
                  iocRules.map((rule) => (
                    <div key={rule.id} className="p-3.5 flex items-start justify-between gap-3">
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex items-center gap-2 flex-wrap">
                          <code className="text-xs font-mono font-semibold text-slate-900 dark:text-zinc-100">
                            {rule.indicator}
                          </code>
                          <span className="text-[10px] font-mono uppercase px-1.5 py-0.5 rounded border border-slate-200 dark:border-zinc-800">
                            {rule.indicatorType} · {rule.action} · {rule.severity}
                          </span>
                          {rule.ticketRef && (
                            <span className="text-[10px] font-mono text-sky-600 dark:text-sky-400">
                              {rule.ticketRef}
                            </span>
                          )}
                        </div>
                        <p className="text-xs text-slate-600 dark:text-zinc-300">{rule.reason}</p>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={() => void handleToggleIocRule(rule)}
                          className={`h-7 px-2 rounded border text-[11px] font-mono cursor-pointer ${
                            rule.enabled
                              ? 'border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-400'
                              : 'border-slate-200 dark:border-zinc-800 text-slate-400'
                          }`}
                        >
                          {rule.enabled ? 'Active' : 'Paused'}
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDeleteIocRule(rule)}
                          className="p-1.5 text-slate-400 hover:text-red-500 cursor-pointer"
                          aria-label={`Delete ${rule.indicator}`}
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ============================================================ */}
      {/* SUBTAB 5: TEAM RBAC & AUDIT LOG                              */}
      {/* ============================================================ */}
      {subTab === 'team' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <div className="xl:col-span-5 space-y-4">
            <form
              onSubmit={handleAddAdmin}
              className="rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] overflow-hidden"
            >
              <div className="px-4 py-3 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                  Authorize SOC Analyst or Co-Owner
                </h3>
              </div>
              <div className="p-4 space-y-3 text-xs">
                <label className="block space-y-1">
                  <span className="text-[11px] text-slate-500">Firebase User UID</span>
                  <input
                    type="text"
                    required
                    value={adminUidInput}
                    onChange={(e) => setAdminUidInput(e.target.value)}
                    placeholder="Paste user UID from restricted screen..."
                    className="w-full h-8 px-2.5 font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                  />
                </label>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-500">Google Email</span>
                    <input
                      type="email"
                      required
                      value={adminEmailInput}
                      onChange={(e) => setAdminEmailInput(e.target.value)}
                      placeholder="analyst@company.com"
                      className="w-full h-8 px-2.5 font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-500">Role</span>
                    <select
                      value={adminRoleInput}
                      onChange={(e) => setAdminRoleInput(e.target.value as 'owner' | 'analyst')}
                      className="w-full h-8 px-2 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                    >
                      <option value="analyst">Analyst</option>
                      <option value="owner">Owner</option>
                    </select>
                  </label>
                </div>
                <label className="block space-y-1">
                  <span className="text-[11px] text-slate-500">Display Name</span>
                  <input
                    type="text"
                    value={adminNameInput}
                    onChange={(e) => setAdminNameInput(e.target.value)}
                    placeholder="SOC Tier 2"
                    className="w-full h-8 px-2.5 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
                  />
                </label>
                <button
                  type="submit"
                  className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 text-white font-medium cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Grant Admin Access</span>
                </button>
              </div>
            </form>

            <div className="rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                  Team Access Roster ({admins.length} delegated + bootstrapped owners)
                </h3>
              </div>
              <div className="divide-y divide-slate-200 dark:divide-zinc-800/80">
                {admins.map((a) => (
                  <div key={a.uid} className="p-3 flex items-center justify-between gap-2 text-xs">
                    <div className="min-w-0">
                      <p className="font-medium text-slate-900 dark:text-zinc-100 truncate">
                        {a.displayName || a.email}
                      </p>
                      <p className="font-mono text-[11px] text-slate-500 truncate">
                        {a.email} · {a.role} · {a.uid.slice(0, 10)}…
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleDeleteAdmin(a)}
                      className="p-1.5 text-slate-400 hover:text-red-500 cursor-pointer"
                      aria-label={`Revoke ${a.email}`}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="xl:col-span-7 rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] overflow-hidden flex flex-col">
            <div className="px-4 py-3 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ListChecks className="w-4 h-4 text-sky-600 dark:text-sky-400" />
                <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                  Immutable Admin Audit Log ({filteredLogs.length})
                </h3>
              </div>
              <input
                type="text"
                value={auditSearch}
                onChange={(e) => setAuditSearch(e.target.value)}
                placeholder="Filter actions or actor..."
                className="h-7 px-2.5 text-xs rounded border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C]"
              />
            </div>

            <div className="divide-y divide-slate-200 dark:divide-zinc-800/80 max-h-[560px] overflow-y-auto">
              {filteredLogs.length === 0 ? (
                <div className="p-6 text-center text-xs text-slate-500">
                  No audit events logged yet.
                </div>
              ) : (
                filteredLogs.map((log) => (
                  <div key={log.id} className="px-4 py-2.5 text-xs space-y-0.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-sky-700 dark:text-sky-400">
                        {log.action}
                      </span>
                      <span className="font-mono text-[10px] text-slate-400">
                        {formatDateTimeUtc(log.createdAt)}
                      </span>
                    </div>
                    <p className="text-slate-700 dark:text-zinc-300">{log.summary}</p>
                    <p className="font-mono text-[10px] text-slate-500">
                      Actor: {log.actorEmail} · Target: {log.targetType}/{log.targetId}
                    </p>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
