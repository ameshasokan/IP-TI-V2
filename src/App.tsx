import {
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type MouseEvent as ReactMouseEvent,
} from 'react';
import { flushSync } from 'react-dom';
import type { User } from 'firebase/auth';
import {
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  ArrowUpRight,
  Braces,
  Check,
  CheckCircle2,
  ChevronDown,
  ClipboardCheck,
  Copy,
  Download,
  FileSpreadsheet,
  Info,
  LocateFixed,
  Lock,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Trash2,
  X,
} from 'lucide-react';
import type {
  BatchLookupItemResult,
  IpIntelligenceReport,
  LookupHistoryItem,
  ThreatVerdictLevel,
} from './types/threatIntel';
import type {
  AccentPreset,
  NavTabId,
  SiteDesignConfig,
  SocCaseRecord,
  TeamPolicyRecord,
} from './types/admin';
import {
  buildMarkdownBrief,
  buildReportCsv,
  downloadFile,
  formatDateTimeUtc,
} from './utils/formatters';
import { OverviewDashboard } from './components/OverviewDashboard';
import { InvestigationSkeleton } from './components/InvestigationSkeleton';
import { CountryFlag } from './components/CountryFlag';
import { CompanyIcon } from './components/CompanyIcon';
import { FirebaseErrorBoundary } from './components/FirebaseErrorBoundary';
import { CustomUiElements } from './components/CustomUiElements';
import { BUTTON_RADIUS_MAP, renderUiIcon } from './components/UiIconPicker';
import { detectVisitorPublicIp } from './services/detectMyIp';
import { auth, onAuthStateChanged } from './firebase';
import {
  checkCurrentUserAdminAccess,
  DEFAULT_SITE_DESIGN,
  DEFAULT_TEAM_POLICY,
  DEFAULT_UI_LABELS,
  DEFAULT_UI_STYLE,
} from './services/adminFirestore';
import {
  fetchAdminWorkspace,
  fetchPublicSiteDesign,
  getAuthBearerHeaders,
  logoutLocalAdmin,
  type LocalAdminSession,
} from './services/adminApi';

const GeolocationPanel = lazy(() =>
  import('./components/GeolocationPanel').then((m) => ({ default: m.GeolocationPanel }))
);
const PrivacyReputationPanel = lazy(() =>
  import('./components/PrivacyReputationPanel').then((m) => ({
    default: m.PrivacyReputationPanel,
  }))
);
const OpenPortsPanel = lazy(() =>
  import('./components/OpenPortsPanel').then((m) => ({ default: m.OpenPortsPanel }))
);
const ThreatReportsPanel = lazy(() =>
  import('./components/ThreatReportsPanel').then((m) => ({ default: m.ThreatReportsPanel }))
);
const NetworkWhoisPanel = lazy(() =>
  import('./components/NetworkWhoisPanel').then((m) => ({ default: m.NetworkWhoisPanel }))
);
const RawJsonPanel = lazy(() =>
  import('./components/RawJsonPanel').then((m) => ({ default: m.RawJsonPanel }))
);
const ApiUsagePanel = lazy(() =>
  import('./components/ApiUsagePanel').then((m) => ({ default: m.ApiUsagePanel }))
);
const CorrelatedPanel = lazy(() =>
  import('./components/CorrelatedPanel').then((m) => ({ default: m.CorrelatedPanel }))
);
const BatchLookupPanel = lazy(() =>
  import('./components/BatchLookupPanel').then((m) => ({ default: m.BatchLookupPanel }))
);
const NetworkVulnVtPanel = lazy(() =>
  import('./components/NetworkVulnVtPanel').then((m) => ({ default: m.NetworkVulnVtPanel }))
);
const ForensicsSiemWorkbench = lazy(() =>
  import('./components/ForensicsSiemWorkbench').then((m) => ({
    default: m.ForensicsSiemWorkbench,
  }))
);
const IncidentOsintPanel = lazy(() =>
  import('./components/IncidentOsintPanel').then((m) => ({ default: m.IncidentOsintPanel }))
);
const AdminConsolePanel = lazy(() =>
  import('./components/AdminConsolePanel').then((m) => ({ default: m.AdminConsolePanel }))
);

type ActiveView =
  | 'overview'
  | 'batch'
  | 'privacy'
  | 'geolocation'
  | 'ports'
  | 'threats'
  | 'correlated'
  | 'usage'
  | 'vuln_intel'
  | 'forensics'
  | 'incident_osint'
  | 'admin';
type DisplayMode = 'structured' | 'json';

const STANDALONE_VIEWS = new Set<ActiveView>([
  'batch',
  'usage',
  'vuln_intel',
  'forensics',
  'incident_osint',
  'admin',
]);

function mapNavTabToView(tabId: NavTabId): ActiveView {
  switch (tabId) {
    case 'threat_reports':
      return 'threats';
    case 'provider_matrix':
      return 'ports';
    case 'network_whois':
      return 'geolocation';
    case 'api_usage':
      return 'usage';
    case 'overview':
    case 'correlated':
    case 'privacy':
    case 'forensics':
    case 'vuln_intel':
    case 'incident_osint':
    case 'admin':
      return tabId;
  }
}

const ACCENT_THEME: Record<
  AccentPreset,
  { underline: string; brandIcon: string; pillActive: string }
> = {
  obsidian: {
    underline: 'bg-sky-600 dark:bg-sky-400',
    brandIcon: 'text-sky-600 dark:text-sky-400',
    pillActive: 'bg-slate-900 dark:bg-sky-600 text-white',
  },
  cobalt: {
    underline: 'bg-blue-600 dark:bg-blue-400',
    brandIcon: 'text-blue-600 dark:text-blue-400',
    pillActive: 'bg-blue-700 dark:bg-blue-600 text-white',
  },
  emerald: {
    underline: 'bg-emerald-600 dark:bg-emerald-400',
    brandIcon: 'text-emerald-600 dark:text-emerald-400',
    pillActive: 'bg-emerald-700 dark:bg-emerald-600 text-white',
  },
  amber: {
    underline: 'bg-amber-600 dark:bg-amber-400',
    brandIcon: 'text-amber-600 dark:text-amber-400',
    pillActive: 'bg-amber-700 dark:bg-amber-600 text-white',
  },
  crimson: {
    underline: 'bg-red-600 dark:bg-red-400',
    brandIcon: 'text-red-600 dark:text-red-400',
    pillActive: 'bg-red-700 dark:bg-red-600 text-white',
  },
};

interface ViewTransitionLike {
  finished: Promise<void>;
}

type DocumentWithViewTransition = Document & {
  startViewTransition?: (callback: () => void) => ViewTransitionLike;
};

const HISTORY_STORAGE_KEY = 'myti_history_v2';
const THEME_STORAGE_KEY = 'myti_theme_v2';
const SIDEBAR_STORAGE_KEY = 'myti_sidebar_v1';
const FALLBACK_TARGET = '45.33.32.156';

function loadHistory(): LookupHistoryItem[] {
  try {
    const raw = localStorage.getItem(HISTORY_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.slice(0, 15) : [];
  } catch {
    return [];
  }
}

function applyThemeClass(isDark: boolean) {
  const root = document.documentElement;
  if (isDark) {
    root.classList.add('dark');
  } else {
    root.classList.remove('dark');
  }
  try {
    localStorage.setItem(THEME_STORAGE_KEY, isDark ? 'dark' : 'light');
  } catch {
    // Ignore storage failures
  }
}

function getVerdictVisual(level: ThreatVerdictLevel) {
  switch (level) {
    case 'high_risk':
      return {
        textClass: 'text-red-700 dark:text-red-400',
        surfaceClass:
          'bg-red-50/80 dark:bg-red-500/[0.08] border-red-200/80 dark:border-red-500/20',
        Icon: ShieldAlert,
      };
    case 'anonymizer':
      return {
        textClass: 'text-amber-700 dark:text-amber-400',
        surfaceClass:
          'bg-amber-50/80 dark:bg-amber-500/[0.08] border-amber-200/80 dark:border-amber-500/20',
        Icon: AlertTriangle,
      };
    case 'elevated':
      return {
        textClass: 'text-amber-700 dark:text-amber-400',
        surfaceClass:
          'bg-amber-50/80 dark:bg-amber-500/[0.08] border-amber-200/80 dark:border-amber-500/20',
        Icon: AlertTriangle,
      };
    case 'benign_service':
      return {
        textClass: 'text-emerald-700 dark:text-emerald-400',
        surfaceClass:
          'bg-emerald-50/80 dark:bg-emerald-500/[0.08] border-emerald-200/80 dark:border-emerald-500/20',
        Icon: ShieldCheck,
      };
    case 'clean':
      return {
        textClass: 'text-emerald-700 dark:text-emerald-400',
        surfaceClass:
          'bg-emerald-50/80 dark:bg-emerald-500/[0.08] border-emerald-200/80 dark:border-emerald-500/20',
        Icon: CheckCircle2,
      };
    case 'reserved':
    default:
      return {
        textClass: 'text-slate-600 dark:text-zinc-400',
        surfaceClass:
          'bg-slate-100/80 dark:bg-zinc-900/80 border-slate-200/80 dark:border-zinc-800',
        Icon: Info,
      };
  }
}

export default function App() {
  // Default to Dark Black theme unless user explicitly selected Light
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === 'light') return false;
      return true;
    } catch {
      return true;
    }
  });

  const [sidebarOpen, setSidebarOpen] = useState<boolean>(() => {
    try {
      return localStorage.getItem(SIDEBAR_STORAGE_KEY) !== 'collapsed';
    } catch {
      return true;
    }
  });

  const [activeView, setActiveView] = useState<ActiveView>('overview');
  const [displayMode, setDisplayMode] = useState<DisplayMode>('structured');
  const [inputValue, setInputValue] = useState<string>('');
  const [pendingTarget, setPendingTarget] = useState<string>('your IP address');
  const [myPublicIp, setMyPublicIp] = useState<string | null>(null);
  const [report, setReport] = useState<IpIntelligenceReport | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [detectingMyIp, setDetectingMyIp] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<LookupHistoryItem[]>(loadHistory);
  const [mobileMenuOpen, setMobileMenuOpen] = useState<boolean>(false);
  const [sampleTargetsOpen, setSampleTargetsOpen] = useState<boolean>(false);
  const [copiedIp, setCopiedIp] = useState<boolean>(false);
  const [copiedBrief, setCopiedBrief] = useState<boolean>(false);
  const [batchInput, setBatchInput] = useState<string>('');
  const [batchResults, setBatchResults] = useState<BatchLookupItemResult[]>([]);
  const [batchDurationMs, setBatchDurationMs] = useState<number | null>(null);
  const [batchRefreshMode, setBatchRefreshMode] = useState<boolean>(false);
  const [inspectedFromBatch, setInspectedFromBatch] = useState<boolean>(false);

  // Admin, Firebase Auth, Local Auth, Site Design & SOC Policy State
  const [currentUser, setCurrentUser] = useState<User | null>(null);
  const [localAdminUser, setLocalAdminUser] = useState<LocalAdminSession | null>(null);
  const [isAdmin, setIsAdmin] = useState<boolean>(false);
  const [adminRole, setAdminRole] = useState<'owner' | 'analyst' | null>(null);
  const [siteDesign, setSiteDesign] = useState<SiteDesignConfig>(DEFAULT_SITE_DESIGN);
  const [teamPolicy, setTeamPolicy] = useState<TeamPolicyRecord>(DEFAULT_TEAM_POLICY);
  const [pendingIocPivot, setPendingIocPivot] = useState<string | null>(null);
  const [draftCaseRequest, setDraftCaseRequest] = useState<{
    title: string;
    severity: SocCaseRecord['severity'];
    summary: string;
    observables: string[];
    tags: string[];
  } | null>(null);

  const sampleTargetsRef = useRef<HTMLDivElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const themeFallbackTimerRef = useRef<number | null>(null);
  const lookupSeqRef = useRef<number>(0);
  const activeAbortRef = useRef<AbortController | null>(null);

  // Keep DOM dark class synced on initial mount
  useEffect(() => {
    applyThemeClass(darkMode);
  }, [darkMode]);

  // Load public site design configuration & subscribe to Firebase Auth state
  useEffect(() => {
    let active = true;
    void fetchPublicSiteDesign()
      .then((cfg) => {
        if (active) setSiteDesign(cfg);
      })
      .catch(() => {
        // Keep default site design cleanly if backend is still starting
      });

    const unsub = onAuthStateChanged(auth, async (user) => {
      if (!active) return;
      setCurrentUser(user);
      if (!user) {
        if (!localAdminUser) {
          setIsAdmin(false);
          setAdminRole(null);
          setTeamPolicy(DEFAULT_TEAM_POLICY);
        }
        return;
      }
      const access = await checkCurrentUserAdminAccess();
      if (!active) return;
      if (access.isAdmin) {
        setIsAdmin(true);
        setAdminRole(access.role);
        try {
          const workspace = await fetchAdminWorkspace();
          if (active) {
            setTeamPolicy(workspace.policy);
            setSiteDesign(workspace.design);
          }
        } catch {
          // Keep active design/policy on transient issue
        }
      } else if (!localAdminUser) {
        setIsAdmin(false);
        setAdminRole(null);
        setTeamPolicy(DEFAULT_TEAM_POLICY);
      }
    });

    return () => {
      active = false;
      unsub();
    };
  }, [localAdminUser]);

  const handleLocalAdminSignedIn = useCallback(async (session: LocalAdminSession) => {
    setLocalAdminUser(session);
    setIsAdmin(true);
    setAdminRole(session.role);
    try {
      const workspace = await fetchAdminWorkspace();
      setTeamPolicy(workspace.policy);
      setSiteDesign(workspace.design);
    } catch {
      // Keep current design/policy if workspace sync fails transiently
    }
  }, []);

  const handleLocalAdminSignedOut = useCallback(async () => {
    await logoutLocalAdmin();
    setLocalAdminUser(null);
    if (auth.currentUser) {
      const access = await checkCurrentUserAdminAccess();
      setIsAdmin(access.isAdmin);
      setAdminRole(access.role);
      if (!access.isAdmin) {
        setTeamPolicy(DEFAULT_TEAM_POLICY);
      }
    } else {
      setIsAdmin(false);
      setAdminRole(null);
      setTeamPolicy(DEFAULT_TEAM_POLICY);
    }
  }, []);

  // Keep browser document title & description aligned with active branding
  useEffect(() => {
    document.title = `${siteDesign.brandName} — ${siteDesign.brandSubtitle}`;
  }, [siteDesign.brandName, siteDesign.brandSubtitle]);

  // Cleanup any fallback transition timer or active lookup request on unmount
  useEffect(() => {
    return () => {
      if (themeFallbackTimerRef.current !== null) {
        window.clearTimeout(themeFallbackTimerRef.current);
      }
      activeAbortRef.current?.abort();
    };
  }, []);

  // Keyboard shortcut "/" focuses the IP search input
  useEffect(() => {
    const handleGlobalKey = (e: KeyboardEvent) => {
      if (e.key !== '/' || e.metaKey || e.ctrlKey || e.altKey) return;
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.isContentEditable)
      ) {
        return;
      }
      e.preventDefault();
      searchInputRef.current?.focus();
      searchInputRef.current?.select();
    };
    window.addEventListener('keydown', handleGlobalKey);
    return () => window.removeEventListener('keydown', handleGlobalKey);
  }, []);

  // Click-outside & Escape close for Sample Targets dropdown
  useEffect(() => {
    if (!sampleTargetsOpen) return;
    const handlePointerDown = (e: MouseEvent) => {
      if (
        sampleTargetsRef.current &&
        !sampleTargetsRef.current.contains(e.target as Node)
      ) {
        setSampleTargetsOpen(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setSampleTargetsOpen(false);
    };
    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [sampleTargetsOpen]);

  // Close mobile sidebar drawer on Escape key and lock background scroll while open
  useEffect(() => {
    if (!mobileMenuOpen) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMobileMenuOpen(false);
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [mobileMenuOpen]);

  useEffect(() => {
    try {
      localStorage.setItem(SIDEBAR_STORAGE_KEY, sidebarOpen ? 'open' : 'collapsed');
    } catch {
      // Ignore storage failures
    }
  }, [sidebarOpen]);

  // Butter-smooth GPU-composited theme switch with zero layout shift
  const handleToggleTheme = useCallback(
    (e: ReactMouseEvent<HTMLButtonElement>) => {
      const nextDark = !darkMode;
      const root = document.documentElement;
      const prefersReducedMotion = window.matchMedia(
        '(prefers-reduced-motion: reduce)'
      ).matches;

      const docWithVt = document as DocumentWithViewTransition;

      if (!prefersReducedMotion && typeof docWithVt.startViewTransition === 'function') {
        const rect = e.currentTarget.getBoundingClientRect();
        const originX = rect.left + rect.width / 2;
        const originY = rect.top + rect.height / 2;
        const endRadius = Math.hypot(
          Math.max(originX, window.innerWidth - originX),
          Math.max(originY, window.innerHeight - originY)
        );

        root.style.setProperty('--vt-x', `${originX}px`);
        root.style.setProperty('--vt-y', `${originY}px`);
        root.style.setProperty('--vt-r', `${endRadius}px`);
        root.classList.add('theme-vt-active');

        const transition = docWithVt.startViewTransition(() => {
          applyThemeClass(nextDark);
          flushSync(() => {
            setDarkMode(nextDark);
          });
        });

        transition.finished.finally(() => {
          root.classList.remove('theme-vt-active');
        });
        return;
      }

      // Synchronized fallback transition for browsers without View Transitions API
      if (!prefersReducedMotion) {
        if (themeFallbackTimerRef.current !== null) {
          window.clearTimeout(themeFallbackTimerRef.current);
        }
        root.classList.add('theme-switching');
        applyThemeClass(nextDark);
        setDarkMode(nextDark);
        themeFallbackTimerRef.current = window.setTimeout(() => {
          root.classList.remove('theme-switching');
          themeFallbackTimerRef.current = null;
        }, 250);
      } else {
        applyThemeClass(nextDark);
        setDarkMode(nextDark);
      }
    },
    [darkMode]
  );

  const recordHistory = useCallback((data: IpIntelligenceReport) => {
    setHistory((prev) => {
      const entry: LookupHistoryItem = {
        ip: data.ip,
        queriedInput: data.queriedInput,
        countryCode: data.geolocation.countryCode,
        city: data.geolocation.city,
        verdictLevel: data.verdict.level,
        verdictLabel: data.verdict.label,
        isVpnOrProxy: data.privacy.isVpn || data.privacy.isProxy || data.privacy.isTor,
        riskScore: data.reputation.riskScore,
        openPortCount: data.openPorts.length,
        pulseCount: data.threatReports.otx.pulseCount,
        queriedAt: data.queriedAt,
      };
      const next = [entry, ...prev.filter((item) => item.ip !== data.ip)].slice(0, 15);
      try {
        localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage failures
      }
      return next;
    });
  }, []);

  const runLookup = useCallback(
    async (target: string, refresh = false) => {
      const cleaned = target.trim();
      if (!cleaned) {
        setError('Enter an IPv4 address, IPv6 address, or domain hostname to inspect.');
        return;
      }

      activeAbortRef.current?.abort();
      const controller = new AbortController();
      activeAbortRef.current = controller;
      const seq = ++lookupSeqRef.current;

      setLoading(true);
      setError(null);
      setPendingTarget(cleaned);
      setInputValue(cleaned);
      setMobileMenuOpen(false);
      setSampleTargetsOpen(false);
      setInspectedFromBatch(false);
      setActiveView((prev) =>
        STANDALONE_VIEWS.has(prev) ? 'overview' : prev
      );

      try {
        const params = new URLSearchParams({ target: cleaned });
        if (refresh) params.set('refresh', '1');

        let data: IpIntelligenceReport | null = null;
        let serverError: Error | null = null;
        const lookupUrl = `/api/lookup?${params.toString()}`;
        const authHeaders = await getAuthBearerHeaders();

        for (let attempt = 0; attempt < 2; attempt += 1) {
          try {
            const res = await fetch(lookupUrl, {
              headers: { Accept: 'application/json', ...authHeaders },
              signal: controller.signal,
            });
            const contentType = res.headers.get('content-type') ?? '';
            if (contentType.includes('application/json')) {
              const payload = await res.json();
              if (!res.ok) {
                if ((res.status === 502 || res.status === 503 || res.status === 504) && attempt === 0) {
                  await new Promise((resolve) => window.setTimeout(resolve, 1000));
                  continue;
                }
                serverError = new Error(
                  payload?.error || 'Lookup failed. Check the IP address and retry.'
                );
              } else {
                data = payload as IpIntelligenceReport;
              }
              break;
            }
            if ((res.status === 502 || res.status === 503 || res.status === 504) && attempt === 0) {
              await new Promise((resolve) => window.setTimeout(resolve, 1000));
              continue;
            }
            break;
          } catch (apiErr) {
            if (apiErr instanceof DOMException && apiErr.name === 'AbortError') {
              return;
            }
            if (attempt === 0) {
              await new Promise((resolve) => window.setTimeout(resolve, 1000));
              continue;
            }
          }
        }

        if (serverError) {
          throw serverError;
        }

        if (lookupSeqRef.current !== seq || controller.signal.aborted) {
          return;
        }

        if (!data) {
          const { lookupIpIntelligenceClient } = await import(
            './services/clientIpIntelligence'
          );
          data = await lookupIpIntelligenceClient(cleaned);
        }

        if (lookupSeqRef.current !== seq || controller.signal.aborted) {
          return;
        }

        setReport(data);
        recordHistory(data);
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          return;
        }
        if (lookupSeqRef.current !== seq) {
          return;
        }
        setError(
          err instanceof Error ? err.message : 'Unable to reach intelligence service.'
        );
      } finally {
        if (lookupSeqRef.current === seq) {
          setLoading(false);
        }
      }
    },
    [recordHistory]
  );

  const detectVisitorIp = useCallback(async (): Promise<string> => {
    const ip = await detectVisitorPublicIp();
    setMyPublicIp(ip);
    return ip;
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      const params = new URLSearchParams(window.location.search);
      const urlIp = params.get('ip')?.trim();
      if (urlIp) {
        if (!cancelled) await runLookup(urlIp);
        return;
      }

      try {
        const myIp = await detectVisitorIp();
        if (!cancelled) await runLookup(myIp);
      } catch {
        if (!cancelled) await runLookup(FALLBACK_TARGET);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [detectVisitorIp, runLookup]);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void runLookup(inputValue, false);
  };

  const handleCheckMyIp = async () => {
    setDetectingMyIp(true);
    setError(null);
    try {
      const ip = myPublicIp ?? (await detectVisitorIp());
      await runLookup(ip, false);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Could not determine your public IP address.'
      );
    } finally {
      setDetectingMyIp(false);
    }
  };

  const handleExportJson = () => {
    if (!report) return;
    downloadFile(
      JSON.stringify(report, null, 2),
      `my-ti-${report.ip.replace(/[:.]/g, '-')}.json`,
      'application/json'
    );
  };

  const handleExportCsv = () => {
    if (!report) return;
    downloadFile(
      buildReportCsv(report, teamPolicy.redactExportsByDefault),
      `my-ti-${report.ip.replace(/[:.]/g, '-')}.csv`,
      'text/csv;charset=utf-8'
    );
  };

  const handleCopyIp = async () => {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(report.ip);
      setCopiedIp(true);
      setTimeout(() => setCopiedIp(false), 1800);
    } catch {
      // Ignore clipboard error
    }
  };

  const handleCopyBrief = async () => {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(
        buildMarkdownBrief(report, teamPolicy.redactExportsByDefault)
      );
      setCopiedBrief(true);
      setTimeout(() => setCopiedBrief(false), 2000);
    } catch {
      // Ignore clipboard error
    }
  };

  const handleClearHistory = () => {
    setHistory([]);
    try {
      localStorage.removeItem(HISTORY_STORAGE_KEY);
    } catch {
      // Ignore
    }
  };

  const handleEscalateToCase = useCallback((targetReport: IpIntelligenceReport) => {
    const obs = [
      targetReport.ip,
      ...(targetReport.network.asn ? [targetReport.network.asn] : []),
      ...targetReport.vulnerabilities.slice(0, 5).map((v) => v.cveId),
    ];
    setDraftCaseRequest({
      title: `Investigate ${targetReport.ip} — ${targetReport.verdict.label}`,
      severity:
        targetReport.verdict.level === 'high_risk'
          ? 'critical'
          : targetReport.verdict.level === 'elevated' ||
            targetReport.verdict.level === 'anonymizer'
          ? 'high'
          : 'medium',
      summary: targetReport.verdict.summary,
      observables: obs,
      tags: ['escalated-lookup', targetReport.verdict.level],
    });
    setActiveView('incident_osint');
  }, []);

  const navItems = useMemo<Array<{ id: ActiveView; label: string }>>(() => {
    const configured = [...siteDesign.navTabs]
      .sort((a, b) => a.order - b.order)
      .filter((t) => t.visible || t.id === 'admin')
      .map((t) => ({ id: mapNavTabToView(t.id), label: t.label }));
    // Insert Batch right after Overview so multi-IP triage remains one click away
    const idx = configured.findIndex((i) => i.id === 'overview');
    const batchEntry = { id: 'batch' as ActiveView, label: 'Batch' };
    if (idx >= 0) {
      configured.splice(idx + 1, 0, batchEntry);
    } else {
      configured.unshift(batchEntry);
    }
    return configured;
  }, [siteDesign.navTabs]);

  const quickTargets = useMemo(
    () =>
      siteDesign.sampleTargets.map((s) => ({
        ip: s.ip,
        label: s.label,
        context: s.tag,
      })),
    [siteDesign.sampleTargets]
  );

  const accent = ACCENT_THEME[siteDesign.accentPreset] ?? ACCENT_THEME.obsidian;
  const uiLabels = useMemo(
    () => ({ ...DEFAULT_UI_LABELS, ...(siteDesign.uiLabels ?? {}) }),
    [siteDesign.uiLabels]
  );
  const uiStyle = useMemo(
    () => ({ ...DEFAULT_UI_STYLE, ...(siteDesign.uiStyle ?? {}) }),
    [siteDesign.uiStyle]
  );
  const customBtnRadius = BUTTON_RADIUS_MAP[uiStyle.buttonRadius] ?? BUTTON_RADIUS_MAP.md;
  const primaryBtnStyle = useMemo(
    () => ({
      backgroundColor: uiStyle.primaryButtonColor,
      color: uiStyle.primaryButtonTextColor,
      borderRadius: customBtnRadius,
    }),
    [uiStyle.primaryButtonColor, uiStyle.primaryButtonTextColor, customBtnRadius]
  );
  const headerActionBtnStyle = useMemo(
    () => ({
      backgroundColor: uiStyle.headerActionColor,
      color: uiStyle.headerActionTextColor,
      borderRadius: customBtnRadius,
    }),
    [uiStyle.headerActionColor, uiStyle.headerActionTextColor, customBtnRadius]
  );
  const customElements = useMemo(
    () => (Array.isArray(siteDesign.customElements) ? siteDesign.customElements : []),
    [siteDesign.customElements]
  );
  const hasFooterContent = useMemo(
    () =>
      Boolean(uiLabels.footerText.trim()) ||
      customElements.some((el) => el.visible && el.placement === 'footer'),
    [uiLabels.footerText, customElements]
  );
  const handleCustomInternalAction = useCallback((url: string) => {
    const hash = url.replace(/^#/, '').trim();
    if (!hash) return;
    if (hash === 'batch') {
      setActiveView('batch');
      return;
    }
    const validTabIds: NavTabId[] = [
      'overview',
      'threat_reports',
      'provider_matrix',
      'network_whois',
      'correlated',
      'privacy',
      'api_usage',
      'forensics',
      'vuln_intel',
      'incident_osint',
      'admin',
    ];
    if (validTabIds.includes(hash as NavTabId)) {
      const target = mapNavTabToView(hash as NavTabId);
      setActiveView(target);
      if (!STANDALONE_VIEWS.has(target)) {
        setDisplayMode('structured');
      }
      return;
    }
    if (hash === 'threats' || hash === 'ports' || hash === 'geolocation' || hash === 'usage') {
      setActiveView(hash);
      if (hash !== 'usage') {
        setDisplayMode('structured');
      }
    }
  }, []);

  const verdictVisual = report ? getVerdictVisual(report.verdict.level) : null;
  const isViewingOwnIp = Boolean(report && myPublicIp && report.ip === myPublicIp);

  const privacySummaryLabel = report
    ? report.privacy.isTor
      ? 'Tor Exit Node'
      : report.privacy.isVpn
      ? report.privacy.vpnOperator?.name
        ? `VPN · ${report.privacy.vpnOperator.name}`
        : 'VPN Detected'
      : report.privacy.isProxy
      ? 'Proxy Detected'
      : report.privacy.isRelay
      ? 'Privacy Relay'
      : report.privacy.isHosting
      ? 'Hosting / Cloud'
      : report.privacy.isMobile
      ? 'Mobile Carrier'
      : 'Direct / Residential'
    : '—';

  const activeEnginesCount = report
    ? report.threatReports.providers.filter((p) => p.status === 'live').length
    : 0;
  const flaggedEnginesCount = report
    ? report.threatReports.providers.filter(
        (p) =>
          p.status === 'live' &&
          (p.verdict === 'malicious' || p.verdict === 'suspicious')
      ).length
    : 0;
  const liveSourcesCount = report ? report.sources.filter((s) => s.ok).length : 0;
  const totalSourcesCount = report ? report.sources.length : 0;
  const heroRiskScore = report?.reputation.riskScore ?? null;
  const heroRiskBarTone =
    heroRiskScore === null
      ? 'bg-slate-300 dark:bg-zinc-700'
      : heroRiskScore >= 60
      ? 'bg-red-600 dark:bg-red-500'
      : heroRiskScore >= 30
      ? 'bg-amber-500 dark:bg-amber-400'
      : 'bg-emerald-600 dark:bg-emerald-500';
  const heroRiskTextTone =
    heroRiskScore === null
      ? 'text-slate-600 dark:text-zinc-400'
      : heroRiskScore >= 60
      ? 'text-red-700 dark:text-red-400'
      : heroRiskScore >= 30
      ? 'text-amber-700 dark:text-amber-400'
      : 'text-emerald-700 dark:text-emerald-400';

  const sidebarContent = (
    <div className="flex flex-col h-full divide-y divide-slate-200/80 dark:divide-zinc-800/80">
      {/* Visitor's Own Public IP */}
      <div className="p-3.5 space-y-2">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-[11px] font-semibold text-slate-500 dark:text-zinc-400">
            Your Public IP
          </h2>
          {myPublicIp && (
            <button
              type="button"
              onClick={() => void runLookup(myPublicIp)}
              className="text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline cursor-pointer"
            >
              Inspect
            </button>
          )}
        </div>
        <button
          type="button"
          onClick={handleCheckMyIp}
          disabled={detectingMyIp}
          className={`w-full text-left px-3 py-2.5 rounded-lg border transition-colors cursor-pointer ${
            isViewingOwnIp
              ? 'border-sky-300 dark:border-sky-500/40 bg-sky-50/70 dark:bg-sky-500/[0.08]'
              : 'border-slate-200/90 dark:border-zinc-800/80 bg-slate-50/60 dark:bg-[#0A0A0C] hover:bg-slate-100/70 dark:hover:bg-zinc-900/90'
          }`}
        >
          <div className="font-mono text-xs font-semibold text-slate-900 dark:text-zinc-100 truncate">
            {myPublicIp ?? (detectingMyIp ? 'Detecting...' : 'Click to detect')}
          </div>
          <p className="text-[11px] text-slate-500 dark:text-zinc-400 mt-0.5 truncate">
            Direct browser IP detection
          </p>
        </button>
      </div>

      {/* Recent Lookups */}
      <div className="p-3.5 flex-1 overflow-y-auto space-y-2">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-[11px] font-semibold text-slate-500 dark:text-zinc-400">
            Recent Lookups
          </h2>
          {history.length > 0 && (
            <button
              type="button"
              onClick={handleClearHistory}
              className="inline-flex items-center gap-1 text-[11px] text-slate-500 hover:text-slate-900 dark:text-zinc-400 dark:hover:text-zinc-200 transition-colors cursor-pointer"
            >
              <Trash2 className="w-3 h-3" aria-hidden="true" />
              <span>Clear</span>
            </button>
          )}
        </div>

        {history.length === 0 ? (
          <p className="text-xs text-slate-500 dark:text-zinc-500 leading-relaxed">
            Inspected IPs appear here for quick re-entry.
          </p>
        ) : (
          <ul className="space-y-1">
            {history.map((item) => {
              const isActive =
                report?.ip === item.ip &&
                !STANDALONE_VIEWS.has(activeView);
              const vis = getVerdictVisual(item.verdictLevel);
              return (
                <li key={item.ip}>
                  <button
                    type="button"
                    onClick={() => void runLookup(item.ip)}
                    className={`w-full text-left px-2.5 py-2 rounded-lg border transition-colors cursor-pointer ${
                      isActive
                        ? 'border-slate-200 dark:border-zinc-800 bg-slate-100/90 dark:bg-[#141418] text-slate-900 dark:text-zinc-100'
                        : 'border-transparent hover:bg-slate-100/70 dark:hover:bg-zinc-900/70 text-slate-700 dark:text-zinc-300'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-medium truncate">
                        {item.ip}
                      </span>
                      <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-slate-500 dark:text-zinc-500 shrink-0">
                        {item.countryCode && (
                          <CountryFlag
                            countryCode={item.countryCode}
                            className="w-3.5 h-[10px]"
                          />
                        )}
                        <span>{item.countryCode ?? '—'}</span>
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-zinc-400 mt-0.5">
                      <span className={`font-medium truncate ${vis.textClass}`}>
                        {item.verdictLabel}
                      </span>
                      {item.riskScore !== null && (
                        <span className="font-mono text-[11px] text-slate-500 dark:text-zinc-400 shrink-0 tabular-nums">
                          {item.riskScore}
                        </span>
                      )}
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </div>

      {/* Custom Sidebar Widgets (Admin Block Builder) */}
      <CustomUiElements
        elements={customElements}
        placement="sidebar"
        onInternalAction={handleCustomInternalAction}
      />
    </div>
  );

  return (
    <div className="min-h-screen flex flex-col bg-[#F6F7F9] dark:bg-black text-slate-900 dark:text-zinc-100">
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-30 h-13 bg-white/95 dark:bg-[#050506]/95 backdrop-blur-md border-b border-slate-200/90 dark:border-zinc-800/80">
        <div className="h-full w-full px-4 sm:px-6 flex items-center justify-between gap-4 lg:gap-8">
          {/* Zone 1: Single-line Brand Wordmark */}
          <a
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              setActiveView('overview');
              setDisplayMode('structured');
              setSampleTargetsOpen(false);
            }}
            className="inline-flex items-center gap-2 text-sm sm:text-[15px] font-bold tracking-tight text-slate-900 dark:text-zinc-100 whitespace-nowrap shrink-0 min-h-[44px] lg:min-h-0"
          >
            {renderUiIcon(uiStyle.brandIcon, `w-4 h-4 shrink-0 ${accent.brandIcon}`)}
            <span>{siteDesign.brandName}</span>
          </a>

          {/* Zone 2: Clean single-line section navigation on desktop */}
          <nav
            aria-label="Intelligence report sections"
            className="hidden lg:flex items-center h-full gap-4 xl:gap-5 text-[12.5px] font-medium overflow-x-auto no-scrollbar min-w-0"
          >
            {navItems.map((item) => {
              const active = STANDALONE_VIEWS.has(item.id)
                ? activeView === item.id
                : activeView === item.id && displayMode === 'structured';
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setActiveView(item.id);
                    setSampleTargetsOpen(false);
                    if (!STANDALONE_VIEWS.has(item.id)) {
                      setDisplayMode('structured');
                    }
                  }}
                  className={`relative h-full inline-flex items-center whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                    active
                      ? 'text-slate-900 dark:text-zinc-100'
                      : 'text-slate-500 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-200'
                  }`}
                >
                  <span>{item.label}</span>
                  <span
                    aria-hidden="true"
                    className={`absolute inset-x-0 bottom-0 h-[2px] rounded-full transition-opacity duration-150 ${
                      active
                        ? `${accent.underline} opacity-100`
                        : 'bg-transparent opacity-0'
                    }`}
                  />
                </button>
              );
            })}
          </nav>

          {/* Zone 3: Admin Auth Status + Primary Action */}
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setActiveView('admin')}
              title={
                isAdmin
                  ? `Signed in as Admin (${localAdminUser?.username ?? currentUser?.email ?? ''})`
                  : currentUser
                  ? `Signed in as ${currentUser.email ?? currentUser.uid}`
                  : 'Admin Sign-In'
              }
              style={{ borderRadius: customBtnRadius }}
              className={`hidden sm:inline-flex items-center gap-1.5 h-9 px-2.5 text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                isAdmin
                  ? 'border-emerald-200 dark:border-emerald-500/30 bg-emerald-50/70 dark:bg-emerald-500/[0.08] text-emerald-700 dark:text-emerald-400'
                  : 'border-slate-200/90 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-600 dark:text-zinc-300 hover:bg-slate-100 dark:hover:bg-zinc-900'
              }`}
            >
              {isAdmin ? (
                <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
              ) : (
                renderUiIcon(uiStyle.adminButtonIcon, 'w-3.5 h-3.5')
              )}
              <span>
                {isAdmin
                  ? localAdminUser?.username ?? adminRole ?? uiLabels.adminButtonLabel
                  : currentUser
                  ? 'Account'
                  : uiLabels.adminButtonLabel}
              </span>
            </button>

            <button
              type="button"
              onClick={report ? handleExportJson : handleCheckMyIp}
              disabled={!report && detectingMyIp}
              style={headerActionBtnStyle}
              className="inline-flex items-center justify-center gap-1.5 h-9 px-3.5 text-xs font-medium disabled:opacity-60 hover:opacity-90 transition-opacity whitespace-nowrap shrink-0 cursor-pointer"
            >
              {report ? (
                <>
                  {renderUiIcon(uiStyle.exportJsonButtonIcon, 'w-3.5 h-3.5')}
                  <span className="hidden sm:inline">{uiLabels.exportJsonButtonLabel}</span>
                  <span className="sm:hidden">{uiLabels.jsonToggleLabel}</span>
                </>
              ) : (
                <>
                  {renderUiIcon(uiStyle.myIpButtonIcon, 'w-3.5 h-3.5')}
                  <span>{uiLabels.myIpButtonLabel}</span>
                </>
              )}
            </button>
          </div>
        </div>
      </header>

      {siteDesign.showAnnouncementBanner && siteDesign.announcementText.trim() && (
        <div className="border-b border-slate-200/80 dark:border-zinc-800/80 bg-slate-100/70 dark:bg-[#08080A] px-4 sm:px-6 py-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px]">
          <span className="text-slate-700 dark:text-zinc-300 truncate min-w-0">
            {siteDesign.announcementText}
          </span>
          {isAdmin && (
            <span className="font-mono text-emerald-700 dark:text-emerald-400 shrink-0">
              SOC Mode: Active
            </span>
          )}
        </div>
      )}

      {/* Custom Top Bar Blocks (Admin Block Builder) */}
      <CustomUiElements
        elements={customElements}
        placement="top_bar"
        onInternalAction={handleCustomInternalAction}
      />

      {/* Full-Width Workspace Body */}
      <div className="flex-1 flex w-full">
        {/* Desktop Collapsible Sidebar */}
        {sidebarOpen && (
          <aside className="hidden lg:block w-60 shrink-0 border-r border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#050506]">
            <div className="sticky top-13 h-[calc(100vh-3.25rem)]">{sidebarContent}</div>
          </aside>
        )}

        {/* Mobile Drawer */}
        {mobileMenuOpen && (
          <div className="fixed inset-0 z-40 lg:hidden flex">
            <div
              className="fixed inset-0 bg-black/75 backdrop-blur-[2px]"
              onClick={() => setMobileMenuOpen(false)}
              aria-hidden="true"
            />
            <div className="relative z-50 w-72 max-w-[85vw] bg-white dark:bg-[#050506] border-r border-slate-200 dark:border-zinc-800 flex flex-col h-full shadow-2xl">
              <div className="flex items-center justify-between px-4 py-3 border-b border-slate-200/90 dark:border-zinc-800/80">
                <span className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
                  Public IP &amp; History
                </span>
                <button
                  type="button"
                  onClick={() => setMobileMenuOpen(false)}
                  aria-label="Close sidebar"
                  className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 dark:text-zinc-400 dark:hover:text-zinc-100 transition-colors cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <div className="flex-1 overflow-y-auto">{sidebarContent}</div>
            </div>
          </div>
        )}

        {/* Main Viewport */}
        <main id="top" className="flex-1 min-w-0 px-4 sm:px-6 py-4 sm:py-5">
          <div className="max-w-[1440px] mx-auto w-full space-y-5">
            {/* Unified Command & Utility Bar (consistent h-9 control heights) */}
            <div className="space-y-2.5">
              <form
                onSubmit={handleSubmit}
                className="flex flex-col lg:flex-row items-stretch lg:items-center gap-2"
              >
                <div className="flex items-center gap-2 flex-1 min-w-0">
                  <button
                    type="button"
                    onClick={() => setMobileMenuOpen(true)}
                    aria-label="Open history sidebar"
                    className="lg:hidden inline-flex items-center justify-center h-11 w-11 sm:h-9 sm:w-9 rounded-lg border border-slate-200/90 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-700 dark:text-zinc-300 hover:bg-slate-100 dark:hover:bg-zinc-900 transition-colors shrink-0 cursor-pointer"
                  >
                    <Menu className="w-4 h-4" aria-hidden="true" />
                  </button>

                  <button
                    type="button"
                    onClick={() => setSidebarOpen((prev) => !prev)}
                    aria-label={sidebarOpen ? 'Collapse sidebar' : 'Expand sidebar'}
                    title={
                      sidebarOpen
                        ? 'Hide sidebar for full screen'
                        : 'Show public IP & history sidebar'
                    }
                    className="hidden lg:inline-flex items-center justify-center h-9 w-9 rounded-lg border border-slate-200/90 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-600 dark:text-zinc-300 hover:bg-slate-100 dark:hover:bg-zinc-900 transition-colors shrink-0 cursor-pointer"
                  >
                    {sidebarOpen ? (
                      <PanelLeftClose className="w-4 h-4" aria-hidden="true" />
                    ) : (
                      <PanelLeftOpen className="w-4 h-4" aria-hidden="true" />
                    )}
                  </button>

                  <div className="relative flex-1 min-w-0">
                    <Search
                      className="w-4 h-4 text-slate-400 dark:text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                      aria-hidden="true"
                    />
                    <input
                      ref={searchInputRef}
                      type="text"
                      value={inputValue}
                      onChange={(e) => setInputValue(e.target.value)}
                      placeholder={uiLabels.searchPlaceholder}
                      aria-label="IP address or hostname"
                      spellCheck={false}
                      autoComplete="off"
                      className="w-full h-11 sm:h-9 pl-9 pr-10 text-sm font-mono rounded-lg border border-slate-200/90 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-900 dark:text-zinc-100 placeholder:font-sans placeholder:text-xs sm:placeholder:text-sm placeholder:text-slate-400 dark:placeholder:text-zinc-500 focus:outline-none focus:ring-2 focus:ring-sky-500/35 focus:border-sky-600 dark:focus:border-sky-500 shadow-[0_1px_2px_rgba(15,23,42,0.03)] dark:shadow-none"
                    />
                    {inputValue ? (
                      <button
                        type="button"
                        onClick={() => {
                          setInputValue('');
                          searchInputRef.current?.focus();
                        }}
                        aria-label="Clear target input"
                        className="inline-flex items-center justify-center w-9 h-9 sm:w-6 sm:h-6 rounded-md text-slate-400 hover:text-slate-700 dark:text-zinc-500 dark:hover:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 absolute right-1 top-1/2 -translate-y-1/2 transition-colors cursor-pointer"
                      >
                        <X className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                    ) : (
                      <kbd
                        aria-hidden="true"
                        className="hidden sm:inline-flex items-center justify-center w-5 h-5 text-[11px] font-mono text-slate-400 dark:text-zinc-500 border border-slate-200 dark:border-zinc-800 rounded bg-slate-50 dark:bg-[#050506] absolute right-2 top-1/2 -translate-y-1/2 pointer-events-none"
                      >
                        /
                      </kbd>
                    )}
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="submit"
                    disabled={loading}
                    style={primaryBtnStyle}
                    className="inline-flex items-center justify-center gap-1.5 h-11 sm:h-9 px-3.5 sm:px-4 text-xs sm:text-[13px] font-medium disabled:opacity-60 hover:opacity-90 transition-opacity whitespace-nowrap shrink-0 cursor-pointer flex-1 sm:flex-initial"
                  >
                    {!loading && renderUiIcon(uiStyle.searchButtonIcon, 'w-3.5 h-3.5')}
                    <span>{loading ? 'Inspecting...' : uiLabels.searchButtonLabel}</span>
                  </button>

                  <button
                    type="button"
                    onClick={handleCheckMyIp}
                    disabled={loading || detectingMyIp}
                    style={{ borderRadius: customBtnRadius }}
                    className="inline-flex items-center justify-center gap-1.5 h-11 sm:h-9 px-3 text-xs sm:text-[13px] font-medium border border-slate-200/90 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    title="Inspect your real public IP address"
                  >
                    {renderUiIcon(uiStyle.myIpButtonIcon, 'w-3.5 h-3.5')}
                    <span>{detectingMyIp ? '...' : uiLabels.myIpButtonLabel}</span>
                  </button>

                  {/* Sample Targets Preset Menu */}
                  <div ref={sampleTargetsRef} className="relative shrink-0">
                    <button
                      type="button"
                      aria-expanded={sampleTargetsOpen}
                      aria-haspopup="menu"
                      onClick={() => setSampleTargetsOpen((prev) => !prev)}
                      style={{ borderRadius: customBtnRadius }}
                      className={`inline-flex items-center justify-center gap-1 h-11 sm:h-9 px-2.5 sm:px-3 text-xs sm:text-[13px] font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        sampleTargetsOpen
                          ? 'border-sky-300 dark:border-sky-500/40 bg-sky-50/70 dark:bg-sky-500/[0.08] text-sky-900 dark:text-zinc-100'
                          : 'border-slate-200/90 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900'
                      }`}
                    >
                      <span>{uiLabels.samplesButtonLabel}</span>
                      <ChevronDown
                        className={`w-3.5 h-3.5 transition-transform duration-150 ${
                          sampleTargetsOpen ? 'rotate-180' : ''
                        }`}
                        aria-hidden="true"
                      />
                    </button>

                    {sampleTargetsOpen && (
                      <div
                        role="menu"
                        aria-label="Sample target IP addresses"
                        className="animate-dropdown-enter fixed sm:absolute left-4 right-4 sm:left-auto sm:right-0 top-[7.75rem] sm:top-[calc(100%+6px)] sm:w-80 rounded-xl border border-slate-200/90 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] shadow-xl dark:shadow-[0_20px_50px_rgba(0,0,0,0.85)] overflow-hidden z-50"
                      >
                        <div className="px-3.5 py-2.5 border-b border-slate-200/80 dark:border-zinc-800/80 bg-slate-50/80 dark:bg-[#050506]">
                          <p className="text-xs font-semibold text-slate-800 dark:text-zinc-200">
                            Sample Targets
                          </p>
                          <p className="text-[11px] text-slate-500 dark:text-zinc-400 mt-0.5">
                            Reference IPs across VPN, Tor, and clean hosts
                          </p>
                        </div>
                        <ul className="divide-y divide-slate-100 dark:divide-zinc-900/90 p-1.5 max-h-[60vh] overflow-y-auto">
                          {quickTargets.map((item) => {
                            const isActive = report?.ip === item.ip;
                            return (
                              <li key={item.ip}>
                                <button
                                  type="button"
                                  role="menuitem"
                                  onClick={() => void runLookup(item.ip)}
                                  className={`w-full text-left px-3 py-2.5 sm:py-2 rounded-lg transition-colors cursor-pointer ${
                                    isActive
                                      ? 'bg-sky-50/90 dark:bg-[#141418] text-sky-900 dark:text-zinc-100'
                                      : 'hover:bg-slate-50 dark:hover:bg-zinc-900/80 text-slate-800 dark:text-zinc-200'
                                  }`}
                                >
                                  <div className="flex items-center justify-between gap-2">
                                    <span className="font-mono text-xs font-semibold truncate">
                                      {item.ip}
                                    </span>
                                    <span className="text-[11px] font-medium text-slate-500 dark:text-zinc-400 shrink-0">
                                      {item.label}
                                    </span>
                                  </div>
                                  <p className="text-[11px] text-slate-500 dark:text-zinc-500 truncate mt-0.5">
                                    {item.context}
                                  </p>
                                </button>
                              </li>
                            );
                          })}
                        </ul>
                      </div>
                    )}
                  </div>

                  {report && !loading && !STANDALONE_VIEWS.has(activeView) && (
                    <button
                      type="button"
                      aria-pressed={displayMode === 'json'}
                      onClick={() =>
                        setDisplayMode((prev) =>
                          prev === 'json' ? 'structured' : 'json'
                        )
                      }
                      title={
                        displayMode === 'json'
                          ? 'Return to structured view'
                          : 'Inspect raw JSON payload'
                      }
                      style={{ borderRadius: customBtnRadius }}
                      className={`inline-flex items-center justify-center gap-1.5 h-11 w-11 sm:w-auto sm:h-9 sm:px-3 text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        displayMode === 'json'
                          ? 'border-sky-300 dark:border-sky-500/40 bg-sky-50/80 dark:bg-sky-500/[0.12] text-sky-900 dark:text-sky-300'
                          : 'border-slate-200/90 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900'
                      }`}
                      aria-label={displayMode === 'json' ? 'Return to structured view' : 'Inspect raw JSON payload'}
                    >
                      <Braces className="w-3.5 h-3.5" aria-hidden="true" />
                      <span className="hidden sm:inline">{uiLabels.jsonToggleLabel}</span>
                    </button>
                  )}

                  {/* Fixed-size Animated Theme Switch (zero geometry shift) */}
                  <button
                    type="button"
                    onClick={handleToggleTheme}
                    aria-label={darkMode ? 'Switch to light theme' : 'Switch to dark theme'}
                    title={darkMode ? 'Switch to light mode' : 'Switch to dark mode'}
                    className="relative inline-flex items-center justify-center h-11 w-11 sm:h-9 sm:w-9 rounded-lg border border-slate-200/90 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 transition-colors shrink-0 cursor-pointer overflow-hidden"
                  >
                    <Sun
                      aria-hidden="true"
                      className={`w-4 h-4 absolute transition-all duration-200 ${
                        darkMode
                          ? 'opacity-100 rotate-0 scale-100'
                          : 'opacity-0 -rotate-90 scale-75'
                      }`}
                    />
                    <Moon
                      aria-hidden="true"
                      className={`w-4 h-4 absolute transition-all duration-200 ${
                        darkMode
                          ? 'opacity-0 rotate-90 scale-75'
                          : 'opacity-100 rotate-0 scale-100'
                      }`}
                    />
                  </button>
                </div>
              </form>

              {/* Mobile & Tablet Nav + Secondary Report Actions */}
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-2 text-xs">
                <nav
                  aria-label="Mobile section navigation"
                  className="flex lg:hidden items-center gap-1.5 overflow-x-auto no-scrollbar pb-0.5 -mx-1 px-1"
                >
                  {navItems.map((item) => {
                    const active = STANDALONE_VIEWS.has(item.id)
                      ? activeView === item.id
                      : activeView === item.id && displayMode === 'structured';
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => {
                          setActiveView(item.id);
                          setSampleTargetsOpen(false);
                          if (!STANDALONE_VIEWS.has(item.id)) {
                            setDisplayMode('structured');
                          }
                        }}
                        className={`min-h-[40px] px-3 py-1.5 text-xs font-medium rounded-lg whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                          active
                            ? accent.pillActive
                            : 'bg-white dark:bg-[#0A0A0C] text-slate-600 dark:text-zinc-300 border border-slate-200/90 dark:border-zinc-800 hover:bg-slate-100 dark:hover:bg-zinc-900'
                        }`}
                      >
                        {item.label}
                      </button>
                    );
                  })}
                </nav>

                {report && !loading && !STANDALONE_VIEWS.has(activeView) && (
                  <div className="flex flex-wrap items-center justify-between sm:justify-end gap-x-3 gap-y-1.5 lg:ml-auto text-xs border-t border-slate-200/60 dark:border-zinc-800/60 pt-2 md:border-t-0 md:pt-0">
                    {inspectedFromBatch && batchResults.length > 0 && (
                      <>
                        <button
                          type="button"
                          onClick={() => setActiveView('batch')}
                          className="inline-flex items-center gap-1.5 min-h-[36px] sm:min-h-0 font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap cursor-pointer"
                        >
                          <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Back to Batch ({batchResults.length})</span>
                        </button>
                        <span className="text-slate-300 dark:text-zinc-800 hidden sm:inline" aria-hidden="true">
                          ·
                        </span>
                      </>
                    )}
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                      <button
                        type="button"
                        onClick={() => void runLookup(report.ip, true)}
                        className="inline-flex items-center gap-1.5 min-h-[36px] sm:min-h-0 text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-100 transition-colors whitespace-nowrap cursor-pointer"
                      >
                        {renderUiIcon(uiStyle.refreshButtonIcon, 'w-3.5 h-3.5')}
                        <span>{uiLabels.refreshButtonLabel}</span>
                      </button>
                      <span className="text-slate-300 dark:text-zinc-800" aria-hidden="true">
                        ·
                      </span>
                      <button
                        type="button"
                        onClick={handleCopyBrief}
                        className="inline-flex items-center gap-1.5 min-h-[36px] sm:min-h-0 text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-100 transition-colors whitespace-nowrap cursor-pointer"
                      >
                        {copiedBrief ? (
                          <ClipboardCheck
                            className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400"
                            aria-hidden="true"
                          />
                        ) : (
                          renderUiIcon(uiStyle.copyMarkdownButtonIcon, 'w-3.5 h-3.5')
                        )}
                        <span>{copiedBrief ? 'Copied Brief' : uiLabels.copyMarkdownButtonLabel}</span>
                      </button>
                      <span className="text-slate-300 dark:text-zinc-800" aria-hidden="true">
                        ·
                      </span>
                      <button
                        type="button"
                        onClick={handleExportCsv}
                        className="inline-flex items-center gap-1.5 min-h-[36px] sm:min-h-0 text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-100 transition-colors whitespace-nowrap cursor-pointer"
                      >
                        {renderUiIcon(uiStyle.exportCsvButtonIcon, 'w-3.5 h-3.5')}
                        <span>{uiLabels.exportCsvButtonLabel}</span>
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>

          {/* Dedicated Standalone Views: Batch, API Usage, Vuln/Nmap/VT, Forensics/SIEM, TheHive/Maltego, Admin */}
          {activeView === 'batch' ? (
            <div key="view-batch" className="animate-view-enter">
              <Suspense
                fallback={
                  <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] p-6 space-y-3">
                    <div className="h-5 w-48 rounded bg-slate-200 dark:bg-zinc-900 animate-pulse" />
                    <div className="h-28 w-full rounded-lg bg-slate-100 dark:bg-zinc-900 animate-pulse" />
                  </div>
                }
              >
                <BatchLookupPanel
                  rawInput={batchInput}
                  onRawInputChange={setBatchInput}
                  results={batchResults}
                  onResultsChange={setBatchResults}
                  durationMs={batchDurationMs}
                  onDurationMsChange={setBatchDurationMs}
                  refreshMode={batchRefreshMode}
                  onRefreshModeChange={setBatchRefreshMode}
                  onRecordHistory={recordHistory}
                  onInspectReport={(selectedReport) => {
                    setReport(selectedReport);
                    recordHistory(selectedReport);
                    setInputValue(selectedReport.ip);
                    setError(null);
                    setLoading(false);
                    setInspectedFromBatch(true);
                    setDisplayMode('structured');
                    setActiveView('overview');
                    window.scrollTo({ top: 0, behavior: 'smooth' });
                  }}
                />
              </Suspense>
            </div>
          ) : activeView === 'usage' ? (
            <div key="view-usage" className="animate-view-enter">
              <Suspense
                fallback={
                  <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] p-6 space-y-3">
                    <div className="h-5 w-52 rounded bg-slate-200 dark:bg-zinc-900 animate-pulse" />
                    <div className="h-48 w-full rounded-lg bg-slate-100 dark:bg-zinc-900 animate-pulse" />
                  </div>
                }
              >
                <ApiUsagePanel
                  onInspectIp={(ip) => {
                    setActiveView('overview');
                    setDisplayMode('structured');
                    void runLookup(ip);
                  }}
                />
              </Suspense>
            </div>
          ) : activeView === 'vuln_intel' ? (
            <div key="view-vuln-intel" className="animate-view-enter">
              <Suspense
                fallback={
                  <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] p-6 space-y-3">
                    <div className="h-5 w-56 rounded bg-slate-200 dark:bg-zinc-900 animate-pulse" />
                    <div className="h-48 w-full rounded-lg bg-slate-100 dark:bg-zinc-900 animate-pulse" />
                  </div>
                }
              >
                <NetworkVulnVtPanel
                  activeReport={report}
                  initialIoc={pendingIocPivot}
                  onLookupIp={(ip) => {
                    setPendingIocPivot(null);
                    setActiveView('overview');
                    setDisplayMode('structured');
                    void runLookup(ip);
                  }}
                />
              </Suspense>
            </div>
          ) : activeView === 'forensics' ? (
            <div key="view-forensics" className="animate-view-enter">
              <Suspense
                fallback={
                  <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] p-6 space-y-3">
                    <div className="h-5 w-56 rounded bg-slate-200 dark:bg-zinc-900 animate-pulse" />
                    <div className="h-48 w-full rounded-lg bg-slate-100 dark:bg-zinc-900 animate-pulse" />
                  </div>
                }
              >
                <ForensicsSiemWorkbench
                  onLookupIp={(ip) => {
                    setActiveView('overview');
                    setDisplayMode('structured');
                    void runLookup(ip);
                  }}
                  onLookupIoc={(indicator) => {
                    setPendingIocPivot(indicator);
                    setActiveView('vuln_intel');
                  }}
                />
              </Suspense>
            </div>
          ) : activeView === 'incident_osint' ? (
            <div key="view-incident-osint" className="animate-view-enter">
              <FirebaseErrorBoundary sectionLabel="TheHive & Maltego Workbench">
                <Suspense
                  fallback={
                    <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] p-6 space-y-3">
                      <div className="h-5 w-56 rounded bg-slate-200 dark:bg-zinc-900 animate-pulse" />
                      <div className="h-48 w-full rounded-lg bg-slate-100 dark:bg-zinc-900 animate-pulse" />
                    </div>
                  }
                >
                  <IncidentOsintPanel
                    activeReport={report}
                    currentUser={currentUser}
                    isAdmin={isAdmin}
                    adminRole={adminRole}
                    draftCaseRequest={draftCaseRequest}
                    onClearDraftRequest={() => setDraftCaseRequest(null)}
                    onLookupIp={(ip) => {
                      setActiveView('overview');
                      setDisplayMode('structured');
                      void runLookup(ip);
                    }}
                    onLookupIoc={(indicator) => {
                      setPendingIocPivot(indicator);
                      setActiveView('vuln_intel');
                    }}
                  />
                </Suspense>
              </FirebaseErrorBoundary>
            </div>
          ) : activeView === 'admin' ? (
            <div key="view-admin" className="animate-view-enter">
              <FirebaseErrorBoundary sectionLabel="Admin Console">
                <Suspense
                  fallback={
                    <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] p-6 space-y-3">
                      <div className="h-5 w-56 rounded bg-slate-200 dark:bg-zinc-900 animate-pulse" />
                      <div className="h-48 w-full rounded-lg bg-slate-100 dark:bg-zinc-900 animate-pulse" />
                    </div>
                  }
                >
                  <AdminConsolePanel
                    currentUser={currentUser}
                    localAdminUser={localAdminUser}
                    onLocalAdminSignedIn={handleLocalAdminSignedIn}
                    onLocalAdminSignedOut={handleLocalAdminSignedOut}
                    isAdmin={isAdmin}
                    adminRole={adminRole}
                    siteDesign={siteDesign}
                    onSiteDesignUpdated={setSiteDesign}
                    teamPolicy={teamPolicy}
                    onTeamPolicyUpdated={setTeamPolicy}
                  />
                </Suspense>
              </FirebaseErrorBoundary>
            </div>
          ) : (
            <>
              {/* Inline Error Alert */}
              {error && (
                <div
                  role="alert"
                  className="flex items-start gap-3 p-4 rounded-xl border border-red-200 dark:border-red-900/60 bg-red-50/90 dark:bg-red-950/30 text-sm text-red-800 dark:text-red-300"
                >
                  <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
                  <div className="min-w-0">
                    <p className="font-medium">Unable to inspect target</p>
                    <p className="text-xs mt-0.5 opacity-90">{error}</p>
                  </div>
                </div>
              )}

              {/* Loading Skeleton */}
              {loading && <InvestigationSkeleton targetLabel={pendingTarget} />}

              {/* Empty State */}
              {!loading && !report && (
                <div className="space-y-4">
                  <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] px-6 py-12 text-center space-y-4">
                    <h1 className="text-xl font-semibold text-slate-900 dark:text-zinc-100">
                      {uiLabels.emptyStateHeading}
                    </h1>
                    <p className="text-sm text-slate-500 dark:text-zinc-400 max-w-lg mx-auto">
                      {uiLabels.emptyStateBody}
                    </p>
                    <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
                      {quickTargets.slice(0, 4).map((t) => (
                        <button
                          key={t.ip}
                          type="button"
                          onClick={() => void runLookup(t.ip)}
                          className="px-3.5 py-2 text-xs font-mono rounded-lg border border-slate-200/90 dark:border-zinc-800 hover:bg-slate-100 dark:hover:bg-zinc-900 text-slate-800 dark:text-zinc-200 transition-colors cursor-pointer"
                        >
                          {t.ip} ({t.label})
                        </button>
                      ))}
                    </div>
                  </div>
                  <CustomUiElements
                    elements={customElements}
                    placement="home_empty"
                    onInternalAction={handleCustomInternalAction}
                  />
                </div>
              )}

              {/* Populated Investigation Report */}
              {!loading && report && verdictVisual && (
                <div className="space-y-6 pb-12">
                  {/* Custom Report Top Blocks (Admin Block Builder) */}
                  <CustomUiElements
                    elements={customElements}
                    placement="report_top"
                    onInternalAction={handleCustomInternalAction}
                  />

                  {/* Investigation Hero Summary & 4-Column Interactive KPI Strip */}
                  <section
                    aria-label="Investigation summary"
                    className="border border-slate-200/85 dark:border-zinc-800/80 rounded-2xl bg-white dark:bg-[#0B0C0F] overflow-hidden"
                  >
                    <div className="px-5 py-5 sm:px-7 sm:py-6 space-y-5">
                      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-5">
                        <div className="min-w-0 space-y-2">
                          <div className="flex items-baseline gap-2.5 flex-wrap">
                            <h1 className="text-2xl sm:text-[32px] font-bold font-mono tracking-tight text-slate-950 dark:text-white leading-none break-all tabular-nums">
                              {report.ip}
                            </h1>
                            <button
                              type="button"
                              onClick={handleCopyIp}
                              aria-label="Copy IP address"
                              title="Copy IP address"
                              className="inline-flex items-center justify-center w-7 h-7 rounded-md text-slate-400 hover:text-slate-800 dark:text-zinc-500 dark:hover:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-800/70 transition-colors cursor-pointer self-center"
                            >
                              {copiedIp ? (
                                <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                            </button>
                            <span className="text-xs font-medium text-slate-500 dark:text-zinc-400">
                              {isViewingOwnIp
                                ? 'Your Public IP'
                                : report.resolvedFromHostname
                                ? `Resolved from ${report.resolvedFromHostname}`
                                : `IPv${report.ipVersion}`}
                            </span>
                          </div>

                          {/* Clean unboxed metadata row */}
                          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[12.5px] text-slate-500 dark:text-zinc-400">
                            {(report.network.org || report.network.isp) && (
                              <>
                                <span className="inline-flex items-center gap-1.5 text-slate-800 dark:text-zinc-200 font-medium min-w-0">
                                  <CompanyIcon
                                    name={report.network.org ?? report.network.isp}
                                    domain={report.network.domain}
                                    className="w-3.5 h-3.5"
                                  />
                                  <span className="truncate">
                                    {report.network.org ?? report.network.isp}
                                  </span>
                                </span>
                                <span className="text-slate-300 dark:text-zinc-700" aria-hidden="true">·</span>
                              </>
                            )}
                            {report.network.asn && (
                              <>
                                <span className="font-mono text-slate-700 dark:text-zinc-300">
                                  {report.network.asn}
                                </span>
                                <span className="text-slate-300 dark:text-zinc-700" aria-hidden="true">·</span>
                              </>
                            )}
                            {report.privacy.isAnycast && (
                              <>
                                <span className="text-slate-700 dark:text-zinc-300 font-medium">
                                  Anycast
                                </span>
                                <span className="text-slate-300 dark:text-zinc-700" aria-hidden="true">·</span>
                              </>
                            )}
                            {report.network.ptrRecords[0] && (
                              <>
                                <span className="font-mono text-slate-600 dark:text-zinc-300 truncate max-w-[260px]">
                                  {report.network.ptrRecords[0]}
                                </span>
                                <span className="text-slate-300 dark:text-zinc-700" aria-hidden="true">·</span>
                              </>
                            )}
                            <span className="font-mono text-xs tabular-nums">
                              {formatDateTimeUtc(report.queriedAt)}
                              {report.cached ? ' · cached' : ''}
                            </span>
                            {siteDesign.showTelemetryRibbon && totalSourcesCount > 0 && (
                              <>
                                <span className="text-slate-300 dark:text-zinc-700" aria-hidden="true">·</span>
                                <span className="font-mono text-xs tabular-nums">
                                  {liveSourcesCount}/{totalSourcesCount} sources live
                                </span>
                              </>
                            )}
                          </div>
                        </div>

                        {/* Semantic Verdict & Risk Meter (single-elevation tinted surface) */}
                        <div
                          className={`shrink-0 px-4 py-3.5 rounded-xl border lg:min-w-[300px] lg:max-w-[390px] ${verdictVisual.surfaceClass}`}
                        >
                          <div className="flex items-center justify-between gap-4">
                            <div
                              className={`inline-flex items-center gap-2 text-sm font-semibold tracking-tight ${verdictVisual.textClass}`}
                            >
                              <verdictVisual.Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                              <span>{report.verdict.label}</span>
                            </div>
                            {heroRiskScore !== null && (
                              <span
                                className={`font-mono text-sm font-bold tabular-nums shrink-0 ${heroRiskTextTone}`}
                              >
                                {heroRiskScore}
                                <span className="text-[11px] font-normal opacity-70">/100</span>
                              </span>
                            )}
                          </div>
                          {heroRiskScore !== null && (
                            <div
                              className="mt-2 h-1.5 w-full rounded-full bg-slate-900/10 dark:bg-white/10 overflow-hidden"
                              aria-hidden="true"
                            >
                              <div
                                className={`h-full rounded-full transition-all duration-300 ${heroRiskBarTone}`}
                                style={{ width: `${Math.max(3, Math.min(100, heroRiskScore))}%` }}
                              />
                            </div>
                          )}
                          <p className="text-xs text-slate-700 dark:text-zinc-300 mt-2 leading-relaxed">
                            {report.verdict.summary}
                          </p>
                        </div>
                      </div>

                      {/* Evidence Breakdown */}
                      {report.verdict.reasons.length > 0 && (
                        <div className="pt-4 border-t border-slate-100 dark:border-zinc-800/70">
                          <ul className="grid grid-cols-1 sm:grid-cols-2 gap-x-8 gap-y-1.5 text-xs text-slate-600 dark:text-zinc-300">
                            {report.verdict.reasons.map((reason) => (
                              <li key={reason} className="flex items-start gap-2">
                                <span
                                  className="text-slate-400 dark:text-zinc-600 select-none mt-px"
                                  aria-hidden="true"
                                >
                                  —
                                </span>
                                <span className="leading-snug">{reason}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>

                    {/* 4-Column Full-Width Interactive Key Findings Strip */}
                    <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-200/80 dark:divide-zinc-800/80 border-t border-slate-200/80 dark:border-zinc-800/80 bg-slate-50/70 dark:bg-[#08090C]">
                      <button
                        type="button"
                        onClick={() => {
                          setActiveView('privacy');
                          setDisplayMode('structured');
                        }}
                        className="group px-5 py-4 text-left hover:bg-slate-100/80 dark:hover:bg-zinc-900/60 transition-colors cursor-pointer"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <p className="text-[11.5px] font-medium text-slate-500 dark:text-zinc-400">
                            Privacy &amp; VPN
                          </p>
                          <ArrowUpRight
                            className="w-3.5 h-3.5 text-slate-400 dark:text-zinc-500 opacity-60 sm:opacity-0 sm:group-hover:opacity-100 transition-opacity shrink-0"
                            aria-hidden="true"
                          />
                        </div>
                        <p className="mt-1.5 text-base font-semibold tracking-tight text-slate-900 dark:text-zinc-100 truncate">
                          {privacySummaryLabel}
                        </p>
                        <p className="text-[11.5px] text-slate-500 dark:text-zinc-400 truncate mt-0.5 tabular-nums">
                          VPN {report.privacy.isVpn ? 'Yes' : 'No'} · Proxy{' '}
                          {report.privacy.isProxy ? 'Yes' : 'No'} · Tor{' '}
                          {report.privacy.isTor ? 'Yes' : 'No'}
                        </p>
                      </button>

                      <button
                        type="button"
                        onClick={() => {
                          setActiveView('privacy');
                          setDisplayMode('structured');
                        }}
                        className="group px-5 py-4 text-left hover:bg-slate-100/80 dark:hover:bg-zinc-900/60 transition-colors cursor-pointer"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <p className="text-[11.5px] font-medium text-slate-500 dark:text-zinc-400">
                            Reputation Risk
                          </p>
                          <ArrowUpRight
                            className="w-3.5 h-3.5 text-slate-400 dark:text-zinc-500 opacity-60 sm:opacity-0 sm:group-hover:opacity-100 transition-opacity shrink-0"
                            aria-hidden="true"
                          />
                        </div>
                        <p className="mt-1.5 text-base font-semibold font-mono text-slate-900 dark:text-zinc-100 tabular-nums">
                          {report.reputation.riskScore !== null
                            ? `${report.reputation.riskScore} / 100`
                            : report.verdict.label}
                        </p>
                        <p className="text-[11.5px] text-slate-500 dark:text-zinc-400 truncate mt-0.5 tabular-nums">
                          {activeEnginesCount} live engine{activeEnginesCount === 1 ? '' : 's'} ·{' '}
                          {flaggedEnginesCount} flagged
                        </p>
                      </button>

                      <button
                        type="button"
                        onClick={() => {
                          setActiveView('ports');
                          setDisplayMode('structured');
                        }}
                        className="group px-5 py-4 text-left hover:bg-slate-100/80 dark:hover:bg-zinc-900/60 transition-colors cursor-pointer"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <p className="text-[11.5px] font-medium text-slate-500 dark:text-zinc-400">
                            Open Ports &amp; CVEs
                          </p>
                          <ArrowUpRight
                            className="w-3.5 h-3.5 text-slate-400 dark:text-zinc-500 opacity-60 sm:opacity-0 sm:group-hover:opacity-100 transition-opacity shrink-0"
                            aria-hidden="true"
                          />
                        </div>
                        <p className="mt-1.5 text-base font-semibold font-mono text-slate-900 dark:text-zinc-100 tabular-nums">
                          {report.openPorts.length}{' '}
                          <span className="text-xs font-sans font-normal text-slate-500 dark:text-zinc-400">
                            ports
                          </span>{' '}
                          · {report.vulnerabilities.length}{' '}
                          <span className="text-xs font-sans font-normal text-slate-500 dark:text-zinc-400">
                            CVEs
                          </span>
                        </p>
                        <p className="text-[11.5px] font-mono text-slate-500 dark:text-zinc-400 truncate mt-0.5 tabular-nums">
                          {report.openPorts.length > 0
                            ? report.openPorts
                                .slice(0, 6)
                                .map((p) => p.port)
                                .join(', ') + (report.openPorts.length > 6 ? '…' : '')
                            : 'No exposed ports indexed'}
                        </p>
                      </button>

                      <button
                        type="button"
                        onClick={() => {
                          setActiveView('geolocation');
                          setDisplayMode('structured');
                        }}
                        className="group px-5 py-4 text-left hover:bg-slate-100/80 dark:hover:bg-zinc-900/60 transition-colors cursor-pointer"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <p className="text-[11.5px] font-medium text-slate-500 dark:text-zinc-400">
                            Geolocation
                          </p>
                          <ArrowUpRight
                            className="w-3.5 h-3.5 text-slate-400 dark:text-zinc-500 opacity-60 sm:opacity-0 sm:group-hover:opacity-100 transition-opacity shrink-0"
                            aria-hidden="true"
                          />
                        </div>
                        <p className="mt-1.5 flex items-center gap-1.5 text-base font-semibold text-slate-900 dark:text-zinc-100 min-w-0">
                          {report.geolocation.countryCode && (
                            <CountryFlag
                              countryCode={report.geolocation.countryCode}
                              countryName={report.geolocation.country}
                            />
                          )}
                          <span className="truncate">
                            {[report.geolocation.city, report.geolocation.countryCode]
                              .filter(Boolean)
                              .join(', ') || (report.isPrivateOrReserved ? 'Local Range' : 'Unknown')}
                          </span>
                        </p>
                        <p className="text-[11.5px] text-slate-500 dark:text-zinc-400 truncate mt-0.5">
                          {report.geolocation.region
                            ? `${report.geolocation.region}${report.geolocation.country ? `, ${report.geolocation.country}` : ''}`
                            : report.reservedRange || 'Location unavailable'}
                        </p>
                      </button>
                    </div>
                  </section>

                  {/* Active Section Viewport with lazy loading and subtle compositor fade */}
                  <div
                    key={`${displayMode}-${activeView}`}
                    className="animate-view-enter"
                  >
                    <Suspense
                      fallback={
                        <div className="border border-slate-200/85 dark:border-zinc-800/80 rounded-2xl bg-white dark:bg-[#0B0C0F] p-6 space-y-3">
                          <div className="h-4 w-44 rounded bg-slate-200 dark:bg-zinc-900 animate-pulse" />
                          <div className="h-40 w-full rounded-lg bg-slate-100 dark:bg-zinc-900 animate-pulse" />
                        </div>
                      }
                    >
                      {displayMode === 'json' ? (
                        <RawJsonPanel report={report} onDownload={handleExportJson} />
                      ) : activeView === 'overview' ? (
                        <OverviewDashboard
                          report={report}
                          onNavigate={(section) => {
                            setActiveView(section);
                            setDisplayMode('structured');
                          }}
                          onEscalateCase={isAdmin ? handleEscalateToCase : undefined}
                        />
                      ) : activeView === 'correlated' ? (
                        <CorrelatedPanel
                          report={report}
                          onNavigate={(section) => {
                            setActiveView(section);
                            setDisplayMode('structured');
                          }}
                        />
                      ) : (
                        <>
                          {activeView === 'privacy' && (
                            <PrivacyReputationPanel
                              privacy={report.privacy}
                              reputation={report.reputation}
                              threatReports={report.threatReports}
                              openPortCount={report.openPorts.length}
                              vulnCount={report.vulnerabilities.length}
                              isPrivateOrReserved={report.isPrivateOrReserved}
                            />
                          )}

                          {activeView === 'geolocation' && (
                            <div className="space-y-6">
                              <GeolocationPanel
                                geolocation={report.geolocation}
                                verdictLevel={report.verdict.level}
                                isPrivateOrReserved={report.isPrivateOrReserved}
                              />
                              <NetworkWhoisPanel network={report.network} sources={report.sources} />
                            </div>
                          )}

                          {activeView === 'ports' && (
                            <OpenPortsPanel
                              openPorts={report.openPorts}
                              cpes={report.cpes}
                              vulnerabilities={report.vulnerabilities}
                              isPrivateOrReserved={report.isPrivateOrReserved}
                            />
                          )}

                          {activeView === 'threats' && (
                            <ThreatReportsPanel
                              threatReports={report.threatReports}
                              isPrivateOrReserved={report.isPrivateOrReserved}
                            />
                          )}
                        </>
                      )}
                    </Suspense>
                  </div>
                  {/* Custom Report Bottom Blocks (Admin Block Builder) */}
                  <CustomUiElements
                    elements={customElements}
                    placement="report_bottom"
                    onInternalAction={handleCustomInternalAction}
                  />
                </div>
              )}
            </>
          )}

          {/* Optional Custom Footer */}
          {hasFooterContent && (
            <footer className="mt-auto pt-6 border-t border-slate-200/80 dark:border-zinc-800/80 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-500 dark:text-zinc-400">
              <span>{uiLabels.footerText || siteDesign.brandName}</span>
              <CustomUiElements
                elements={customElements}
                placement="footer"
                onInternalAction={handleCustomInternalAction}
              />
            </footer>
          )}
          </div>
        </main>
      </div>
    </div>
  );
}
