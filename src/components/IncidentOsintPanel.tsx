import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import type { User } from 'firebase/auth';
import {
  AlertCircle,
  CheckCircle2,
  Download,
  ExternalLink,
  FolderKanban,
  GitFork,
  Loader2,
  Lock,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  Trash2,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { signInWithGooglePopup } from '../firebase';
import {
  deleteSocCaseViaServer,
  fetchSocCasesViaServer,
  saveSocCaseViaServer,
} from '../services/adminApi';
import { deleteSocCase, saveSocCase } from '../services/adminFirestore';
import type {
  IocEnrichmentReport,
  PapLevel,
  SocCaseRecord,
  SocCaseStatus,
  SocCaseTask,
  TlpLevel,
} from '../types/admin';
import type { IpIntelligenceReport } from '../types/threatIntel';
import {
  downloadFile,
  formatDateTimeUtc,
  formatWorkspaceError,
  isFirestorePermissionError,
  isSafeExternalUrl,
} from '../utils/formatters';

interface IncidentOsintPanelProps {
  activeReport: IpIntelligenceReport | null;
  iocReport?: IocEnrichmentReport | null;
  currentUser: User | null;
  isAdmin: boolean;
  adminRole: 'owner' | 'analyst' | null;
  draftCaseRequest?: {
    title: string;
    severity: SocCaseRecord['severity'];
    summary: string;
    observables: string[];
    tags: string[];
  } | null;
  onClearDraftRequest?: () => void;
  onLookupIp: (ip: string) => void;
  onLookupIoc: (indicator: string) => void;
}

type OsintNodeKind =
  | 'target'
  | 'network'
  | 'geo'
  | 'host'
  | 'port'
  | 'cve'
  | 'threat'
  | 'watchlist';

interface OsintGraphNode {
  id: string;
  label: string;
  sublabel: string;
  kind: OsintNodeKind;
  x: number;
  y: number;
  ring: number;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'neutral';
  pivotType?: 'ip' | 'ioc';
  pivotValue?: string;
  externalUrl?: string | null;
  details: Array<{ key: string; value: string }>;
}

interface OsintGraphEdge {
  id: string;
  from: string;
  to: string;
  label: string;
}

const DEFAULT_PLAYBOOK_TASKS: SocCaseTask[] = [
  { id: 't-triage', title: 'Validate observable reputation & false-positive checks', done: true },
  { id: 't-siem', title: 'Hunt proxy / firewall / DNS logs across last 14 days', done: false },
  { id: 't-contain', title: 'Apply perimeter ACL or EDR isolation rule if confirmed', done: false },
];

const SEVERITY_STYLE: Record<SocCaseRecord['severity'], string> = {
  critical: 'text-red-700 dark:text-red-400 border-red-200 dark:border-red-500/30 bg-red-50/70 dark:bg-red-500/[0.08]',
  high: 'text-orange-700 dark:text-orange-400 border-orange-200 dark:border-orange-500/30 bg-orange-50/70 dark:bg-orange-500/[0.08]',
  medium: 'text-amber-700 dark:text-amber-400 border-amber-200 dark:border-amber-500/30 bg-amber-50/70 dark:bg-amber-500/[0.08]',
  low: 'text-sky-700 dark:text-sky-400 border-sky-200 dark:border-sky-500/30 bg-sky-50/70 dark:bg-sky-500/[0.08]',
};

const NODE_COLORS: Record<OsintGraphNode['severity'], { stroke: string; fill: string; text: string }> = {
  critical: { stroke: '#ef4444', fill: 'rgba(239,68,68,0.14)', text: '#f87171' },
  high: { stroke: '#f97316', fill: 'rgba(249,115,22,0.14)', text: '#fb923c' },
  medium: { stroke: '#f59e0b', fill: 'rgba(245,158,11,0.14)', text: '#fbbf24' },
  low: { stroke: '#10b981', fill: 'rgba(16,185,129,0.14)', text: '#34d399' },
  neutral: { stroke: '#38bdf8', fill: 'rgba(56,189,248,0.12)', text: '#7dd3fc' },
};

function buildCaseMarkdown(c: SocCaseRecord): string {
  const lines = [
    `# Incident Case: ${c.title}`,
    `- **Case ID**: ${c.id}`,
    `- **Severity**: ${c.severity.toUpperCase()} · **Status**: ${c.status.toUpperCase()}`,
    `- **Classification**: ${c.tlp} / ${c.pap}`,
    `- **Assignee**: ${c.assigneeEmail || 'Unassigned'}`,
    `- **Updated**: ${formatDateTimeUtc(c.updatedAt)}`,
    '',
    '## Summary',
    c.summary || '_No summary provided._',
    '',
    `## Observables (${c.observables.length})`,
    ...c.observables.map((o) => `- \`${o}\``),
    '',
    `## Response Playbook Tasks (${c.tasks.filter((t) => t.done).length}/${c.tasks.length} complete)`,
    ...c.tasks.map((t) => `- [${t.done ? 'x' : ' '}] ${t.title}${t.owner ? ` (@${t.owner})` : ''}`),
  ];
  return lines.join('\n');
}

export function IncidentOsintPanel({
  activeReport,
  iocReport,
  currentUser,
  isAdmin,
  adminRole,
  draftCaseRequest,
  onClearDraftRequest,
  onLookupIp,
  onLookupIoc,
}: IncidentOsintPanelProps) {
  const [subTab, setSubTab] = useState<'maltego' | 'thehive'>('maltego');

  // --- Maltego Graph state ---
  const [selectedNodeId, setSelectedNodeId] = useState<string>('target');
  const [hiddenKinds, setHiddenKinds] = useState<Record<OsintNodeKind, boolean>>({
    target: false,
    network: false,
    geo: false,
    host: false,
    port: false,
    cve: false,
    threat: false,
    watchlist: false,
  });
  const [zoom, setZoom] = useState<number>(1);

  // --- TheHive Cases state ---
  const [cases, setCases] = useState<SocCaseRecord[]>([]);
  const [casesLoading, setCasesLoading] = useState(false);
  const [caseError, setCaseError] = useState<string | null>(null);
  const [caseStatusFilter, setCaseStatusFilter] = useState<'all' | SocCaseStatus>('all');
  const [caseSearch, setCaseSearch] = useState('');
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [savingCase, setSavingCase] = useState(false);
  const [authBusy, setAuthBusy] = useState(false);

  const reportCaseError = useCallback((err: unknown, fallback: string) => {
    if (isFirestorePermissionError(err)) return;
    const formatted = formatWorkspaceError(err, fallback);
    if (formatted.isFirestorePermissionError) return;
    setCaseError(formatted.message);
  }, []);

  // Draft / Editor state
  const [editingId, setEditingId] = useState<string | null>(null);
  const [title, setTitle] = useState('');
  const [severity, setSeverity] = useState<SocCaseRecord['severity']>('high');
  const [tlp, setTlp] = useState<TlpLevel>('TLP:AMBER');
  const [pap, setPap] = useState<PapLevel>('PAP:AMBER');
  const [status, setStatus] = useState<SocCaseStatus>('open');
  const [assigneeEmail, setAssigneeEmail] = useState('');
  const [summary, setSummary] = useState('');
  const [observablesText, setObservablesText] = useState('');
  const [tagsText, setTagsText] = useState('');
  const [tasks, setTasks] = useState<SocCaseTask[]>(DEFAULT_PLAYBOOK_TASKS);
  const [newTaskTitle, setNewTaskTitle] = useState('');

  const loadCases = useCallback(async () => {
    if (!isAdmin) return;
    setCasesLoading(true);
    setCaseError(null);
    try {
      const list = await fetchSocCasesViaServer();
      setCases(list);
      if (list.length > 0 && !selectedCaseId) {
        setSelectedCaseId(list[0].id);
      }
    } catch (err) {
      reportCaseError(err, 'Failed to load SOC cases.');
    } finally {
      setCasesLoading(false);
    }
  }, [isAdmin, selectedCaseId, reportCaseError]);

  useEffect(() => {
    if (isAdmin && subTab === 'thehive') {
      void loadCases();
    }
  }, [isAdmin, subTab, loadCases]);

  const populateFormFromReport = useCallback(() => {
    if (!activeReport) return;
    setEditingId(null);
    setTitle(`Investigate ${activeReport.ip} — ${activeReport.verdict.label}`);
    setSeverity(
      activeReport.verdict.level === 'high_risk'
        ? 'critical'
        : activeReport.verdict.level === 'elevated' || activeReport.verdict.level === 'anonymizer'
        ? 'high'
        : 'medium'
    );
    setTlp('TLP:AMBER');
    setPap('PAP:AMBER');
    setStatus('open');
    setAssigneeEmail(currentUser?.email ?? '');
    setSummary(
      [
        activeReport.verdict.summary,
        activeReport.network.asn ? `ASN: ${activeReport.network.asn} (${activeReport.network.org ?? activeReport.network.isp ?? 'Unknown'})` : '',
        activeReport.reputation.riskScore !== null ? `Risk Score: ${activeReport.reputation.riskScore}/100` : '',
      ]
        .filter(Boolean)
        .join('\n')
    );
    const obs = new Set<string>([activeReport.ip]);
    if (activeReport.network.asn) obs.add(activeReport.network.asn);
    if (activeReport.network.announcedPrefix) obs.add(activeReport.network.announcedPrefix);
    activeReport.network.hostnames.slice(0, 5).forEach((h) => obs.add(h));
    activeReport.vulnerabilities.slice(0, 5).forEach((v) => obs.add(v.cveId));
    setObservablesText(Array.from(obs).join(', '));
    setTagsText(
      [
        activeReport.privacy.isTor ? 'tor-exit' : '',
        activeReport.privacy.isVpn ? 'vpn' : '',
        activeReport.threatReports.dnsbl.listedCount > 0 ? 'dnsbl-listed' : '',
        activeReport.vulnerabilities.length > 0 ? 'cve-exposed' : '',
      ]
        .filter(Boolean)
        .join(', ')
    );
    setTasks(DEFAULT_PLAYBOOK_TASKS.map((t) => ({ ...t })));
  }, [activeReport, currentUser?.email]);

  useEffect(() => {
    if (draftCaseRequest) {
      setSubTab('thehive');
      setEditingId(null);
      setTitle(draftCaseRequest.title);
      setSeverity(draftCaseRequest.severity);
      setStatus('open');
      setTlp('TLP:AMBER');
      setPap('PAP:AMBER');
      setAssigneeEmail(currentUser?.email ?? '');
      setSummary(draftCaseRequest.summary);
      setObservablesText(draftCaseRequest.observables.join(', '));
      setTagsText(draftCaseRequest.tags.join(', '));
      setTasks(DEFAULT_PLAYBOOK_TASKS.map((t) => ({ ...t })));
      onClearDraftRequest?.();
    }
  }, [draftCaseRequest, currentUser?.email, onClearDraftRequest]);

  const startEditCase = (c: SocCaseRecord) => {
    setEditingId(c.id);
    setTitle(c.title);
    setSeverity(c.severity);
    setTlp(c.tlp);
    setPap(c.pap);
    setStatus(c.status);
    setAssigneeEmail(c.assigneeEmail);
    setSummary(c.summary);
    setObservablesText(c.observables.join(', '));
    setTagsText(c.tags.join(', '));
    setTasks(c.tasks.length > 0 ? c.tasks : DEFAULT_PLAYBOOK_TASKS.map((t) => ({ ...t })));
  };

  const resetCaseForm = () => {
    setEditingId(null);
    setTitle('');
    setSeverity('high');
    setTlp('TLP:AMBER');
    setPap('PAP:AMBER');
    setStatus('open');
    setAssigneeEmail(currentUser?.email ?? '');
    setSummary('');
    setObservablesText(activeReport?.ip ?? '');
    setTagsText('');
    setTasks(DEFAULT_PLAYBOOK_TASKS.map((t) => ({ ...t })));
  };

  const handleSaveCase = async (e: FormEvent) => {
    e.preventDefault();
    if (!isAdmin || !title.trim()) return;
    setSavingCase(true);
    setCaseError(null);
    try {
      const observables = observablesText
        .split(/[\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const tags = tagsText
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const casePayload = {
        title: title.trim(),
        severity,
        tlp,
        pap,
        status,
        assigneeEmail: assigneeEmail.trim(),
        summary: summary.trim(),
        observables,
        tags,
        tasks,
      };
      const res = await saveSocCaseViaServer(casePayload, editingId ?? undefined);
      await loadCases();
      setSelectedCaseId(res.socCase.id);
      setEditingId(res.socCase.id);

      // Best-effort silent mirror when Firestore rules are active
      void saveSocCase(casePayload, editingId ?? undefined).catch(() => {});
    } catch (err) {
      reportCaseError(err, 'Unable to save incident case.');
    } finally {
      setSavingCase(false);
    }
  };

  const handleDeleteCase = async (caseId: string, _caseTitle: string) => {
    if (!isAdmin) return;
    setCaseError(null);
    try {
      await deleteSocCaseViaServer(caseId);
      if (editingId === caseId) resetCaseForm();
      if (selectedCaseId === caseId) setSelectedCaseId(null);
      await loadCases();
      void deleteSocCase(caseId).catch(() => {});
    } catch (err) {
      reportCaseError(err, 'Unable to delete case.');
    }
  };

  const handleSignIn = async () => {
    setAuthBusy(true);
    setCaseError(null);
    try {
      await signInWithGooglePopup();
    } catch (err) {
      reportCaseError(err, 'Google Sign-In cancelled or blocked.');
    } finally {
      setAuthBusy(false);
    }
  };

  // --- Maltego Graph Builder ---
  const graph = useMemo<{ nodes: OsintGraphNode[]; edges: OsintGraphEdge[] }>(() => {
    if (!activeReport) return { nodes: [], edges: [] };

    const rawNodes: Array<Omit<OsintGraphNode, 'x' | 'y'>> = [];
    const edges: OsintGraphEdge[] = [];

    const targetSeverity: OsintGraphNode['severity'] =
      activeReport.verdict.level === 'high_risk'
        ? 'critical'
        : activeReport.verdict.level === 'elevated' || activeReport.verdict.level === 'anonymizer'
        ? 'high'
        : 'low';

    rawNodes.push({
      id: 'target',
      label: activeReport.ip,
      sublabel: `${activeReport.verdict.label} · Risk ${activeReport.reputation.riskScore ?? '—'}`,
      kind: 'target',
      ring: 0,
      severity: targetSeverity,
      pivotType: 'ip',
      pivotValue: activeReport.ip,
      details: [
        { key: 'Target IP', value: activeReport.ip },
        { key: 'Verdict', value: activeReport.verdict.label },
        { key: 'Summary', value: activeReport.verdict.summary },
        { key: 'Resolved From', value: activeReport.resolvedFromHostname ?? 'Direct IP' },
      ],
    });

    if (activeReport.network.asn || activeReport.network.org || activeReport.network.isp) {
      const asnId = 'asn-org';
      rawNodes.push({
        id: asnId,
        label: activeReport.network.asn ?? 'Autonomous System',
        sublabel: (activeReport.network.org ?? activeReport.network.isp ?? '').slice(0, 28),
        kind: 'network',
        ring: 1,
        severity: 'neutral',
        externalUrl: activeReport.network.rdapUrl,
        details: [
          { key: 'ASN', value: activeReport.network.asn ?? '—' },
          { key: 'Org / ISP', value: activeReport.network.org ?? activeReport.network.isp ?? '—' },
          { key: 'RIR', value: activeReport.network.rir ?? '—' },
          { key: 'Abuse', value: activeReport.network.abuseEmail ?? '—' },
        ],
      });
      edges.push({ id: `e-${asnId}`, from: 'target', to: asnId, label: 'ANNOUNCED BY' });
    }

    if (activeReport.network.announcedPrefix || activeReport.network.rdapRange) {
      const prefixId = 'bgp-prefix';
      rawNodes.push({
        id: prefixId,
        label: activeReport.network.announcedPrefix ?? activeReport.network.rdapRange ?? 'Prefix',
        sublabel: activeReport.network.rdapName ?? activeReport.network.rir ?? 'CIDR Allocation',
        kind: 'network',
        ring: 1,
        severity: 'neutral',
        externalUrl: activeReport.network.whoisComUrl,
        details: [
          { key: 'BGP Prefix', value: activeReport.network.announcedPrefix ?? '—' },
          { key: 'RDAP Range', value: activeReport.network.rdapRange ?? '—' },
          { key: 'Net Handle', value: activeReport.network.rdapHandle ?? '—' },
        ],
      });
      edges.push({ id: `e-${prefixId}`, from: 'target', to: prefixId, label: 'NETBLOCK' });
    }

    if (activeReport.geolocation.country || activeReport.geolocation.city) {
      const geoId = 'geo-loc';
      rawNodes.push({
        id: geoId,
        label: [activeReport.geolocation.city, activeReport.geolocation.countryCode]
          .filter(Boolean)
          .join(', ') || activeReport.geolocation.country || 'Location',
        sublabel: activeReport.geolocation.timezoneId ?? 'GeoIP Footprint',
        kind: 'geo',
        ring: 1,
        severity: 'neutral',
        details: [
          { key: 'Country', value: activeReport.geolocation.country ?? '—' },
          { key: 'Region', value: activeReport.geolocation.region ?? '—' },
          { key: 'City', value: activeReport.geolocation.city ?? '—' },
          { key: 'Timezone', value: activeReport.geolocation.timezoneId ?? '—' },
        ],
      });
      edges.push({ id: `e-${geoId}`, from: 'target', to: geoId, label: 'GEOLOCATION' });
    }

    activeReport.network.hostnames.slice(0, 4).forEach((host, idx) => {
      const id = `host-${idx}`;
      rawNodes.push({
        id,
        label: host.length > 26 ? `${host.slice(0, 23)}...` : host,
        sublabel: 'PTR / Domain Name',
        kind: 'host',
        ring: 1,
        severity: 'neutral',
        pivotType: 'ioc',
        pivotValue: host,
        details: [
          { key: 'Hostname', value: host },
          { key: 'Action', value: 'Pivot into DNS & VirusTotal Domain Intel' },
        ],
      });
      edges.push({ id: `e-${id}`, from: 'target', to: id, label: 'RESOLVES' });
    });

    activeReport.openPorts.slice(0, 5).forEach((port) => {
      const id = `port-${port.port}`;
      rawNodes.push({
        id,
        label: `${port.port}/${port.protocol}`,
        sublabel: port.service,
        kind: 'port',
        ring: 1,
        severity:
          port.exposure === 'high' ? 'high' : port.exposure === 'elevated' ? 'medium' : 'low',
        details: [
          { key: 'Port', value: `${port.port}/${port.protocol}` },
          { key: 'Service', value: port.service },
          { key: 'Exposure', value: port.exposure },
          { key: 'Note', value: port.note },
        ],
      });
      edges.push({ id: `e-${id}`, from: 'target', to: id, label: 'EXPOSES' });
    });

    activeReport.vulnerabilities.slice(0, 5).forEach((cve) => {
      const id = `cve-${cve.cveId}`;
      rawNodes.push({
        id,
        label: cve.cveId,
        sublabel: `Year ${cve.year}`,
        kind: 'cve',
        ring: 2,
        severity: 'high',
        externalUrl: cve.nvdUrl,
        details: [
          { key: 'CVE ID', value: cve.cveId },
          { key: 'NVD URL', value: cve.nvdUrl },
        ],
      });
      edges.push({ id: `e-${id}`, from: 'target', to: id, label: 'VULNERABLE' });
    });

    activeReport.threatReports.providers
      .filter((p) => p.status === 'live' && (p.verdict === 'malicious' || p.verdict === 'suspicious'))
      .slice(0, 4)
      .forEach((p) => {
        const id = `eng-${p.id}`;
        rawNodes.push({
          id,
          label: p.name,
          sublabel: p.score ?? p.verdict.toUpperCase(),
          kind: 'threat',
          ring: 2,
          severity: p.verdict === 'malicious' ? 'critical' : 'high',
          externalUrl: p.lookupUrl,
          details: [
            { key: 'Engine', value: p.name },
            { key: 'Verdict', value: p.verdict },
            { key: 'Summary', value: p.summary },
          ],
        });
        edges.push({ id: `e-${id}`, from: 'target', to: id, label: 'FLAGGED BY' });
      });

    activeReport.threatReports.otx.pulses.slice(0, 3).forEach((pulse, idx) => {
      const id = `pulse-${idx}`;
      rawNodes.push({
        id,
        label: pulse.name.length > 26 ? `${pulse.name.slice(0, 23)}...` : pulse.name,
        sublabel: `OTX Pulse · ${pulse.tlp}`,
        kind: 'threat',
        ring: 2,
        severity: 'medium',
        externalUrl: pulse.url,
        details: [
          { key: 'Pulse', value: pulse.name },
          { key: 'TLP', value: pulse.tlp },
          { key: 'Tags', value: pulse.tags.join(', ') || 'None' },
        ],
      });
      edges.push({ id: `e-${id}`, from: 'target', to: id, label: 'THREAT PULSE' });
    });

    (activeReport.iocMatches ?? []).forEach((hit) => {
      const id = `soc-${hit.ruleId}`;
      rawNodes.push({
        id,
        label: `SOC: ${hit.action.toUpperCase()}`,
        sublabel: hit.indicator,
        kind: 'watchlist',
        ring: 2,
        severity: hit.severity === 'critical' ? 'critical' : 'high',
        details: [
          { key: 'Indicator', value: hit.indicator },
          { key: 'Type', value: hit.indicatorType },
          { key: 'Severity', value: hit.severity },
          { key: 'Ticket', value: hit.ticketRef || '—' },
          { key: 'Reason', value: hit.reason },
        ],
      });
      edges.push({ id: `e-${id}`, from: 'target', to: id, label: 'WATCHLIST HIT' });
    });

    if (iocReport) {
      const id = 'ioc-pivot';
      rawNodes.push({
        id,
        label: iocReport.indicator.slice(0, 26),
        sublabel: `IOC (${iocReport.indicatorType}) · ${iocReport.verdictLabel}`,
        kind: 'threat',
        ring: 2,
        severity:
          iocReport.verdictLevel === 'high_risk'
            ? 'critical'
            : iocReport.verdictLevel === 'elevated'
            ? 'high'
            : 'neutral',
        pivotType: 'ioc',
        pivotValue: iocReport.indicator,
        details: [
          { key: 'Indicator', value: iocReport.indicator },
          { key: 'Verdict', value: iocReport.verdictLabel },
          { key: 'Summary', value: iocReport.summary },
        ],
      });
      edges.push({ id: `e-${id}`, from: 'target', to: id, label: 'RELATED IOC' });
    }

    const visibleRaw = rawNodes.filter((n) => !hiddenKinds[n.kind]);
    const center = { x: 460, y: 290 };
    const ring1 = visibleRaw.filter((n) => n.ring === 1);
    const ring2 = visibleRaw.filter((n) => n.ring === 2);

    const positioned: OsintGraphNode[] = [];
    for (const n of visibleRaw) {
      if (n.ring === 0) {
        positioned.push({ ...n, x: center.x, y: center.y });
      }
    }

    ring1.forEach((n, idx) => {
      const angle = (idx / Math.max(1, ring1.length)) * Math.PI * 2 - Math.PI / 2;
      positioned.push({
        ...n,
        x: center.x + Math.cos(angle) * 165,
        y: center.y + Math.sin(angle) * 135,
      });
    });

    ring2.forEach((n, idx) => {
      const angle = (idx / Math.max(1, ring2.length)) * Math.PI * 2 - Math.PI / 4;
      positioned.push({
        ...n,
        x: center.x + Math.cos(angle) * 315,
        y: center.y + Math.sin(angle) * 230,
      });
    });

    const nodeIdSet = new Set(positioned.map((n) => n.id));
    return {
      nodes: positioned,
      edges: edges.filter((e) => nodeIdSet.has(e.from) && nodeIdSet.has(e.to)),
    };
  }, [activeReport, iocReport, hiddenKinds]);

  const activeNode = useMemo(
    () => graph.nodes.find((n) => n.id === selectedNodeId) ?? graph.nodes[0] ?? null,
    [graph.nodes, selectedNodeId]
  );

  const filteredCases = useMemo(() => {
    const q = caseSearch.trim().toLowerCase();
    return cases.filter((c) => {
      if (caseStatusFilter !== 'all' && c.status !== caseStatusFilter) return false;
      if (!q) return true;
      return `${c.title} ${c.summary} ${c.observables.join(' ')} ${c.tags.join(' ')}`
        .toLowerCase()
        .includes(q);
    });
  }, [cases, caseSearch, caseStatusFilter]);

  const toggleKind = (kind: OsintNodeKind) => {
    if (kind === 'target') return;
    setHiddenKinds((prev) => ({ ...prev, [kind]: !prev[kind] }));
  };

  return (
    <div className="space-y-4">
      {/* Tool Header & Mode Switch */}
      <div className="rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
            TheHive Incident Management &amp; Maltego OSINT Graph
          </h2>
          <p className="text-xs text-slate-500 dark:text-zinc-400 mt-0.5">
            Pivot across entity relationships in Maltego link graphs and track containment cases in TheHive.
          </p>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setSubTab('maltego')}
            className={`inline-flex items-center gap-1.5 h-9 px-3 rounded-lg text-xs font-medium border transition-colors cursor-pointer ${
              subTab === 'maltego'
                ? 'bg-slate-900 dark:bg-sky-600 text-white border-transparent'
                : 'border-slate-200 dark:border-zinc-800 bg-slate-50 dark:bg-[#050506] text-slate-700 dark:text-zinc-300'
            }`}
          >
            <GitFork className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Maltego OSINT Graph</span>
          </button>
          <button
            type="button"
            onClick={() => setSubTab('thehive')}
            className={`inline-flex items-center gap-1.5 h-9 px-3 rounded-lg text-xs font-medium border transition-colors cursor-pointer ${
              subTab === 'thehive'
                ? 'bg-slate-900 dark:bg-sky-600 text-white border-transparent'
                : 'border-slate-200 dark:border-zinc-800 bg-slate-50 dark:bg-[#050506] text-slate-700 dark:text-zinc-300'
            }`}
          >
            <FolderKanban className="w-3.5 h-3.5" aria-hidden="true" />
            <span>TheHive Cases</span>
            {isAdmin && cases.length > 0 && (
              <span className="font-mono text-[10px] opacity-80">({cases.length})</span>
            )}
          </button>
        </div>
      </div>

      {/* ======================================================== */}
      {/* TAB 1: MALTEGO INTERACTIVE OSINT ENTITY LINK GRAPH        */}
      {/* ======================================================== */}
      {subTab === 'maltego' && (
        <div className="space-y-4">
          {!activeReport ? (
            <div className="rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] p-8 text-center text-xs text-slate-500 dark:text-zinc-400">
              Search or select an IP address first to render its live Maltego OSINT entity graph.
            </div>
          ) : (
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
              {/* Interactive SVG Graph Canvas */}
              <div className="xl:col-span-8 rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-[#050507] text-zinc-100 overflow-hidden flex flex-col">
                <div className="px-4 py-2.5 border-b border-zinc-800/90 bg-[#08080B] flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {(
                      [
                        ['network', 'Network'],
                        ['geo', 'Geo'],
                        ['host', 'Hosts'],
                        ['port', 'Ports'],
                        ['cve', 'CVEs'],
                        ['threat', 'Threat Feeds'],
                        ['watchlist', 'SOC Rules'],
                      ] as Array<[OsintNodeKind, string]>
                    ).map(([k, label]) => (
                      <button
                        key={k}
                        type="button"
                        onClick={() => toggleKind(k)}
                        className={`px-2 py-1 rounded text-[11px] font-medium border transition-colors cursor-pointer ${
                          hiddenKinds[k]
                            ? 'border-zinc-800 text-zinc-500 bg-transparent line-through'
                            : 'border-zinc-700 text-zinc-200 bg-zinc-900/90'
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>

                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => setZoom((z) => Math.max(0.65, Number((z - 0.15).toFixed(2))))}
                      aria-label="Zoom out graph"
                      className="p-1.5 rounded border border-zinc-800 text-zinc-300 hover:bg-zinc-900 cursor-pointer"
                    >
                      <ZoomOut className="w-3.5 h-3.5" />
                    </button>
                    <span className="font-mono text-[11px] text-zinc-400 w-10 text-center tabular-nums">
                      {Math.round(zoom * 100)}%
                    </span>
                    <button
                      type="button"
                      onClick={() => setZoom((z) => Math.min(1.5, Number((z + 0.15).toFixed(2))))}
                      aria-label="Zoom in graph"
                      className="p-1.5 rounded border border-zinc-800 text-zinc-300 hover:bg-zinc-900 cursor-pointer"
                    >
                      <ZoomIn className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        downloadFile(
                          JSON.stringify(
                            {
                              target: activeReport.ip,
                              exportedAt: new Date().toISOString(),
                              nodes: graph.nodes,
                              edges: graph.edges,
                            },
                            null,
                            2
                          ),
                          `maltego-osint-${activeReport.ip.replace(/[:.]/g, '-')}.json`,
                          'application/json'
                        )
                      }
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-zinc-800 text-zinc-200 hover:bg-zinc-900 text-[11px] cursor-pointer"
                    >
                      <Download className="w-3 h-3" aria-hidden="true" />
                      <span>Graph JSON</span>
                    </button>
                  </div>
                </div>

                <div className="overflow-auto flex-1 min-h-[420px] sm:min-h-[540px] flex items-center justify-center p-2">
                  <svg
                    viewBox="0 0 920 580"
                    className="w-full h-auto max-h-[580px] select-none"
                    style={{ transform: `scale(${zoom})`, transformOrigin: 'center center' }}
                    role="img"
                    aria-label={`Maltego entity relationship graph for ${activeReport.ip}`}
                  >
                    <defs>
                      <pattern
                        id="osint-grid"
                        width="28"
                        height="28"
                        patternUnits="userSpaceOnUse"
                      >
                        <path
                          d="M 28 0 L 0 0 0 28"
                          fill="none"
                          stroke="rgba(255,255,255,0.035)"
                          strokeWidth="1"
                        />
                      </pattern>
                    </defs>
                    <rect width="920" height="580" fill="url(#osint-grid)" />
                    <circle
                      cx="460"
                      cy="290"
                      r="155"
                      fill="none"
                      stroke="rgba(148,163,184,0.12)"
                      strokeDasharray="4 4"
                    />
                    <circle
                      cx="460"
                      cy="290"
                      r="275"
                      fill="none"
                      stroke="rgba(148,163,184,0.08)"
                      strokeDasharray="4 4"
                    />

                    {/* Edges */}
                    {graph.edges.map((edge) => {
                      const from = graph.nodes.find((n) => n.id === edge.from);
                      const to = graph.nodes.find((n) => n.id === edge.to);
                      if (!from || !to) return null;
                      const mx = (from.x + to.x) / 2;
                      const my = (from.y + to.y) / 2;
                      const isSel = activeNode?.id === to.id;
                      return (
                        <g key={edge.id}>
                          <line
                            x1={from.x}
                            y1={from.y}
                            x2={to.x}
                            y2={to.y}
                            stroke={isSel ? '#38bdf8' : 'rgba(148,163,184,0.28)'}
                            strokeWidth={isSel ? 1.8 : 1.1}
                          />
                          <text
                            x={mx}
                            y={my - 3}
                            textAnchor="middle"
                            fontSize="8.5"
                            fill="rgba(161,161,170,0.8)"
                            fontFamily="monospace"
                          >
                            {edge.label}
                          </text>
                        </g>
                      );
                    })}

                    {/* Nodes */}
                    {graph.nodes.map((node) => {
                      const palette = NODE_COLORS[node.severity];
                      const selected = activeNode?.id === node.id;
                      const w = node.ring === 0 ? 156 : 138;
                      const h = node.ring === 0 ? 52 : 42;
                      return (
                        <g
                          key={node.id}
                          transform={`translate(${node.x - w / 2}, ${node.y - h / 2})`}
                          onClick={() => setSelectedNodeId(node.id)}
                          className="cursor-pointer"
                        >
                          <rect
                            width={w}
                            height={h}
                            rx="8"
                            fill="#0A0A0E"
                            stroke={selected ? '#ffffff' : palette.stroke}
                            strokeWidth={selected ? 2 : 1.2}
                          />
                          <rect
                            width={w}
                            height={h}
                            rx="8"
                            fill={palette.fill}
                          />
                          <text
                            x={w / 2}
                            y={node.ring === 0 ? 21 : 17}
                            textAnchor="middle"
                            fontSize={node.ring === 0 ? '12' : '10.5'}
                            fontWeight="600"
                            fill="#f4f4f5"
                            fontFamily="monospace"
                          >
                            {node.label.slice(0, 20)}
                          </text>
                          <text
                            x={w / 2}
                            y={node.ring === 0 ? 37 : 31}
                            textAnchor="middle"
                            fontSize="9"
                            fill={palette.text}
                            fontFamily="sans-serif"
                          >
                            {node.sublabel.slice(0, 22)}
                          </text>
                        </g>
                      );
                    })}
                  </svg>
                </div>
              </div>

              {/* Entity Inspector Drawer */}
              <div className="xl:col-span-4 rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] overflow-hidden flex flex-col">
                <div className="px-4 py-3 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                    Entity Inspector
                  </span>
                  <span className="text-[11px] font-mono text-slate-500 dark:text-zinc-400">
                    {graph.nodes.length} nodes · {graph.edges.length} links
                  </span>
                </div>

                {activeNode ? (
                  <div className="p-4 space-y-4 flex-1">
                    <div>
                      <span className="text-[10px] font-mono uppercase tracking-wider text-sky-700 dark:text-sky-400">
                        {activeNode.kind}
                      </span>
                      <h3 className="text-sm font-bold font-mono text-slate-900 dark:text-zinc-100 break-all mt-0.5">
                        {activeNode.label}
                      </h3>
                      <p className="text-xs text-slate-500 dark:text-zinc-400 mt-0.5">
                        {activeNode.sublabel}
                      </p>
                    </div>

                    <dl className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs border-y border-slate-200 dark:border-zinc-800/80">
                      {activeNode.details.map((d) => (
                        <div key={d.key} className="py-2 flex items-start justify-between gap-3">
                          <dt className="text-slate-500 dark:text-zinc-400 shrink-0">{d.key}</dt>
                          <dd className="font-mono text-right text-slate-800 dark:text-zinc-200 break-all">
                            {d.value}
                          </dd>
                        </div>
                      ))}
                    </dl>

                    <div className="flex flex-wrap gap-2">
                      {activeNode.pivotType === 'ip' && activeNode.pivotValue && (
                        <button
                          type="button"
                          onClick={() => onLookupIp(activeNode.pivotValue!)}
                          className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 text-white text-xs font-medium cursor-pointer"
                        >
                          <Search className="w-3 h-3" />
                          <span>Pivot IP Lookup</span>
                        </button>
                      )}
                      {activeNode.pivotType === 'ioc' && activeNode.pivotValue && (
                        <button
                          type="button"
                          onClick={() => onLookupIoc(activeNode.pivotValue!)}
                          className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 text-white text-xs font-medium cursor-pointer"
                        >
                          <Search className="w-3 h-3" />
                          <span>Analyze in VirusTotal</span>
                        </button>
                      )}
                      {isSafeExternalUrl(activeNode.externalUrl) && (
                        <a
                          href={activeNode.externalUrl!}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-slate-200 dark:border-zinc-800 text-xs font-medium text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900"
                        >
                          <span>External Ref</span>
                          <ExternalLink className="w-3 h-3" />
                        </a>
                      )}
                      {isAdmin && (
                        <button
                          type="button"
                          onClick={() => {
                            populateFormFromReport();
                            setSubTab('thehive');
                          }}
                          className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border border-slate-200 dark:border-zinc-800 text-xs font-medium text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 cursor-pointer"
                        >
                          <ShieldAlert className="w-3 h-3 text-amber-500" />
                          <span>Open TheHive Case</span>
                        </button>
                      )}
                    </div>
                  </div>
                ) : (
                  <div className="p-4 text-xs text-slate-500 dark:text-zinc-400">
                    Click any graph node to inspect its telemetry and pivot options.
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* ======================================================== */}
      {/* TAB 2: THEHIVE CYBER INCIDENT MANAGEMENT (ADMIN GATED)    */}
      {/* ======================================================== */}
      {subTab === 'thehive' && (
        <>
          {!isAdmin ? (
            <div className="rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] p-6 sm:p-8 text-center space-y-4">
              <div className="inline-flex items-center justify-center w-10 h-10 rounded-full bg-slate-100 dark:bg-zinc-900 text-slate-700 dark:text-zinc-300">
                <Lock className="w-5 h-5" aria-hidden="true" />
              </div>
              <div className="space-y-1 max-w-md mx-auto">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
                  TheHive Case Management Requires Admin Authentication
                </h3>
                <p className="text-xs text-slate-500 dark:text-zinc-400 leading-relaxed">
                  Incident observables, containment playbooks, and SOC case notes are strictly private to verified team admins and never exposed publicly.
                </p>
              </div>
              {currentUser ? (
                <p className="text-xs font-mono text-amber-700 dark:text-amber-400">
                  Signed in as {currentUser.email ?? currentUser.uid} — request owner authorization in Admin Console → Team RBAC.
                </p>
              ) : (
                <button
                  type="button"
                  onClick={handleSignIn}
                  disabled={authBusy}
                  className="inline-flex items-center gap-2 h-9 px-4 rounded-lg bg-slate-900 dark:bg-sky-600 text-white text-xs font-medium hover:bg-slate-800 dark:hover:bg-sky-500 cursor-pointer disabled:opacity-60"
                >
                  {authBusy && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>Sign in with Google Admin Account</span>
                </button>
              )}
              {caseError && (
                <p className="text-xs text-red-600 dark:text-red-400">{caseError}</p>
              )}
            </div>
          ) : (
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
              {/* Left Column: Case Queue */}
              <div className="xl:col-span-5 rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] overflow-hidden flex flex-col">
                <div className="px-4 py-3 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                        SOC Incident Queue
                      </h3>
                      <span className="text-[10px] font-mono text-slate-500 dark:text-zinc-400 uppercase">
                        {adminRole ?? 'admin'}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => void loadCases()}
                        disabled={casesLoading}
                        aria-label="Refresh cases"
                        className="p-1.5 rounded border border-slate-200 dark:border-zinc-800 text-slate-600 dark:text-zinc-300 hover:bg-slate-100 dark:hover:bg-zinc-900 cursor-pointer"
                      >
                        <RefreshCw className={`w-3.5 h-3.5 ${casesLoading ? 'animate-spin' : ''}`} />
                      </button>
                      {activeReport && (
                        <button
                          type="button"
                          onClick={populateFormFromReport}
                          className="inline-flex items-center gap-1 h-7 px-2 rounded bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 text-white text-[11px] font-medium cursor-pointer"
                        >
                          <Plus className="w-3 h-3" />
                          <span>From Active IP</span>
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={resetCaseForm}
                        className="inline-flex items-center gap-1 h-7 px-2 rounded border border-slate-200 dark:border-zinc-800 text-xs font-medium text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 cursor-pointer"
                      >
                        <Plus className="w-3 h-3" />
                        <span>New</span>
                      </button>
                    </div>
                  </div>

                  <div className="flex flex-col sm:flex-row gap-2">
                    <input
                      type="text"
                      value={caseSearch}
                      onChange={(e) => setCaseSearch(e.target.value)}
                      placeholder="Filter cases, observables, tags..."
                      className="flex-1 h-8 px-2.5 text-xs rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-900 dark:text-zinc-100"
                    />
                    <select
                      value={caseStatusFilter}
                      onChange={(e) => setCaseStatusFilter(e.target.value as 'all' | SocCaseStatus)}
                      className="h-8 px-2 text-xs rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-900 dark:text-zinc-100"
                    >
                      <option value="all">All Statuses</option>
                      <option value="open">Open</option>
                      <option value="in_progress">In Progress</option>
                      <option value="contained">Contained</option>
                      <option value="closed">Closed</option>
                    </select>
                  </div>
                </div>

                {caseError && (
                  <div
                    role="alert"
                    className="px-4 py-2.5 bg-red-50 dark:bg-red-950/30 border-b border-red-200 dark:border-red-900/60 text-xs text-red-700 dark:text-red-300"
                  >
                    <div className="flex items-start gap-2">
                      <AlertCircle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                      <span className="break-words">{caseError}</span>
                    </div>
                  </div>
                )}

                <div className="divide-y divide-slate-200 dark:divide-zinc-800/80 max-h-[580px] overflow-y-auto flex-1">
                  {casesLoading ? (
                    <div className="p-6 text-center text-xs text-slate-500">Loading cases...</div>
                  ) : filteredCases.length === 0 ? (
                    <div className="p-6 text-center text-xs text-slate-500 dark:text-zinc-400">
                      No SOC cases match the current filter. Create a case from the active IP or the editor.
                    </div>
                  ) : (
                    filteredCases.map((c) => {
                      const doneTasks = c.tasks.filter((t) => t.done).length;
                      return (
                        <div
                          key={c.id}
                          className={`p-3.5 transition-colors cursor-pointer ${
                            editingId === c.id || selectedCaseId === c.id
                              ? 'bg-sky-50/70 dark:bg-[#121218]'
                              : 'hover:bg-slate-50 dark:hover:bg-zinc-900/50'
                          }`}
                          onClick={() => {
                            setSelectedCaseId(c.id);
                            startEditCase(c);
                          }}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <div className="min-w-0">
                              <div className="flex items-center gap-1.5 flex-wrap">
                                <span
                                  className={`px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold border uppercase ${SEVERITY_STYLE[c.severity]}`}
                                >
                                  {c.severity}
                                </span>
                                <span className="text-[10px] font-mono text-slate-500 dark:text-zinc-400 uppercase">
                                  {c.status.replace('_', ' ')} · {c.tlp}
                                </span>
                              </div>
                              <p className="text-xs font-semibold text-slate-900 dark:text-zinc-100 mt-1 break-words">
                                {c.title}
                              </p>
                            </div>
                            <div className="flex items-center gap-1 shrink-0">
                              <button
                                type="button"
                                title="Download Case Brief"
                                onClick={(ev) => {
                                  ev.stopPropagation();
                                  downloadFile(
                                    buildCaseMarkdown(c),
                                    `case-${c.id}.md`,
                                    'text/markdown;charset=utf-8'
                                  );
                                }}
                                className="p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-zinc-200 cursor-pointer"
                              >
                                <Download className="w-3.5 h-3.5" />
                              </button>
                              <button
                                type="button"
                                title="Delete Case"
                                onClick={(ev) => {
                                  ev.stopPropagation();
                                  void handleDeleteCase(c.id, c.title);
                                }}
                                className="p-1 rounded text-slate-400 hover:text-red-600 dark:hover:text-red-400 cursor-pointer"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          </div>
                          <div className="flex flex-wrap items-center gap-3 mt-1.5 text-[11px] font-mono text-slate-500 dark:text-zinc-400">
                            <span>{c.observables.length} observables</span>
                            <span>
                              {doneTasks}/{c.tasks.length} tasks
                            </span>
                            {c.assigneeEmail && <span className="truncate">{c.assigneeEmail}</span>}
                          </div>
                        </div>
                      );
                    })
                  )}
                </div>
              </div>

              {/* Right Column: Case Editor & Playbook */}
              <form
                onSubmit={handleSaveCase}
                className="xl:col-span-7 rounded-xl border border-slate-200/90 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] overflow-hidden flex flex-col"
              >
                <div className="px-4 py-3 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506] flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                    {editingId ? `Editing Case (${editingId.slice(0, 8)})` : 'New Incident Case'}
                  </span>
                  <button
                    type="submit"
                    disabled={savingCase || !title.trim()}
                    className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 text-white text-xs font-medium disabled:opacity-60 cursor-pointer"
                  >
                    {savingCase ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <CheckCircle2 className="w-3.5 h-3.5" />
                    )}
                    <span>{editingId ? 'Update Case' : 'Create Case'}</span>
                  </button>
                </div>

                <div className="p-4 space-y-4">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <label className="sm:col-span-2 block space-y-1">
                      <span className="text-[11px] font-medium text-slate-600 dark:text-zinc-400">
                        Case Title
                      </span>
                      <input
                        type="text"
                        required
                        value={title}
                        onChange={(e) => setTitle(e.target.value)}
                        placeholder="e.g. C2 Beacon Observed on Tor Exit 185.220.101.1"
                        className="w-full h-9 px-3 text-xs rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507] text-slate-900 dark:text-zinc-100"
                      />
                    </label>

                    <label className="block space-y-1">
                      <span className="text-[11px] font-medium text-slate-600 dark:text-zinc-400">
                        Severity
                      </span>
                      <select
                        value={severity}
                        onChange={(e) => setSeverity(e.target.value as SocCaseRecord['severity'])}
                        className="w-full h-9 px-2.5 text-xs rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507] text-slate-900 dark:text-zinc-100"
                      >
                        <option value="critical">Critical</option>
                        <option value="high">High</option>
                        <option value="medium">Medium</option>
                        <option value="low">Low</option>
                      </select>
                    </label>

                    <label className="block space-y-1">
                      <span className="text-[11px] font-medium text-slate-600 dark:text-zinc-400">
                        Status
                      </span>
                      <select
                        value={status}
                        onChange={(e) => setStatus(e.target.value as SocCaseStatus)}
                        className="w-full h-9 px-2.5 text-xs rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507] text-slate-900 dark:text-zinc-100"
                      >
                        <option value="open">Open</option>
                        <option value="in_progress">In Progress</option>
                        <option value="contained">Contained</option>
                        <option value="closed">Closed</option>
                      </select>
                    </label>

                    <label className="block space-y-1">
                      <span className="text-[11px] font-medium text-slate-600 dark:text-zinc-400">
                        TLP Classification
                      </span>
                      <select
                        value={tlp}
                        onChange={(e) => setTlp(e.target.value as TlpLevel)}
                        className="w-full h-9 px-2.5 text-xs rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507] text-slate-900 dark:text-zinc-100"
                      >
                        <option value="TLP:CLEAR">TLP:CLEAR</option>
                        <option value="TLP:GREEN">TLP:GREEN</option>
                        <option value="TLP:AMBER">TLP:AMBER</option>
                        <option value="TLP:AMBER+STRICT">TLP:AMBER+STRICT</option>
                        <option value="TLP:RED">TLP:RED</option>
                      </select>
                    </label>

                    <label className="block space-y-1">
                      <span className="text-[11px] font-medium text-slate-600 dark:text-zinc-400">
                        PAP Policy
                      </span>
                      <select
                        value={pap}
                        onChange={(e) => setPap(e.target.value as PapLevel)}
                        className="w-full h-9 px-2.5 text-xs rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507] text-slate-900 dark:text-zinc-100"
                      >
                        <option value="PAP:WHITE">PAP:WHITE</option>
                        <option value="PAP:GREEN">PAP:GREEN</option>
                        <option value="PAP:AMBER">PAP:AMBER</option>
                        <option value="PAP:RED">PAP:RED</option>
                      </select>
                    </label>

                    <label className="block space-y-1">
                      <span className="text-[11px] font-medium text-slate-600 dark:text-zinc-400">
                        Assignee Email
                      </span>
                      <input
                        type="email"
                        value={assigneeEmail}
                        onChange={(e) => setAssigneeEmail(e.target.value)}
                        placeholder="analyst@domain.com"
                        className="w-full h-9 px-3 text-xs font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507] text-slate-900 dark:text-zinc-100"
                      />
                    </label>

                    <label className="block space-y-1">
                      <span className="text-[11px] font-medium text-slate-600 dark:text-zinc-400">
                        Tags (comma-separated)
                      </span>
                      <input
                        type="text"
                        value={tagsText}
                        onChange={(e) => setTagsText(e.target.value)}
                        placeholder="tor-exit, c2, containment"
                        className="w-full h-9 px-3 text-xs font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507] text-slate-900 dark:text-zinc-100"
                      />
                    </label>

                    <label className="sm:col-span-2 block space-y-1">
                      <span className="text-[11px] font-medium text-slate-600 dark:text-zinc-400">
                        Observables (IPs, Domains, Hashes, CVEs — comma or newline separated)
                      </span>
                      <textarea
                        rows={2}
                        value={observablesText}
                        onChange={(e) => setObservablesText(e.target.value)}
                        className="w-full p-2.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507] text-slate-900 dark:text-zinc-100"
                      />
                    </label>

                    <label className="sm:col-span-2 block space-y-1">
                      <span className="text-[11px] font-medium text-slate-600 dark:text-zinc-400">
                        Investigation Notes &amp; Findings
                      </span>
                      <textarea
                        rows={3}
                        value={summary}
                        onChange={(e) => setSummary(e.target.value)}
                        className="w-full p-2.5 text-xs rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507] text-slate-900 dark:text-zinc-100"
                      />
                    </label>
                  </div>

                  {/* Playbook Tasks */}
                  <div className="pt-3 border-t border-slate-200 dark:border-zinc-800/80 space-y-2">
                    <span className="text-xs font-semibold text-slate-800 dark:text-zinc-200">
                      Response Playbook Tasks
                    </span>
                    <ul className="space-y-1.5">
                      {tasks.map((task) => (
                        <li
                          key={task.id}
                          className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg border border-slate-200/80 dark:border-zinc-800/80 bg-slate-50/70 dark:bg-[#060608]"
                        >
                          <label className="flex items-center gap-2 text-xs text-slate-800 dark:text-zinc-200 cursor-pointer flex-1 min-w-0">
                            <input
                              type="checkbox"
                              checked={task.done}
                              onChange={(ev) =>
                                setTasks((prev) =>
                                  prev.map((t) =>
                                    t.id === task.id ? { ...t, done: ev.target.checked } : t
                                  )
                                )
                              }
                            />
                            <span className={task.done ? 'line-through opacity-60' : ''}>
                              {task.title}
                            </span>
                          </label>
                          <button
                            type="button"
                            onClick={() =>
                              setTasks((prev) => prev.filter((t) => t.id !== task.id))
                            }
                            aria-label="Remove task"
                            className="text-slate-400 hover:text-red-500 cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </li>
                      ))}
                    </ul>

                    <div className="flex items-center gap-2">
                      <input
                        type="text"
                        value={newTaskTitle}
                        onChange={(e) => setNewTaskTitle(e.target.value)}
                        placeholder="Add containment or triage task..."
                        className="flex-1 h-8 px-2.5 text-xs rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507] text-slate-900 dark:text-zinc-100"
                      />
                      <button
                        type="button"
                        onClick={() => {
                          if (!newTaskTitle.trim()) return;
                          setTasks((prev) => [
                            ...prev,
                            {
                              id: `task-${Date.now()}`,
                              title: newTaskTitle.trim(),
                              done: false,
                            },
                          ]);
                          setNewTaskTitle('');
                        }}
                        className="h-8 px-3 rounded-lg border border-slate-200 dark:border-zinc-800 text-xs font-medium text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 cursor-pointer"
                      >
                        Add Task
                      </button>
                    </div>
                  </div>
                </div>
              </form>
            </div>
          )}
        </>
      )}
    </div>
  );
}
