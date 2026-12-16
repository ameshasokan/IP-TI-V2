import {
  Activity,
  AlertCircle,
  AlertTriangle,
  Bell,
  Bookmark,
  CheckCircle2,
  Compass,
  Copy,
  Cpu,
  Crosshair,
  Download,
  ExternalLink,
  Eye,
  FileSpreadsheet,
  Flame,
  Globe,
  Info,
  KeyRound,
  Layers,
  Link2,
  LocateFixed,
  Lock,
  Radar,
  RefreshCw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Zap,
  type LucideIcon,
} from 'lucide-react';
import type { UiIconName } from '../types/admin';

export const UI_ICON_MAP: Record<UiIconName, { label: string; Icon: LucideIcon }> = {
  crosshair: { label: 'Crosshair', Icon: Crosshair },
  shield: { label: 'Shield', Icon: Shield },
  shield_check: { label: 'Shield Check', Icon: ShieldCheck },
  shield_alert: { label: 'Shield Alert', Icon: ShieldAlert },
  radar: { label: 'Radar', Icon: Radar },
  globe: { label: 'Globe', Icon: Globe },
  activity: { label: 'Activity', Icon: Activity },
  terminal: { label: 'Terminal', Icon: Terminal },
  lock: { label: 'Lock', Icon: Lock },
  key: { label: 'Key', Icon: KeyRound },
  eye: { label: 'Eye', Icon: Eye },
  flame: { label: 'Flame', Icon: Flame },
  cpu: { label: 'CPU', Icon: Cpu },
  zap: { label: 'Zap', Icon: Zap },
  layers: { label: 'Layers', Icon: Layers },
  server: { label: 'Server', Icon: Server },
  search: { label: 'Search', Icon: Search },
  locate: { label: 'Locate', Icon: LocateFixed },
  download: { label: 'Download', Icon: Download },
  refresh: { label: 'Refresh', Icon: RefreshCw },
  copy: { label: 'Copy', Icon: Copy },
  spreadsheet: { label: 'Sheet', Icon: FileSpreadsheet },
  compass: { label: 'Compass', Icon: Compass },
  bell: { label: 'Bell', Icon: Bell },
  bookmark: { label: 'Bookmark', Icon: Bookmark },
  sparkles: { label: 'Sparkles', Icon: Sparkles },
  link: { label: 'Link', Icon: Link2 },
  external: { label: 'External', Icon: ExternalLink },
  info: { label: 'Info', Icon: Info },
  check: { label: 'Check', Icon: CheckCircle2 },
  warning: { label: 'Warning', Icon: AlertTriangle },
  alert: { label: 'Alert', Icon: AlertCircle },
  none: { label: 'None', Icon: Info },
};

export const UI_ICON_NAMES = Object.keys(UI_ICON_MAP) as UiIconName[];

export const BUTTON_COLOR_PRESETS: Array<{ name: string; bg: string; text: string }> = [
  { name: 'Sky', bg: '#0369a1', text: '#ffffff' },
  { name: 'Cobalt', bg: '#1d4ed8', text: '#ffffff' },
  { name: 'Indigo', bg: '#4338ca', text: '#ffffff' },
  { name: 'Violet', bg: '#6d28d9', text: '#ffffff' },
  { name: 'Emerald', bg: '#047857', text: '#ffffff' },
  { name: 'Teal', bg: '#0f766e', text: '#ffffff' },
  { name: 'Amber', bg: '#b45309', text: '#ffffff' },
  { name: 'Orange', bg: '#c2410c', text: '#ffffff' },
  { name: 'Crimson', bg: '#be123c', text: '#ffffff' },
  { name: 'Slate', bg: '#0f172a', text: '#ffffff' },
  { name: 'Light', bg: '#f1f5f9', text: '#0f172a' },
];

export const BUTTON_RADIUS_MAP = {
  none: '0px',
  sm: '0.25rem',
  md: '0.5rem',
  lg: '0.75rem',
  full: '9999px',
} as const;

export function getUiIcon(name?: UiIconName | string): LucideIcon | null {
  if (!name || name === 'none') return null;
  const entry = UI_ICON_MAP[name as UiIconName];
  return entry ? entry.Icon : null;
}

export function renderUiIcon(
  name: UiIconName | string | undefined,
  className = 'w-3.5 h-3.5'
) {
  const Icon = getUiIcon(name);
  if (!Icon) return null;
  return <Icon className={className} aria-hidden="true" />;
}

interface UiIconPickerProps {
  label: string;
  value: UiIconName;
  onChange: (next: UiIconName) => void;
  allowNone?: boolean;
  compact?: boolean;
}

export function UiIconPicker({
  label,
  value,
  onChange,
  allowNone = false,
  compact = false,
}: UiIconPickerProps) {
  const options = allowNone ? UI_ICON_NAMES : UI_ICON_NAMES.filter((n) => n !== 'none');

  if (compact) {
    return (
      <label className="block space-y-1">
        <span className="text-[11px] font-medium text-slate-500 dark:text-zinc-400">
          {label}
        </span>
        <div className="flex items-center gap-1.5">
          <span className="inline-flex items-center justify-center w-8 h-8 rounded-lg border border-slate-200 dark:border-zinc-800 bg-slate-50 dark:bg-[#050507] text-slate-700 dark:text-zinc-200 shrink-0">
            {value === 'none' ? (
              <span className="text-[10px] text-slate-400">—</span>
            ) : (
              renderUiIcon(value, 'w-3.5 h-3.5')
            )}
          </span>
          <select
            value={value}
            onChange={(e) => onChange(e.target.value as UiIconName)}
            className="flex-1 min-w-0 h-8 px-2 text-xs rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507]"
          >
            {options.map((name) => (
              <option key={name} value={name}>
                {UI_ICON_MAP[name].label}
              </option>
            ))}
          </select>
        </div>
      </label>
    );
  }

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-medium text-slate-600 dark:text-zinc-400">
          {label}
        </span>
        <span className="text-[11px] font-mono text-slate-500 dark:text-zinc-400">
          {UI_ICON_MAP[value]?.label ?? value}
        </span>
      </div>
      <div className="grid grid-cols-6 sm:grid-cols-8 md:grid-cols-11 gap-1.5">
        {options.map((name) => {
          const { label: iconLabel, Icon } = UI_ICON_MAP[name];
          const active = value === name;
          return (
            <button
              key={name}
              type="button"
              onClick={() => onChange(name)}
              title={iconLabel}
              aria-label={iconLabel}
              aria-pressed={active}
              className={`inline-flex items-center justify-center h-8 rounded-lg border transition-colors cursor-pointer ${
                active
                  ? 'border-sky-500 bg-sky-50 dark:bg-sky-500/15 text-sky-700 dark:text-sky-300'
                  : 'border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507] text-slate-600 dark:text-zinc-400 hover:bg-slate-100 dark:hover:bg-zinc-900 hover:text-slate-900 dark:hover:text-zinc-100'
              }`}
            >
              {name === 'none' ? (
                <span className="text-[10px] font-mono">Off</span>
              ) : (
                <Icon className="w-3.5 h-3.5" aria-hidden="true" />
              )}
            </button>
          );
        })}
      </div>
    </div>
  );
}
