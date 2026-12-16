import { useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Info,
} from 'lucide-react';
import type {
  CustomUiElement,
  CustomUiElementPlacement,
  CustomUiElementTone,
} from '../types/admin';
import { renderUiIcon } from './UiIconPicker';

const SAFE_HEX_RE = /^#[0-9a-fA-F]{6}$/;

function getContrastText(hex: string): string {
  const r = parseInt(hex.slice(1, 3), 16);
  const g = parseInt(hex.slice(3, 5), 16);
  const b = parseInt(hex.slice(5, 7), 16);
  const lum = (0.299 * r + 0.587 * g + 0.114 * b) / 255;
  return lum > 0.62 ? '#0f172a' : '#ffffff';
}

const NOTES_STORAGE_KEY = 'my_ti_custom_field_notes_v1';

export function sanitizeSafeActionUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (trimmed.startsWith('/') || trimmed.startsWith('#')) {
    // Reject protocol-relative URLs
    if (trimmed.startsWith('//')) return '';
    return trimmed;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
    return '';
  } catch {
    return '';
  }
}

function getToneClasses(tone: CustomUiElementTone): {
  surface: string;
  title: string;
  body: string;
  button: string;
  icon: typeof Info;
  iconColor: string;
} {
  switch (tone) {
    case 'accent':
      return {
        surface:
          'border-sky-200/90 dark:border-sky-500/30 bg-sky-50/75 dark:bg-sky-500/[0.07]',
        title: 'text-sky-950 dark:text-sky-100',
        body: 'text-sky-900/80 dark:text-sky-200/80',
        button:
          'bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 dark:hover:bg-sky-500 text-white border-transparent',
        icon: Info,
        iconColor: 'text-sky-600 dark:text-sky-400',
      };
    case 'info':
      return {
        surface:
          'border-indigo-200/90 dark:border-indigo-500/30 bg-indigo-50/75 dark:bg-indigo-500/[0.07]',
        title: 'text-indigo-950 dark:text-indigo-100',
        body: 'text-indigo-900/80 dark:text-indigo-200/80',
        button:
          'bg-indigo-700 hover:bg-indigo-800 dark:bg-indigo-600 dark:hover:bg-indigo-500 text-white border-transparent',
        icon: Info,
        iconColor: 'text-indigo-600 dark:text-indigo-400',
      };
    case 'success':
      return {
        surface:
          'border-emerald-200/90 dark:border-emerald-500/30 bg-emerald-50/75 dark:bg-emerald-500/[0.07]',
        title: 'text-emerald-950 dark:text-emerald-100',
        body: 'text-emerald-900/80 dark:text-emerald-200/80',
        button:
          'bg-emerald-700 hover:bg-emerald-800 dark:bg-emerald-600 dark:hover:bg-emerald-500 text-white border-transparent',
        icon: CheckCircle2,
        iconColor: 'text-emerald-600 dark:text-emerald-400',
      };
    case 'warning':
      return {
        surface:
          'border-amber-200/90 dark:border-amber-500/30 bg-amber-50/80 dark:bg-amber-500/[0.08]',
        title: 'text-amber-950 dark:text-amber-100',
        body: 'text-amber-900/85 dark:text-amber-200/85',
        button:
          'bg-amber-700 hover:bg-amber-800 dark:bg-amber-600 dark:hover:bg-amber-500 text-white border-transparent',
        icon: AlertTriangle,
        iconColor: 'text-amber-600 dark:text-amber-400',
      };
    case 'danger':
      return {
        surface:
          'border-red-200/90 dark:border-red-500/30 bg-red-50/80 dark:bg-red-500/[0.08]',
        title: 'text-red-950 dark:text-red-100',
        body: 'text-red-900/80 dark:text-red-200/80',
        button:
          'bg-red-700 hover:bg-red-800 dark:bg-red-600 dark:hover:bg-red-500 text-white border-transparent',
        icon: AlertCircle,
        iconColor: 'text-red-600 dark:text-red-400',
      };
    case 'neutral':
    default:
      return {
        surface:
          'border-slate-200/85 dark:border-zinc-800/80 bg-white dark:bg-[#0B0C0F]',
        title: 'text-slate-900 dark:text-zinc-100',
        body: 'text-slate-600 dark:text-zinc-400',
        button:
          'bg-slate-900 hover:bg-slate-800 dark:bg-zinc-100 dark:hover:bg-white text-white dark:text-zinc-950 border-transparent',
        icon: Info,
        iconColor: 'text-slate-500 dark:text-zinc-400',
      };
  }
}

function loadSavedFieldValues(): Record<string, string> {
  try {
    const raw = window.localStorage.getItem(NOTES_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, string>) : {};
  } catch {
    return {};
  }
}

interface CustomUiElementsProps {
  elements: CustomUiElement[];
  placement: CustomUiElementPlacement;
  compact?: boolean;
  onInternalAction?: (url: string) => void;
}

export function CustomUiElements({
  elements,
  placement,
  compact = false,
  onInternalAction,
}: CustomUiElementsProps) {
  const [fieldValues, setFieldValues] = useState<Record<string, string>>({});

  useEffect(() => {
    setFieldValues(loadSavedFieldValues());
  }, []);

  const items = useMemo(
    () =>
      [...elements]
        .filter((el) => el.visible && el.placement === placement)
        .sort((a, b) => a.order - b.order),
    [elements, placement]
  );

  if (items.length === 0) return null;

  const handleFieldChange = (id: string, value: string) => {
    setFieldValues((prev) => {
      const next = { ...prev, [id]: value.slice(0, 500) };
      try {
        window.localStorage.setItem(NOTES_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage quota errors
      }
      return next;
    });
  };

  const renderActionLink = (el: CustomUiElement, className: string) => {
    const safeUrl = sanitizeSafeActionUrl(el.actionUrl);
    if (!el.actionLabel.trim() || !safeUrl) return null;
    const isExternal = safeUrl.startsWith('http://') || safeUrl.startsWith('https://');
    const customBtnStyle =
      el.buttonColor && SAFE_HEX_RE.test(el.buttonColor)
        ? {
            backgroundColor: el.buttonColor,
            color: getContrastText(el.buttonColor),
            borderColor: 'transparent',
          }
        : undefined;
    const customIcon =
      el.icon && el.icon !== 'none' ? renderUiIcon(el.icon, 'w-3.5 h-3.5 shrink-0') : null;
    if (!isExternal && onInternalAction && safeUrl.startsWith('#')) {
      return (
        <button
          type="button"
          onClick={() => onInternalAction(safeUrl)}
          style={customBtnStyle}
          className={className}
        >
          {customIcon}
          <span>{el.actionLabel}</span>
        </button>
      );
    }
    return (
      <a
        href={safeUrl}
        target={isExternal ? '_blank' : undefined}
        rel={isExternal ? 'noopener noreferrer' : undefined}
        style={customBtnStyle}
        className={className}
      >
        {customIcon}
        <span>{el.actionLabel}</span>
        {isExternal && <ExternalLink className="w-3 h-3 shrink-0" aria-hidden="true" />}
      </a>
    );
  };

  if (placement === 'top_bar') {
    return (
      <div className="border-b border-slate-200/80 dark:border-zinc-800/80 bg-white/90 dark:bg-[#08090C] px-4 sm:px-6 py-2 flex flex-wrap items-center justify-between gap-2.5">
        {items.map((el) => {
          const tone = getToneClasses(el.tone);
          const ToneIcon = tone.icon;
          return (
            <div key={el.id} className="flex items-center gap-2.5 min-w-0 flex-wrap text-xs">
              {el.icon && el.icon !== 'none'
                ? renderUiIcon(el.icon, `w-3.5 h-3.5 shrink-0 ${tone.iconColor}`)
                : el.type === 'callout' && (
                    <ToneIcon className={`w-3.5 h-3.5 shrink-0 ${tone.iconColor}`} aria-hidden="true" />
                  )}
              {el.title && (
                <span className={`font-semibold ${tone.title}`}>{el.title}</span>
              )}
              {el.content && (
                <span className={`truncate ${tone.body}`}>{el.content}</span>
              )}
              {renderActionLink(
                el,
                `inline-flex items-center gap-1 h-6 px-2.5 rounded-md border text-[11px] font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${tone.button}`
              )}
            </div>
          );
        })}
      </div>
    );
  }

  if (placement === 'sidebar') {
    return (
      <div className="p-3.5 space-y-2.5">
        {items.map((el) => {
          const tone = getToneClasses(el.tone);
          const ToneIcon = tone.icon;
          if (el.type === 'button_link') {
            return (
              <div key={el.id}>
                {renderActionLink(
                  el,
                  `w-full inline-flex items-center justify-center gap-1.5 h-9 px-3 rounded-lg border text-xs font-medium transition-colors cursor-pointer ${tone.button}`
                ) ?? (
                  <div className={`rounded-lg border px-3 py-2 text-xs ${tone.surface} ${tone.title}`}>
                    {el.title || el.actionLabel || 'Button Link'}
                  </div>
                )}
              </div>
            );
          }
          if (el.type === 'input_field') {
            return (
              <label key={el.id} className="block space-y-1">
                <span className="text-[11px] font-semibold text-slate-500 dark:text-zinc-400">
                  {el.title || 'Custom Field'}
                </span>
                <input
                  type="text"
                  value={fieldValues[el.id] ?? ''}
                  onChange={(e) => handleFieldChange(el.id, e.target.value)}
                  placeholder={el.content || 'Enter note...'}
                  className="w-full h-8 px-2.5 text-xs rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507] text-slate-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-sky-500/35"
                />
              </label>
            );
          }
          return (
            <div key={el.id} className={`rounded-lg border p-3 space-y-1.5 ${tone.surface}`}>
              <div className="flex items-start gap-2">
                {el.type === 'callout' && (
                  <ToneIcon className={`w-3.5 h-3.5 mt-0.5 shrink-0 ${tone.iconColor}`} aria-hidden="true" />
                )}
                <div className="min-w-0 flex-1">
                  {el.title && (
                    <p className={`text-[11px] font-semibold ${tone.title}`}>
                      {el.title}
                    </p>
                  )}
                  {el.content && (
                    <p
                      className={`mt-0.5 leading-relaxed ${
                        el.type === 'metric_card'
                          ? `text-base font-bold font-mono tabular-nums ${tone.title}`
                          : `text-[11px] ${tone.body}`
                      }`}
                    >
                      {el.content}
                    </p>
                  )}
                </div>
              </div>
              {renderActionLink(
                el,
                `inline-flex items-center gap-1 h-7 px-2.5 rounded-md border text-[11px] font-medium transition-colors cursor-pointer ${tone.button}`
              )}
            </div>
          );
        })}
      </div>
    );
  }

  if (placement === 'footer') {
    return (
      <div className="flex flex-wrap items-center gap-3">
        {items.map((el) => {
          const tone = getToneClasses(el.tone);
          return (
            <div key={el.id} className="inline-flex items-center gap-2 text-xs">
              {el.title && <span className={`font-medium ${tone.title}`}>{el.title}</span>}
              {el.content && <span className={tone.body}>{el.content}</span>}
              {renderActionLink(
                el,
                `inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline cursor-pointer`
              )}
            </div>
          );
        })}
      </div>
    );
  }

  // Standard grid/stack for home_empty, report_top, report_bottom
  const metrics = items.filter((i) => i.type === 'metric_card');
  const fields = items.filter((i) => i.type === 'info_field');
  const others = items.filter((i) => i.type !== 'metric_card' && i.type !== 'info_field');

  return (
    <div className={compact ? 'space-y-3' : 'space-y-4'}>
      {metrics.length > 0 && (
        <div
          className={`grid gap-3 ${
            metrics.length === 1
              ? 'grid-cols-1'
              : metrics.length === 2
              ? 'grid-cols-1 sm:grid-cols-2'
              : metrics.length === 3
              ? 'grid-cols-1 sm:grid-cols-3'
              : 'grid-cols-1 sm:grid-cols-2 lg:grid-cols-4'
          }`}
        >
          {metrics.map((el) => {
            const tone = getToneClasses(el.tone);
            return (
              <div key={el.id} className={`rounded-xl border px-4 py-3.5 ${tone.surface}`}>
                <p className="text-[11.5px] font-medium text-slate-500 dark:text-zinc-400">
                  {el.title || 'Metric'}
                </p>
                <p className={`mt-1 text-xl font-bold font-mono tabular-nums ${tone.title}`}>
                  {el.content || '—'}
                </p>
                {el.actionLabel && el.actionUrl && (
                  <div className="mt-2">
                    {renderActionLink(
                      el,
                      'inline-flex items-center gap-1 text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline cursor-pointer'
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {fields.length > 0 && (
        <div className="rounded-xl border border-slate-200/85 dark:border-zinc-800/80 bg-white dark:bg-[#0B0C0F] divide-y divide-slate-100 dark:divide-zinc-800/70">
          {fields.map((el) => {
            const tone = getToneClasses(el.tone);
            return (
              <div
                key={el.id}
                className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
              >
                <span className="font-medium text-slate-500 dark:text-zinc-400">
                  {el.title || 'Field'}
                </span>
                <div className="flex items-center gap-3 min-w-0">
                  <span className={`font-medium break-words ${tone.title}`}>
                    {el.content || '—'}
                  </span>
                  {renderActionLink(
                    el,
                    'inline-flex items-center gap-1 text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer'
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {others.map((el) => {
        const tone = getToneClasses(el.tone);
        const ToneIcon = tone.icon;

        if (el.type === 'button_link') {
          return (
            <div
              key={el.id}
              className={`rounded-xl border px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${tone.surface}`}
            >
              <div className="min-w-0">
                {el.title && <p className={`text-xs font-semibold ${tone.title}`}>{el.title}</p>}
                {el.content && <p className={`text-xs mt-0.5 ${tone.body}`}>{el.content}</p>}
              </div>
              {renderActionLink(
                el,
                `inline-flex items-center justify-center gap-1.5 h-9 px-3.5 rounded-lg border text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${tone.button}`
              )}
            </div>
          );
        }

        if (el.type === 'input_field') {
          return (
            <div
              key={el.id}
              className={`rounded-xl border p-4 space-y-2 ${tone.surface}`}
            >
              <div className="flex items-center justify-between gap-2">
                <label
                  htmlFor={`custom-field-${el.id}`}
                  className={`text-xs font-semibold ${tone.title}`}
                >
                  {el.title || 'Analyst Note'}
                </label>
                <span className="text-[11px] text-slate-400 dark:text-zinc-500">
                  Saved in browser
                </span>
              </div>
              <input
                id={`custom-field-${el.id}`}
                type="text"
                value={fieldValues[el.id] ?? ''}
                onChange={(e) => handleFieldChange(el.id, e.target.value)}
                placeholder={el.content || 'Enter custom value or triage note...'}
                className="w-full h-9 px-3 text-xs rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#050507] text-slate-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-sky-500/35"
              />
            </div>
          );
        }

        if (el.type === 'heading_text') {
          return (
            <div key={el.id} className={`rounded-xl border px-5 py-4 space-y-1 ${tone.surface}`}>
              {el.title && (
                <h3 className={`text-sm font-semibold ${tone.title}`}>{el.title}</h3>
              )}
              {el.content && (
                <p className={`text-xs leading-relaxed whitespace-pre-line ${tone.body}`}>
                  {el.content}
                </p>
              )}
              {el.actionLabel && el.actionUrl && (
                <div className="pt-2">
                  {renderActionLink(
                    el,
                    `inline-flex items-center gap-1.5 h-8 px-3 rounded-lg border text-xs font-medium transition-colors cursor-pointer ${tone.button}`
                  )}
                </div>
              )}
            </div>
          );
        }

        // Default: callout
        return (
          <div
            key={el.id}
            className={`rounded-xl border px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${tone.surface}`}
          >
            <div className="flex items-start gap-2.5 min-w-0">
              {el.icon && el.icon !== 'none' ? (
                renderUiIcon(el.icon, `w-4 h-4 mt-0.5 shrink-0 ${tone.iconColor}`)
              ) : (
                <ToneIcon className={`w-4 h-4 mt-0.5 shrink-0 ${tone.iconColor}`} aria-hidden="true" />
              )}
              <div className="min-w-0">
                {el.title && <p className={`text-xs font-semibold ${tone.title}`}>{el.title}</p>}
                {el.content && (
                  <p className={`text-xs mt-0.5 leading-relaxed ${tone.body}`}>{el.content}</p>
                )}
              </div>
            </div>
            {renderActionLink(
              el,
              `inline-flex items-center justify-center gap-1.5 h-8 px-3 rounded-lg border text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${tone.button}`
            )}
          </div>
        );
      })}
    </div>
  );
}
