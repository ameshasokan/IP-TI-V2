import { useState } from 'react';
import { Check, Copy, Download } from 'lucide-react';
import type { IpIntelligenceReport } from '../types/threatIntel';

interface RawJsonPanelProps {
  report: IpIntelligenceReport;
  onDownload: () => void;
}

export function RawJsonPanel({ report, onDownload }: RawJsonPanelProps) {
  const [copyStatus, setCopyStatus] = useState<'idle' | 'copied' | 'failed'>('idle');
  const formattedJson = JSON.stringify(report, null, 2);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(formattedJson);
      setCopyStatus('copied');
      window.setTimeout(() => setCopyStatus('idle'), 1800);
    } catch {
      setCopyStatus('failed');
      window.setTimeout(() => setCopyStatus('idle'), 2000);
    }
  };

  return (
    <section
      aria-label="Raw JSON response"
      className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden"
    >
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3 sm:py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
        <div className="min-w-0">
          <h2 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
            JSON Response Payload
          </h2>
          <p className="text-xs font-mono text-slate-500 dark:text-zinc-400 break-all mt-0.5">
            GET /api/lookup?target={encodeURIComponent(report.queriedInput || report.ip)}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center justify-center gap-1.5 h-9 sm:h-8 px-3 text-xs font-medium rounded-md border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#18181B] text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 transition-colors cursor-pointer whitespace-nowrap"
          >
            {copyStatus === 'copied' ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                <span>Copied</span>
              </>
            ) : copyStatus === 'failed' ? (
              <>
                <Copy className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400" />
                <span>Copy failed</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" />
                <span>Copy JSON</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={onDownload}
            className="inline-flex items-center justify-center gap-1.5 h-9 sm:h-8 px-3 text-xs font-medium rounded-md bg-slate-900 dark:bg-sky-600 text-white hover:bg-slate-800 dark:hover:bg-sky-500 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download</span>
          </button>
        </div>
      </div>

      <pre className="p-4 sm:p-5 text-xs font-mono leading-relaxed text-slate-800 dark:text-zinc-200 bg-slate-50/40 dark:bg-[#020202] overflow-x-auto max-h-[75vh] overflow-y-auto">
        {formattedJson}
      </pre>
    </section>
  );
}
