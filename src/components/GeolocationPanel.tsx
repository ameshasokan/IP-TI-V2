import { useState } from 'react';
import { Check, Copy, ExternalLink } from 'lucide-react';
import type { GeolocationInfo, ThreatVerdictLevel } from '../types/threatIntel';
import { formatCoordinates, formatLocalTimeInZone, isSafeExternalUrl } from '../utils/formatters';
import { GeoWorldMap } from './GeoWorldMap';
import { CountryFlag } from './CountryFlag';

interface GeolocationPanelProps {
  geolocation: GeolocationInfo;
  verdictLevel: ThreatVerdictLevel;
  isPrivateOrReserved: boolean;
  compact?: boolean;
}

export function GeolocationPanel({
  geolocation,
  verdictLevel,
  isPrivateOrReserved,
  compact = false,
}: GeolocationPanelProps) {
  const [copiedCoords, setCopiedCoords] = useState(false);

  const coordString =
    geolocation.latitude !== null && geolocation.longitude !== null
      ? `${geolocation.latitude.toFixed(4)}, ${geolocation.longitude.toFixed(4)}`
      : null;

  const googleMapsUrl =
    geolocation.latitude !== null && geolocation.longitude !== null
      ? `https://www.google.com/maps?q=${geolocation.latitude.toFixed(5)},${geolocation.longitude.toFixed(5)}`
      : null;

  const handleCopyCoords = async () => {
    if (!coordString) return;
    try {
      await navigator.clipboard.writeText(coordString);
      setCopiedCoords(true);
      setTimeout(() => setCopiedCoords(false), 1800);
    } catch {
      // Clipboard unavailable in restricted iframe contexts
    }
  };

  const rows: Array<{ label: string; value: string; mono?: boolean; action?: boolean }> = [
    {
      label: 'Country',
      value: geolocation.country
        ? `${geolocation.country}${geolocation.countryCode ? ` (${geolocation.countryCode})` : ''}`
        : '—',
    },
    {
      label: 'Region',
      value: geolocation.region
        ? `${geolocation.region}${geolocation.regionCode ? ` · ${geolocation.regionCode}` : ''}`
        : '—',
    },
    {
      label: 'City',
      value: geolocation.city ?? '—',
    },
    {
      label: 'Postal Code',
      value: geolocation.postal ?? '—',
      mono: true,
    },
    {
      label: 'Coordinates',
      value: formatCoordinates(geolocation.latitude, geolocation.longitude),
      mono: true,
      action: Boolean(coordString),
    },
    {
      label: 'Timezone',
      value: geolocation.timezoneId
        ? `${geolocation.timezoneId}${geolocation.timezoneUtcOffset ? ` (UTC${geolocation.timezoneUtcOffset})` : ''}`
        : '—',
      mono: true,
    },
    {
      label: 'Local Time',
      value: formatLocalTimeInZone(geolocation.timezoneId),
      mono: true,
    },
    {
      label: 'Continent',
      value: geolocation.continent
        ? `${geolocation.continent}${geolocation.continentCode ? ` (${geolocation.continentCode})` : ''}`
        : '—',
    },
    {
      label: 'Currency',
      value: geolocation.currencyCode
        ? `${geolocation.currencyCode}${geolocation.currencyName ? ` (${geolocation.currencyName})` : ''}`
        : '—',
      mono: true,
    },
    {
      label: 'EU Member',
      value: geolocation.isEu === null ? '—' : geolocation.isEu ? 'Yes (EU)' : 'Non-EU',
    },
  ];

  // Compact unified view for Overview's 2-column wide layout
  if (compact) {
    return (
      <section
        aria-labelledby="section-geolocation"
        className="flex flex-col flex-1 border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden"
      >
        <GeoWorldMap
          latitude={geolocation.latitude}
          longitude={geolocation.longitude}
          city={geolocation.city}
          country={geolocation.country}
          verdictLevel={verdictLevel}
          embedded
        />

        <div className="grid grid-cols-1 sm:grid-cols-2 sm:divide-x divide-y divide-slate-200 dark:divide-zinc-800/80 border-t border-slate-200 dark:border-zinc-800/80 text-xs flex-1">
          {rows.slice(0, 8).map((row) => (
            <div
              key={row.label}
              className="flex items-center justify-between gap-2 px-3.5 py-2 hover:bg-slate-50/70 dark:hover:bg-zinc-900/70 transition-colors"
            >
              <span className="text-slate-500 dark:text-zinc-400 shrink-0">{row.label}</span>
              <div className="flex items-center gap-1.5 min-w-0 text-right">
                {row.label === 'Country' && geolocation.countryCode && (
                  <CountryFlag
                    countryCode={geolocation.countryCode}
                    countryName={geolocation.country}
                  />
                )}
                <span
                  className={`truncate text-slate-900 dark:text-zinc-100 ${
                    row.mono ? 'font-mono text-[11px]' : 'font-medium'
                  }`}
                >
                  {row.value}
                </span>
                {row.action && (
                  <>
                    <button
                      type="button"
                      onClick={handleCopyCoords}
                      aria-label="Copy latitude and longitude"
                      className="p-0.5 rounded text-slate-400 hover:text-slate-700 dark:hover:text-zinc-200 transition-colors shrink-0 cursor-pointer"
                      title="Copy coordinates"
                    >
                      {copiedCoords ? (
                        <Check className="w-3 h-3 text-emerald-600 dark:text-emerald-400" />
                      ) : (
                        <Copy className="w-3 h-3" />
                      )}
                    </button>
                    {googleMapsUrl && isSafeExternalUrl(googleMapsUrl) && (
                      <a
                        href={googleMapsUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        aria-label="Open coordinates in Google Maps"
                        title="Open in Google Maps"
                        className="p-0.5 rounded text-sky-700 dark:text-sky-400 hover:text-sky-900 dark:hover:text-sky-300 transition-colors shrink-0"
                      >
                        <ExternalLink className="w-3 h-3" aria-hidden="true" />
                      </a>
                    )}
                  </>
                )}
              </div>
            </div>
          ))}
        </div>
      </section>
    );
  }

  return (
    <section aria-labelledby="section-geolocation" className="space-y-3.5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div>
          <h2
            id="section-geolocation"
            className="text-base font-semibold tracking-tight text-slate-900 dark:text-zinc-100"
          >
            Geolocation
          </h2>
          <p className="text-xs text-slate-500 dark:text-zinc-400 mt-0.5">
            Estimated physical origin, regional jurisdiction, and coordinate plot
          </p>
        </div>
        {!isPrivateOrReserved && geolocation.timezoneAbbr && (
          <span className="text-xs font-mono text-slate-500 dark:text-zinc-400 tabular-nums">
            {geolocation.timezoneAbbr} · UTC{geolocation.timezoneUtcOffset ?? '+00:00'}
          </span>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        <div className="lg:col-span-7 flex flex-col">
          <GeoWorldMap
            latitude={geolocation.latitude}
            longitude={geolocation.longitude}
            city={geolocation.city}
            country={geolocation.country}
            verdictLevel={verdictLevel}
          />
        </div>

        <div className="lg:col-span-5 border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden flex flex-col">
          <div className="px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
              Location Metadata
            </h3>
          </div>
          <dl className="divide-y divide-slate-200 dark:divide-zinc-800/80 flex-1">
            {rows.map((row) => (
              <div
                key={row.label}
                className="flex flex-col items-start gap-0.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4 px-4 py-2.5 sm:py-2 text-xs hover:bg-slate-50/70 dark:hover:bg-zinc-900/70 transition-colors"
              >
                <dt className="text-slate-500 dark:text-zinc-400 shrink-0">{row.label}</dt>
                <dd className="flex items-center gap-2 text-left sm:text-right min-w-0 max-w-full">
                  {row.label === 'Country' && geolocation.countryCode && (
                    <CountryFlag
                      countryCode={geolocation.countryCode}
                      countryName={geolocation.country}
                    />
                  )}
                  <span
                    className={`break-words text-slate-900 dark:text-zinc-100 ${
                      row.mono ? 'font-mono tabular-nums' : 'font-medium'
                    }`}
                  >
                    {row.value}
                  </span>
                  {row.action && (
                    <>
                      <button
                        type="button"
                        onClick={handleCopyCoords}
                        aria-label="Copy latitude and longitude"
                        className="p-0.5 rounded text-slate-400 hover:text-slate-700 dark:hover:text-zinc-200 transition-colors shrink-0 cursor-pointer"
                        title="Copy coordinates"
                      >
                        {copiedCoords ? (
                          <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                      </button>
                      {googleMapsUrl && isSafeExternalUrl(googleMapsUrl) && (
                        <a
                          href={googleMapsUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          aria-label="Open coordinates in Google Maps"
                          title="Open in Google Maps"
                          className="p-0.5 rounded text-sky-700 dark:text-sky-400 hover:text-sky-900 dark:hover:text-sky-300 transition-colors shrink-0"
                        >
                          <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                        </a>
                      )}
                    </>
                  )}
                </dd>
              </div>
            ))}
          </dl>
        </div>
      </div>
    </section>
  );
}
