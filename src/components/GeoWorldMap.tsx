import { useMemo, useState } from 'react';
import { geoGraticule10, geoNaturalEarth1, geoPath } from 'd3-geo';
import { feature } from 'topojson-client';
import type { Topology, GeometryCollection } from 'topojson-specification';
import type { FeatureCollection, Geometry } from 'geojson';
import worldAtlas from 'world-atlas/countries-110m.json';
import { Crosshair, Minus, Plus, RotateCcw } from 'lucide-react';
import { formatCoordinates } from '../utils/formatters';

interface GeoWorldMapProps {
  latitude: number | null;
  longitude: number | null;
  city: string | null;
  country: string | null;
  verdictLevel: string;
  embedded?: boolean;
}

const VIEW_WIDTH = 760;
const VIEW_HEIGHT = 390;

const MAP_PROJECTION = geoNaturalEarth1()
  .scale(142)
  .translate([VIEW_WIDTH / 2, VIEW_HEIGHT / 2 + 12]);

const PATH_GENERATOR = geoPath(MAP_PROJECTION);

const WORLD_TOPOLOGY = worldAtlas as unknown as Topology<{
  countries: GeometryCollection;
}>;

const STATIC_COUNTRY_PATHS = (
  feature(
    WORLD_TOPOLOGY,
    WORLD_TOPOLOGY.objects.countries
  ) as unknown as FeatureCollection<Geometry>
).features.map((f, idx) => ({
  id: String(f.id ?? idx),
  d: PATH_GENERATOR(f) ?? '',
}));

const STATIC_GRATICULE_PATH = PATH_GENERATOR(geoGraticule10()) ?? '';

export function GeoWorldMap({
  latitude,
  longitude,
  city,
  country,
  verdictLevel,
  embedded = false,
}: GeoWorldMapProps) {
  const [zoom, setZoom] = useState<number>(1);
  const [centerOffset, setCenterOffset] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [focusedOnTarget, setFocusedOnTarget] = useState<boolean>(false);

  const projectedPoint = useMemo(() => {
    if (latitude === null || longitude === null) return null;
    return MAP_PROJECTION([longitude, latitude]);
  }, [latitude, longitude]);

  const handleFocusTarget = () => {
    if (!projectedPoint) return;
    const nextZoom = 3.2;
    setZoom(nextZoom);
    setCenterOffset({
      x: VIEW_WIDTH / 2 - projectedPoint[0],
      y: VIEW_HEIGHT / 2 - projectedPoint[1],
    });
    setFocusedOnTarget(true);
  };

  const handleReset = () => {
    setZoom(1);
    setCenterOffset({ x: 0, y: 0 });
    setFocusedOnTarget(false);
  };

  const handleZoomIn = () => {
    setZoom((prev) => Math.min(5, Number((prev + 0.6).toFixed(2))));
  };

  const handleZoomOut = () => {
    setZoom((prev) => {
      const next = Math.max(1, Number((prev - 0.6).toFixed(2)));
      if (next === 1) {
        setCenterOffset({ x: 0, y: 0 });
        setFocusedOnTarget(false);
      }
      return next;
    });
  };

  const markerTone =
    verdictLevel === 'high_risk'
      ? 'fill-red-500 stroke-red-400'
      : verdictLevel === 'elevated' || verdictLevel === 'anonymizer'
      ? 'fill-amber-500 stroke-amber-400'
      : 'fill-sky-500 stroke-sky-400';

  const locationLabel = [city, country].filter(Boolean).join(', ');

  return (
    <div
      className={
        embedded
          ? 'flex flex-col bg-slate-50/70 dark:bg-[#060608] overflow-hidden'
          : 'flex flex-col flex-1 border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-slate-50/70 dark:bg-[#060608] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden'
      }
    >
      <div className="flex flex-wrap items-center justify-between gap-2.5 px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
        <div className="min-w-0">
          <p className="text-sm font-semibold text-slate-900 dark:text-zinc-100 truncate">
            {locationLabel || 'Geolocation Plot'}
          </p>
          <p className="text-[11px] font-mono text-slate-500 dark:text-zinc-400 tabular-nums">
            {formatCoordinates(latitude, longitude)}
          </p>
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          {projectedPoint && (
            <button
              type="button"
              onClick={focusedOnTarget ? handleReset : handleFocusTarget}
              className="inline-flex items-center gap-1.5 h-9 sm:h-7 px-2.5 text-xs font-medium rounded-md border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              title="Focus on target coordinates"
            >
              <Crosshair className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{focusedOnTarget ? 'World' : 'Focus'}</span>
            </button>
          )}
          <button
            type="button"
            onClick={handleZoomIn}
            aria-label="Zoom in map"
            className="inline-flex items-center justify-center h-9 w-9 sm:h-7 sm:w-7 rounded-md border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 transition-colors cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
          <button
            type="button"
            onClick={handleZoomOut}
            aria-label="Zoom out map"
            className="inline-flex items-center justify-center h-9 w-9 sm:h-7 sm:w-7 rounded-md border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 transition-colors cursor-pointer"
          >
            <Minus className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
          <button
            type="button"
            onClick={handleReset}
            aria-label="Reset map view"
            className="inline-flex items-center justify-center h-9 w-9 sm:h-7 sm:w-7 rounded-md border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#0A0A0C] text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-900 transition-colors cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>

      <div className="relative w-full aspect-[760/340] bg-slate-100/80 dark:bg-[#020202] overflow-hidden select-none">
        <svg
          viewBox={`0 0 ${VIEW_WIDTH} ${VIEW_HEIGHT}`}
          className="w-full h-full block"
          role="img"
          aria-label={
            locationLabel
              ? `World map highlighting ${locationLabel} at ${formatCoordinates(latitude, longitude)}`
              : 'World map showing no geolocation coordinates'
          }
        >
          <g
            style={{
              transform: `translate(${VIEW_WIDTH / 2}px, ${VIEW_HEIGHT / 2}px) scale(${zoom}) translate(${centerOffset.x - VIEW_WIDTH / 2}px, ${centerOffset.y - VIEW_HEIGHT / 2}px)`,
              transition: 'transform 200ms cubic-bezier(0.16, 1, 0.3, 1)',
            }}
          >
            <path
              d={STATIC_GRATICULE_PATH}
              fill="none"
              className="stroke-slate-300/60 dark:stroke-zinc-900"
              strokeWidth={0.5 / zoom}
            />

            {STATIC_COUNTRY_PATHS.map((c) => (
              <path
                key={c.id}
                d={c.d}
                className="fill-slate-200 dark:fill-[#18181B] stroke-slate-300 dark:stroke-zinc-800"
                strokeWidth={0.55 / zoom}
              />
            ))}

            {projectedPoint && (
              <g transform={`translate(${projectedPoint[0]}, ${projectedPoint[1]})`}>
                <line
                  x1={-16 / zoom}
                  x2={16 / zoom}
                  y1={0}
                  y2={0}
                  className={markerTone}
                  strokeOpacity={0.45}
                  strokeWidth={1 / zoom}
                />
                <line
                  x1={0}
                  x2={0}
                  y1={-16 / zoom}
                  y2={16 / zoom}
                  className={markerTone}
                  strokeOpacity={0.45}
                  strokeWidth={1 / zoom}
                />
                <circle
                  r={11 / zoom}
                  fill="none"
                  className={markerTone}
                  strokeOpacity={0.4}
                  strokeWidth={1.5 / zoom}
                />
                <circle
                  r={4.2 / zoom}
                  className={markerTone}
                  stroke="#ffffff"
                  strokeWidth={1.2 / zoom}
                />
              </g>
            )}
          </g>
        </svg>

        {!projectedPoint && (
          <div className="absolute inset-0 flex items-center justify-center px-4 text-center bg-slate-50/75 dark:bg-black/80">
            <p className="text-xs sm:text-sm text-slate-600 dark:text-zinc-400">
              No public geographic coordinates available for this IP address.
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
