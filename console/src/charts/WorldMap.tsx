import { useEffect, useState } from "react";
import { count } from "./format";
import { heat } from "./palette";
import { Tooltip, type Tip } from "./Tooltip";
import { useWidth } from "./useWidth";

type World = { viewBox: number[]; countries: Record<string, string> };
export type CountryCount = { country: string; name: string; hits: number };

let loaded: Promise<World> | null = null;
/** The map geometry is loaded on first use, so pages without a map never carry it. */
const world = () => (loaded ??= import("./world.json").then((m) => (m.default ?? m) as World));

/** Hits by country on a world map: one blue, lighter is more; a country with none is the raised surface. */
export function WorldMap({ rows, label }: { rows: CountryCount[]; label: string }) {
  const [geo, setGeo] = useState<World | null>(null);
  const [ref, width] = useWidth<HTMLDivElement>();
  const [tip, setTip] = useState<Tip>(null);
  useEffect(() => {
    let live = true;
    world().then((w) => live && setGeo(w), () => undefined);
    return () => {
      live = false;
    };
  }, []);
  const by = Object.fromEntries(rows.map((r) => [r.country, r]));
  const max = Math.max(0, ...rows.map((r) => r.hits));
  const [, , w, h] = geo?.viewBox ?? [0, 0, 360, 142];
  return (
    <div className="viz-plot" ref={ref} onPointerLeave={() => setTip(null)}>
      <svg viewBox={`0 0 ${w} ${h}`} width="100%" role="img" aria-label={label} style={{ maxHeight: 320 }}>
        {geo && Object.entries(geo.countries).map(([cc, d]) => {
          const row = by[cc];
          return (
            <path key={cc} d={d} fill={heat(row?.hits ?? 0, max)} stroke="var(--df-surface)" strokeWidth={0.3}
              onPointerMove={(e) => {
                const box = e.currentTarget.ownerSVGElement!.getBoundingClientRect();
                setTip({ x: e.clientX - box.left, y: e.clientY - box.top, title: row?.name ?? cc, rows: [{ label: row?.hits === 1 ? "hit" : "hits", value: count(row?.hits ?? 0) }] });
              }} />
          );
        })}
      </svg>
      <Tooltip tip={tip} width={width} />
    </div>
  );
}
