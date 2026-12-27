import { useState, type KeyboardEvent, type PointerEvent } from "react";
import type { Point } from "./api";
import { formatPercent, splitGaps } from "./logic";

const W = 480, H = 180, L = 40, R = 12, T = 10, B = 24;
const y = (v: number) => T + (H - T - B) * (1 - Math.min(100, Math.max(0, v)) / 100);

interface Props {
  title: string; field: "cpu" | "memory"; points: Point[]; hours: number; bucket: number;
  selected: number | null; onSelect: (time: number) => void;
}

export function Chart({ title, field, points, hours, bucket, selected, onSelect }: Props) {
  const [hover, setHover] = useState<number | null>(null);
  const end = points[points.length - 1].time;
  const start = end - hours * 3600;
  const x = (time: number) => L + ((W - L - R) * (time - start)) / (end - start);
  const label = (time: number) => new Date(time * 1000).toLocaleString([], hours > 24 ? { weekday: "short", hour: "2-digit" } : { hour: "2-digit", minute: "2-digit" });

  const nearest = (e: PointerEvent<SVGSVGElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    const at = ((e.clientX - box.left) / box.width) * W;
    return points.reduce((best, p, i) => (Math.abs(x(p.time) - at) < Math.abs(x(points[best].time) - at) ? i : best), 0);
  };
  const keys = (e: KeyboardEvent) => {
    const at = Math.min(hover ?? points.length - 1, points.length - 1);
    if (e.key === "ArrowLeft") setHover(Math.max(0, at - 1));
    else if (e.key === "ArrowRight") setHover(Math.min(points.length - 1, at + 1));
    else if (e.key === "Enter") onSelect(points[at].time);
    else return;
    e.preventDefault();
  };
  const current = hover === null ? null : points[Math.min(hover, points.length - 1)];
  return (
    <figure>
      <figcaption>{title}<span>{current ? <><strong>{formatPercent(current[field])}</strong> {label(current.time)}</> : <><strong>{formatPercent(points[points.length - 1][field])}</strong> latest</>}</span></figcaption>
      <svg viewBox={`0 0 ${W} ${H}`} tabIndex={0} role="img" aria-label={`${title} over time. Use the arrow keys to read values and Enter to see the apps.`}
        onPointerMove={(e) => setHover(nearest(e))} onPointerLeave={() => setHover(null)} onClick={(e) => onSelect(points[nearest(e as unknown as PointerEvent<SVGSVGElement>)].time)}
        onKeyDown={keys} onBlur={() => setHover(null)}>
        {[0, 50, 100].map((v) => <g key={v}><line className="grid" x1={L} x2={W - R} y1={y(v)} y2={y(v)} /><text x={L - 6} y={y(v) + 4} textAnchor="end">{v}%</text></g>)}
        <text x={L} y={H - 6}>{label(start)}</text><text x={W - R} y={H - 6} textAnchor="end">{label(end)}</text>
        {selected !== null && selected >= start && <line className="selected" x1={x(selected)} x2={x(selected)} y1={T} y2={H - B} />}
        {current && <line className="cross" x1={x(current.time)} x2={x(current.time)} y1={T} y2={H - B} />}
        {splitGaps(points, bucket).map((run) => run.length === 1
          ? <circle key={run[0].time} className="dot" cx={x(run[0].time)} cy={y(run[0][field])} r={4} />
          : <polyline key={run[0].time} className="line" points={run.map((p) => `${x(p.time).toFixed(1)},${y(p[field]).toFixed(1)}`).join(" ")} />)}
        {current && <circle className="dot" cx={x(current.time)} cy={y(current[field])} r={5} />}
      </svg>
    </figure>
  );
}
