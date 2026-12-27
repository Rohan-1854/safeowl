import { useEffect, useState } from "react";
import { getActions, getAppsAt, getTotals, type Action, type AppUsage, type Point } from "./api";
import { Chart } from "./Chart";
import { bucketFor, formatMemory, formatPercent } from "./logic";

const RANGES = [{ hours: 1, label: "Last hour" }, { hours: 24, label: "Last 24 hours" }, { hours: 168, label: "Last 7 days" }];
const when = (time: number) => new Date(time * 1000).toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" });

export function HistoryView() {
  const [hours, setHours] = useState(1);
  const [data, setData] = useState<{ hours: number; points: Point[] } | null>(null);
  const [actions, setActions] = useState<Action[]>([]);
  const [moment, setMoment] = useState<number | null>(null);
  const [apps, setApps] = useState<AppUsage[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    let stopped = false;
    const load = () => Promise.all([getTotals(hours), getActions()])
      .then(([points, list]) => { if (!stopped) { setData({ hours, points }); setActions(list); setError(""); } })
      .catch((e) => { if (!stopped) setError(String(e)); });
    void load();
    const timer = setInterval(load, 30_000);
    return () => { stopped = true; clearInterval(timer); };
  }, [hours]);

  useEffect(() => {
    if (moment === null) return;
    let stopped = false;
    getAppsAt(moment).then((a) => { if (!stopped) setApps(a); }).catch((e) => { if (!stopped) setError(String(e)); });
    return () => { stopped = true; };
  }, [moment]);

  const points = data?.points ?? [];
  const shared = { points, hours: data?.hours ?? hours, bucket: bucketFor(data?.hours ?? hours), selected: moment, onSelect: setMoment };
  return (
    <section aria-label="History">
      <div className="filters"><label>Show <select value={hours} onChange={(e) => { setHours(Number(e.target.value)); setMoment(null); }}>
        {RANGES.map((r) => <option key={r.hours} value={r.hours}>{r.label}</option>)}
      </select></label></div>
      {error && <p className="notice" role="alert">History could not be loaded: {error}</p>}
      {data && points.length === 0 ? <p className="empty">Nothing recorded yet. The first entry appears after about a minute. History is saved only while SafeOwl is open.</p> : data && <>
        <div className={data.hours !== hours ? "charts stale" : "charts"}>
          <Chart title="Processor" field="cpu" {...shared} />
          <Chart title="Memory" field="memory" {...shared} />
        </div>
        {moment === null ? <p className="muted">Click a chart to see which apps were busiest at that time.</p> : <div>
          <h2>Busiest apps, {when(moment)}</h2>
          <table><thead><tr><th>App</th><th className="num">Processor</th><th className="num">Memory</th></tr></thead>
            <tbody>{apps.map((a, i) => <tr key={i}><td>{a.name}</td><td className="num">{formatPercent(a.cpu)}</td><td className="num">{formatMemory(a.memory)}</td></tr>)}</tbody></table>
        </div>}
        <details><summary>Show chart values as a table</summary>
          <table><thead><tr><th>Time</th><th className="num">Processor</th><th className="num">Memory</th></tr></thead>
            <tbody>{points.toReversed().map((p) => <tr key={p.time}><td>{when(p.time)}</td><td className="num">{formatPercent(p.cpu)}</td><td className="num">{formatPercent(p.memory)}</td></tr>)}</tbody></table>
        </details>
      </>}
      {actions.length > 0 && <><h2>Your actions</h2>
        <ul className="actions">{actions.map((a, i) => <li key={i}><span>{a.app}</span><span>{a.outcome}</span><time>{when(a.time)}</time></li>)}</ul></>}
    </section>
  );
}
