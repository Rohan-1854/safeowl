import { useEffect, useState } from "react";
import { fileName, formatTime, getRecent, type ProcessRecord, type Watch } from "./service";
import { Tree } from "./Tree";

export function ActivityView({ watch }: { watch: Watch }) {
  const [recent, setRecent] = useState<ProcessRecord[] | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [error, setError] = useState("");
  const connected = watch.status !== null;
  useEffect(() => {
    if (!connected) return;
    let stopped = false;
    const load = () => getRecent().then((r) => { if (!stopped) { setRecent(r); setError(""); } }).catch((e) => { if (!stopped) setError(String(e)); });
    void load();
    const timer = setInterval(load, 5000);
    return () => { stopped = true; clearInterval(timer); };
  }, [connected]);

  if (!connected) return <p className="empty">{watch.problem ?? "Connecting to the background service…"}</p>;
  return (
    <section aria-label="Activity">
      <p className="muted">The latest programs to start on this PC. Select one to see what started it.</p>
      {error && <p className="notice" role="alert">Activity could not be loaded: {error}</p>}
      {recent?.length === 0 && <p className="empty">Nothing recorded yet.</p>}
      <ul className="activity">{recent?.map((p) => (
        <li key={p.guid}>
          <button className="name" aria-expanded={open === p.guid} onClick={() => setOpen(open === p.guid ? null : p.guid)}>
            <span className="arrow" aria-hidden="true">{open === p.guid ? "▾" : "▸"}</span>{fileName(p.image)}
          </button>
          <span className="command">{p.command ?? "Command hidden: belongs to another account"}</span>
          <time>{formatTime(p.time)}</time>
          {open === p.guid && <div className="alert-details"><p className="path">{p.image}</p><Tree guid={p.guid} /></div>}
        </li>))}</ul>
    </section>
  );
}
