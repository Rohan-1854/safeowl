import { Fragment, useEffect, useRef, useState } from "react";
import { endProcesses, type AppGroup, type Process } from "./api";
import { describeOutcomes, formatMemory, formatPercent, publisherText, selectApps, type Sort } from "./logic";

export interface CloseRequest { name: string; publisher: string; processes: Process[]; whole: boolean }

export function AppsView({ apps }: { apps: AppGroup[] }) {
  const [search, setSearch] = useState("");
  const [unverified, setUnverified] = useState(false);
  const [sort, setSort] = useState<Sort>("memory");
  const [open, setOpen] = useState<string | null>(null);
  const [request, setRequest] = useState<CloseRequest | null>(null);
  const [message, setMessage] = useState("");
  const shown = selectApps(apps, search, unverified, sort);

  const ask = (app: AppGroup, only?: Process) => setRequest({
    name: app.name, publisher: publisherText(app.publisher).label, whole: !only,
    processes: only ? [only] : app.processes.filter((p) => !p.protected),
  });

  return (
    <section aria-label="Apps">
      <div className="filters">
        <input type="search" placeholder="Search apps" aria-label="Search apps" value={search} onChange={(e) => setSearch(e.target.value)} />
        <label>Sort by <select value={sort} onChange={(e) => setSort(e.target.value as Sort)}>
          <option value="memory">Memory</option><option value="cpu">Processor</option><option value="name">Name</option>
        </select></label>
        <label><input type="checkbox" checked={unverified} onChange={(e) => setUnverified(e.target.checked)} /> No verified publisher</label>
        <span className="count">{shown.length === 1 ? "1 app" : `${shown.length} apps`}</span>
      </div>
      <p className="notice" role="status" hidden={!message}>{message}</p>
      <table>
        <thead><tr><th>App</th><th>Publisher</th><th className="num">Processor</th><th className="num">Memory</th><th><span className="sr">Action</span></th></tr></thead>
        <tbody>
          {shown.map((app) => {
            const publisher = publisherText(app.publisher);
            const expanded = open === app.key;
            return (
              <Fragment key={app.key}>
                <tr>
                  <td><button className="name" aria-expanded={expanded} onClick={() => setOpen(expanded ? null : app.key)}>
                    <span className="arrow" aria-hidden="true">{expanded ? "▾" : "▸"}</span>{app.name}
                    {app.processes.length > 1 && <small> {app.processes.length} processes</small>}
                  </button></td>
                  <td title={publisher.help}><span className={`publisher ${publisher.tone}`}>{publisher.label}</span></td>
                  <td className="num">{formatPercent(app.cpu)}</td>
                  <td className="num">{formatMemory(app.memory)}</td>
                  <td className="num">{app.protected
                    ? <span className="muted" title="Windows needs this, or it belongs to the system or another user">Protected</span>
                    : <button className="end" aria-label={`Close ${app.name}`} onClick={() => ask(app)}>Close</button>}</td>
                </tr>
                {expanded && <tr className="details"><td colSpan={5}>
                  <p>{publisher.help}</p>
                  <p className="path">{app.path ?? "Windows did not share this file's location."}</p>
                  <ul>{app.processes.map((p) => <li key={`${p.pid}-${p.start_time}`}>
                    <span>{p.name} <small>ID {p.pid}</small></span>
                    <span>{formatPercent(p.cpu)}</span><span>{formatMemory(p.memory)}</span>
                    {p.protected ? <span className="muted">Protected</span>
                      : <button className="end" aria-label={`Close process ${p.pid}`} onClick={() => ask(app, p)}>Close</button>}
                  </li>)}</ul>
                </td></tr>}
              </Fragment>
            );
          })}
        </tbody>
      </table>
      {shown.length === 0 && <p className="empty">No apps match.</p>}
      {request && <ConfirmClose request={request} onDone={(text) => { setRequest(null); if (text) setMessage(text); }} />}
    </section>
  );
}

export function ConfirmClose({ request, onDone }: { request: CloseRequest; onDone: (message?: string) => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { dialog.current?.showModal(); }, []);

  const confirm = async () => {
    setBusy(true);
    const label = request.whole ? request.name : `${request.name} (process ${request.processes[0].pid})`;
    try { onDone(describeOutcomes(label, await endProcesses(request.processes))); }
    catch (e) { onDone(`${label} could not be closed: ${e}`); }
  };
  return (
    <dialog ref={dialog} aria-labelledby="close-title" onCancel={(e) => { e.preventDefault(); if (!busy) onDone(); }}>
      <h2 id="close-title">Close {request.name}?</h2>
      <p>It will stop immediately and <strong>any unsaved work in it will be lost</strong>.</p>
      <p className="muted">Publisher: {request.publisher}. This ends {request.processes.length === 1 ? "1 process" : `${request.processes.length} processes`}.</p>
      <div className="buttons">
        <button autoFocus disabled={busy} onClick={() => onDone()}>Keep it open</button>
        <button className="danger" disabled={busy} onClick={confirm}>{busy ? "Closing…" : "Close it"}</button>
      </div>
    </dialog>
  );
}
