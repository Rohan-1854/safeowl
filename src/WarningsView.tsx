import { useEffect, useState } from "react";
import type { AppGroup } from "./api";
import { ConfirmClose, type CloseRequest } from "./AppsView";
import { publisherText } from "./logic";
import {
  adviceFor, fileName, formatTime, getAutostart, getPublisher, markMine, openWindowsSecurity, setUpWarnings, runningProcesses, setAutostart, sortStories, topSignal,
  type Story, type Watch,
} from "./service";
import { Tree } from "./Tree";

const LEVELS = { serious: "Serious", check: "Worth checking", minor: "Minor" };

export function WarningsView({ watch, apps, refresh }: { watch: Watch; apps: AppGroup[]; refresh: () => void }) {
  const [message, setMessage] = useState("");
  const [request, setRequest] = useState<CloseRequest | null>(null);
  if (!watch.status) return <SetUp problem={watch.problem} />;

  const { active, mine, minor } = sortStories(watch.stories);
  const mark = async (story: Story, isMine: boolean) => {
    try {
      await markMine(story.id, isMine);
      setMessage(isMine ? "Marked as yours. You will not be warned about this exact program and command again. You can undo this below." : "Mark removed. You will be warned about this again.");
      refresh();
    } catch (e) { setMessage(`That could not be saved: ${e}`); }
  };
  const card = (story: Story) => <Card key={story.id} story={story} apps={apps} onMark={mark} onStop={setRequest} onMessage={setMessage} />;

  return (
    <section aria-label="Warnings">
      <p className="notice" role="status" hidden={!message}>{message}</p>
      {active.length === 0
        ? <p className="empty">Nothing needs your attention. None of the {watch.status.rules} rules found a problem in the last 7 days, but that is not a guarantee that nothing is wrong.</p>
        : <ul className="alerts">{active.map(card)}</ul>}
      {mine.length > 0 && <details><summary>Marked as yours ({mine.length})</summary><ul className="alerts">{mine.map(card)}</ul></details>}
      {minor.length > 0 && <details><summary>Minor signals ({minor.length})</summary>
        <p className="muted">These are common in normal use. They only become a warning when several happen together.</p>
        <ul className="alerts">{minor.map(card)}</ul></details>}
      <Notifications />
      {request && <ConfirmClose request={request} onDone={(text) => { setRequest(null); if (text) setMessage(text); }} />}
    </section>
  );
}

function SetUp({ problem }: { problem: string | null }) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  if (!problem) return <p className="empty">Connecting to the background service…</p>;
  const run = async () => {
    setBusy(true); setMessage("");
    try { setMessage(await setUpWarnings()); } catch (e) { setMessage(String(e)); }
    setBusy(false);
  };
  return (
    <section aria-label="Set up warnings">
      <p className="empty">{problem}</p>
      <p>Warnings use Windows' built-in Sysmon, which records which programs start and the commands they run. Commands can contain private details. The records stay on this PC, and SafeOwl keeps them for 7 days.</p>
      <button disabled={busy} onClick={() => void run()}>{busy ? "Setting up. This can take a few minutes…" : "Set up warnings"}</button>
      <p role="status">{message}</p>
    </section>
  );
}

interface CardProps {
  story: Story; apps: AppGroup[]; onMark: (story: Story, mine: boolean) => void;
  onStop: (request: CloseRequest) => void; onMessage: (text: string) => void;
}

function Card({ story, apps, onMark, onStop, onMessage }: CardProps) {
  const [open, setOpen] = useState(false);
  const top = topSignal(story);
  const running = runningProcesses(story, apps);
  const owner = apps.find((a) => a.processes.some((p) => p.pid === running[0]?.pid));
  const canMark = story.signals.every((s) => s.level === "low" || s.key !== null);
  const name = fileName(top.image);
  const others = new Set(story.signals.map((s) => s.rule)).size - 1;

  return (
    <li>
      <div className="alert-head">
        <span className={`level ${story.level}`}>{LEVELS[story.level]}</span>
        <h2>{top.title}{others > 0 && `, plus ${others} more ${others === 1 ? "sign" : "signs"}`}</h2>
        <time>{formatTime(story.last)}</time>
      </div>
      <p>{top.explain}</p>
      <p><strong>{name}</strong>{story.root && fileName(story.root) !== name && <>, started through <strong>{fileName(story.root)}</strong></>}. <PublisherNote path={top.image} /></p>
      {!story.mine && story.level !== "minor" && <p className="advice">{adviceFor(story, running.length > 0)}</p>}
      <div className="card-buttons">
        {running.length > 0 && <button className="danger" onClick={() => onStop({ name, publisher: owner ? publisherText(owner.publisher).label : "unknown", processes: running, whole: false })}>Stop it</button>}
        {story.level !== "minor" && (story.mine
          ? <button onClick={() => onMark(story, false)}>Undo "This was me"</button>
          : canMark && <button onClick={() => onMark(story, true)}>This was me</button>)}
        {story.level === "serious" && !story.mine && <button onClick={() => openWindowsSecurity().catch((e) => onMessage(`Windows Security could not be opened: ${e}`))}>Open Windows Security</button>}
        <button aria-expanded={open} onClick={() => setOpen(!open)}>{open ? "Hide details" : "Show details"}</button>
      </div>
      {open && <div className="alert-details">
        <h3>What happened</h3>
        <ol>{story.signals.map((s) => <li key={s.id}>
          <strong>{s.title}</strong> <small>{formatTime(s.first)}{s.count > 1 && `, ${s.count} times`}, MITRE ATT&amp;CK {s.technique}</small>
          {s !== top && <p>{s.explain}</p>}
          <p className="path">{s.image}</p>
          <p className="path">{s.detail ?? "The command is hidden because it belongs to another account."}</p>
        </li>)}</ol>
        {top.guid && <Tree guid={top.guid} />}
      </div>}
    </li>
  );
}

function PublisherNote({ path }: { path: string }) {
  const [text, setText] = useState("");
  useEffect(() => {
    let stopped = false;
    getPublisher(path).then((p) => {
      if (stopped) return;
      setText(p.status === "verified" ? `Signed by ${p.name}.` : p.status === "unknown" ? "The file is gone or could not be read." : `${publisherText(p).label}.`);
    }).catch(() => {});
    return () => { stopped = true; };
  }, [path]);
  return <span className="muted">{text}</span>;
}

function Notifications() {
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const [error, setError] = useState("");
  useEffect(() => { getAutostart().then(setEnabled).catch((e) => setError(String(e))); }, []);
  const change = async (next: boolean) => {
    try { await setAutostart(next); setEnabled(await getAutostart()); setError(""); } catch (e) { setError(String(e)); }
  };
  return (
    <div className="setting">
      <h2>Notifications</h2>
      <p>You get a Windows notification for serious warnings while SafeOwl is open or in the system tray. Closing the window keeps it in the tray.</p>
      <label><input type="checkbox" checked={enabled ?? false} disabled={enabled === null} onChange={(e) => void change(e.target.checked)} /> Start SafeOwl in the tray when I sign in</label>
      {error && <p role="alert">This setting could not be changed: {error}</p>}
    </div>
  );
}
