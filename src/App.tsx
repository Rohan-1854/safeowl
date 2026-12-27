import { useEffect, useState } from "react";
import { getSnapshot, type Snapshot } from "./api";
import { AppsView } from "./AppsView";
import { HistoryView } from "./HistoryView";
import { describeProblem, getWatch, seriousHeadline, sortStories, type Watch } from "./service";
import { ActivityView } from "./ActivityView";
import { WarningsView } from "./WarningsView";
import { describeLoad, formatMemory, formatPercent } from "./logic";

const VIEWS = { apps: "Apps", warnings: "Warnings", activity: "Activity", history: "History" };
type View = keyof typeof VIEWS;

export function App() {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [view, setView] = useState<View>("apps");
  const [watch, setWatch] = useState<Watch>({ status: null, stories: [], problem: null });
  const [refreshes, setRefreshes] = useState(0);

  useEffect(() => {
    let timer = 0;
    let stopped = false;
    const load = async () => {
      try {
        const next = await getSnapshot();
        if (stopped) return;
        if (next.time > 0) setSnapshot(next);
        setError(null);
      } catch (e) {
        if (!stopped) setError(String(e));
      }
      if (!stopped) timer = window.setTimeout(load, 2000);
    };
    void load();
    return () => { stopped = true; clearTimeout(timer); };
  }, []);

  useEffect(() => {
    let timer = 0;
    let stopped = false;
    const load = async () => {
      try {
        const next = await getWatch();
        if (!stopped) setWatch({ ...next, problem: next.problem ?? (next.status && describeProblem(next.status, Date.now() / 1000)) });
      } catch (e) {
        if (!stopped) setWatch({ status: null, stories: [], problem: String(e) });
      }
      if (!stopped) timer = window.setTimeout(load, 3000);
    };
    void load();
    return () => { stopped = true; clearTimeout(timer); };
  }, [refreshes]);

  if (!snapshot) return <main className="loading">{error ? `Could not read this PC: ${error}` : "Looking at what is running…"}</main>;
  const load = seriousHeadline(watch.stories, snapshot.time) ?? describeLoad(snapshot);
  const waiting = sortStories(watch.stories).active.length;
  const memory = (100 * snapshot.memory_used) / snapshot.memory_total;

  return (
    <main>
      <header className="overview">
        <div>
          <h1>{load.busy && <span className="warn-mark" aria-hidden="true">!</span>}{load.title}</h1>
          <p>{load.detail}</p>
        </div>
        <dl>
          <div><dt>Processor</dt><dd>{formatPercent(snapshot.cpu)}</dd><meter min={0} max={100} value={snapshot.cpu} aria-label="Processor" /></div>
          <div><dt>Memory</dt><dd>{formatPercent(memory)}</dd><meter min={0} max={100} value={memory} aria-label="Memory" />
            <small>{formatMemory(snapshot.memory_used)} of {formatMemory(snapshot.memory_total)}</small></div>
        </dl>
      </header>
      {error && <p className="notice" role="alert">Live updates stopped: {error}</p>}
      {watch.problem && <p className="notice" role="status">{watch.problem}</p>}
      <nav aria-label="Views">
        {(Object.keys(VIEWS) as View[]).map((v) => <button key={v} aria-current={view === v ? "page" : undefined} onClick={() => setView(v)}>
          {VIEWS[v]}{v === "warnings" && waiting > 0 && <span className="badge">{waiting}</span>}
        </button>)}
      </nav>
      {view === "apps" && <AppsView apps={snapshot.apps} />}
      {view === "warnings" && <WarningsView watch={watch} apps={snapshot.apps} refresh={() => setRefreshes((n) => n + 1)} />}
      {view === "activity" && <ActivityView watch={watch} />}
      {view === "history" && <HistoryView />}
      <footer>SafeOwl warns about some suspicious behaviour but does not block or remove malware. Keep Microsoft Defender on.</footer>
    </main>
  );
}
