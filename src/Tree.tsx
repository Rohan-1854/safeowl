import { useEffect, useState } from "react";
import { buildTree, fileName, formatTime, getTree, type ProcessRecord, type TreeNode } from "./service";

export function Tree({ guid }: { guid: string }) {
  const [records, setRecords] = useState<ProcessRecord[] | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let stopped = false;
    getTree(guid).then((r) => { if (!stopped) setRecords(r); }).catch((e) => { if (!stopped) setError(String(e)); });
    return () => { stopped = true; };
  }, [guid]);
  if (error) return <p>The process tree could not be loaded: {error}</p>;
  if (!records) return <p className="muted">Loading…</p>;
  if (records.length === 0) return <p className="muted">No process tree was recorded for this.</p>;
  return <><h3>What started what</h3><Branch nodes={buildTree(records)} focus={guid} /></>;
}

function Branch({ nodes, focus }: { nodes: TreeNode[]; focus: string }) {
  return <ul className="tree">{nodes.map(({ record: p, children }) => (
    <li key={p.guid}>
      <span className={p.guid === focus ? "focus" : undefined} title={p.command ?? p.image}>{fileName(p.image)}</span>{" "}
      <small>ID {p.pid}, {p.time ? formatTime(p.time) : "started before recording"}{p.ended ? ", closed" : ""}</small>
      {children.length > 0 && <Branch nodes={children} focus={focus} />}
    </li>))}</ul>;
}
