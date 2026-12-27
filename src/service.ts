import { invoke } from "@tauri-apps/api/core";
import type { AppGroup, Process, Publisher } from "./api";

export interface Status { version: string; rules: number; events: number; last_event: number | null; unreadable: number; problem: string | null }
export interface Signal {
  id: number; rule: string; key: string | null; pid: number | null; started: number | null; ended: boolean; first: number; last: number; count: number; level: string; title: string; explain: string;
  technique: string; guid: string | null; image: string; detail: string | null;
}
export interface ProcessRecord {
  guid: string; parent: string | null; time: number; pid: number; image: string; command: string | null; user: string; ended: number | null;
}
type Reply =
  | { kind: "processes"; data: ProcessRecord[] } | { kind: "error"; data: string };

async function ask<T>(kind: Reply["kind"], request: object): Promise<T> {
  const reply = await invoke<Reply>("ask_service", { request });
  if (reply.kind !== kind) throw reply.kind === "error" ? reply.data : "Unexpected answer from the background service.";
  return reply.data as T;
}

export interface Story {
  id: string; first: number; last: number; score: number; level: "serious" | "check" | "minor"; root: string | null; signals: Signal[]; mine: boolean;
}
export interface Watch { status: Status | null; problem: string | null; stories: Story[] }

export const getWatch = () => invoke<Watch>("get_watch");
export const markMine = (id: string, mine: boolean) => invoke<void>("mark_mine", { id, mine });
export const getPublisher = (path: string) => invoke<Publisher>("get_publisher", { path });
export const openWindowsSecurity = () => invoke<void>("open_windows_security");
export const setUpWarnings = () => invoke<string>("set_up_warnings");
export const getAutostart = () => invoke<boolean>("get_autostart");
export const setAutostart = (enabled: boolean) => invoke<void>("set_autostart", { enabled });
export const getRecent = () => ask<ProcessRecord[]>("processes", { ask: "recent" });
export const getTree = (guid: string) => ask<ProcessRecord[]>("processes", { ask: "tree", guid });

export const fileName = (path: string) => path.slice(path.lastIndexOf("\\") + 1);
export const formatTime = (time: number) => new Date(time * 1000).toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" });

export interface TreeNode { record: ProcessRecord; children: TreeNode[] }

/** Nests a flat list. Every record appears once, even if the links are odd. */
export function buildTree(records: ProcessRecord[]): TreeNode[] {
  const nodes = new Map(records.map((record) => [record.guid, { record, children: [] as TreeNode[] }]));
  const roots: TreeNode[] = [];
  for (const node of nodes.values()) {
    const parent = node.record.parent ? nodes.get(node.record.parent) : undefined;
    let above = parent;
    let loops = false;
    for (let i = 0; above && i <= nodes.size; i++) {
      if (above === node) { loops = true; break; }
      above = above.record.parent ? nodes.get(above.record.parent) : undefined;
    }
    (parent && !loops ? parent.children : roots).push(node);
  }
  for (const node of nodes.values()) node.children.sort((a, b) => a.record.time - b.record.time);
  return roots;
}

/** What to tell the user about protection. `null` means it is working. */
export function describeProblem(status: Status, now: number): string | null {
  if (status.problem) return `Watching has paused. ${status.problem}`;
  if (status.last_event === null) return "Watching has started, but no activity has been seen yet.";
  const minutes = Math.floor((now - status.last_event) / 60);
  if (status.unreadable) return `${status.unreadable} events could not be read, so they were not checked.`;
  return minutes >= 15 ? `No new activity has been seen for ${minutes} minutes. Sysmon may be turned off.` : null;
}

/** A recent serious warning must outrank "running smoothly" in the headline. */
export function seriousHeadline(stories: Story[], now: number): { title: string; detail: string; busy: boolean } | null {
  const serious = stories.filter((s) => s.level === "serious" && !s.mine && now - s.last < 24 * 3600);
  if (serious.length === 0) return null;
  return {
    busy: true,
    title: serious.length === 1 ? "1 serious warning to check" : `${serious.length} serious warnings to check`,
    detail: `Latest: ${topSignal(serious[0]).title}. Open Warnings to see what happened.`,
  };
}

const RANK = ["low", "medium", "high", "critical"];
/** The strongest signal, or the newest of equally strong ones. */
export const topSignal = (story: Story) => story.signals.reduce((best, s) => (RANK.indexOf(s.level) >= RANK.indexOf(best.level) ? s : best));

export function sortStories(stories: Story[]) {
  const important = stories.filter((s) => s.level !== "minor");
  const active = important.filter((s) => !s.mine).sort((a, b) => Number(b.level === "serious") - Number(a.level === "serious") || b.last - a.last);
  return { active, mine: important.filter((s) => s.mine), minor: stories.filter((s) => s.level === "minor") };
}

/** Programs from this story that are still open. The start time must agree, because Windows reuses process IDs. */
export function runningProcesses(story: Story, apps: AppGroup[]): Process[] {
  const live = apps.flatMap((a) => a.processes.map((process) => ({ process, path: a.path?.toLowerCase() })));
  const found = story.signals.filter((s) => s.level !== "low" && !s.ended && s.pid !== null && s.started !== null).flatMap((s) =>
    live.filter(({ process: p, path }) => p.pid === s.pid && path === s.image.toLowerCase() && Math.abs(p.start_time - s.started!) <= 2 && !p.protected).map((l) => l.process));
  return [...new Set(found)];
}

export function adviceFor(story: Story, running: boolean): string {
  if (story.level === "check") return "If you recognise this, choose \"This was me\". If not, keep an eye on it.";
  return `If you did not do this, ${running ? "choose \"Stop it\", then " : ""}run a full scan in Windows Security. If you know what it was, choose "This was me".`;
}
