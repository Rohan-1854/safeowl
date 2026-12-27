import type { AppGroup, Outcome, Point, Publisher, Snapshot } from "./api";

export const formatPercent = (value: number) => `${value >= 0.05 && value < 9.95 ? value.toFixed(1) : Math.round(value)}%`;

export function formatMemory(bytes: number): string {
  const mb = bytes / 1024 ** 2;
  return mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${Math.round(mb)} MB`;
}

/** Describes speed only. Version 0.1 has no threat detection, so it must not claim safety. */
export function describeLoad(s: Snapshot): { title: string; detail: string; busy: boolean } {
  const memory = (100 * s.memory_used) / Math.max(1, s.memory_total);
  const top = (by: (a: AppGroup) => number) => s.apps.reduce<AppGroup | null>((m, a) => (!m || by(a) > by(m) ? a : m), null)?.name;
  if (memory >= 90) return { busy: true, title: "Memory is almost full", detail: `${top((a) => a.memory)} is using the most. Closing it could speed things up.` };
  if (s.cpu >= 85) return { busy: true, title: "Your PC is working hard", detail: `${top((a) => a.cpu)} is using the most processor time.` };
  return { busy: false, title: "Your PC is running smoothly", detail: "Nothing is using an unusual amount of processor or memory." };
}

export function publisherText(p: Publisher): { label: string; help: string; tone: "ok" | "neutral" | "warn" } {
  switch (p.status) {
    case "verified": return { label: p.name, tone: "ok", help: "The file is signed by this publisher and has not been changed since." };
    case "package": return { label: "Windows app package", tone: "ok", help: "Installed as an app package, for example from the Microsoft Store." };
    case "unsigned": return { label: "No verified publisher", tone: "neutral", help: "Nobody signed this file. That is common for small or free apps and does not mean it is harmful. Check that you recognise it." };
    case "invalid": return { label: "Signature problem", tone: "warn", help: "The file has a signature that Windows could not confirm. It may be damaged, changed or signed with an untrusted certificate." };
    case "checking": return { label: "Checking…", tone: "neutral", help: "Reading the file's signature." };
    default: return { label: "Not readable", tone: "neutral", help: "Windows did not allow this app to read the file. This is normal for system processes." };
  }
}

export type Sort = "memory" | "cpu" | "name";
export function selectApps(apps: AppGroup[], search: string, unverifiedOnly: boolean, sort: Sort): AppGroup[] {
  const words = search.trim().toLowerCase();
  return apps
    .filter((a) => !unverifiedOnly || a.publisher.status === "unsigned" || a.publisher.status === "invalid")
    .filter((a) => !words || a.name.toLowerCase().includes(words) || a.key.includes(words)
      || a.processes.some((p) => p.name.toLowerCase().includes(words) || String(p.pid) === words))
    .sort((a, b) => (sort === "name" ? a.name.localeCompare(b.name) : b[sort] - a[sort]) || a.key.localeCompare(b.key));
}

export function describeOutcomes(name: string, outcomes: Outcome[]): string {
  const count = (o: Outcome) => outcomes.filter((x) => x === o).length;
  const parts: string[] = [];
  if (count("needsAdmin")) parts.push(`${count("needsAdmin")} need administrator rights`);
  if (count("protected")) parts.push(`${count("protected")} are protected`);
  if (count("failed")) parts.push(`${count("failed")} could not be ended`);
  return parts.length ? `${name} is still partly running: ${parts.join(", ")}.` : `${name} was closed.`;
}

/** Splits where nothing was recorded, so the chart never draws data it does not have. */
export function splitGaps(points: Point[], bucket: number): Point[][] {
  const runs: Point[][] = [];
  points.forEach((p, i) => {
    if (i === 0 || p.time - points[i - 1].time > bucket * 2.5) runs.push([]);
    runs[runs.length - 1].push(p);
  });
  return runs;
}

export const bucketFor = (hours: number) => Math.max(60, (hours * 3600) / 240);
