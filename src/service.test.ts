import { describe, expect, it } from "vitest";
import { buildTree, describeProblem, fileName, runningProcesses, seriousHeadline, sortStories, type Signal, type Story, type ProcessRecord, type Status, type TreeNode } from "./service";

const record = (guid: string, parent: string | null, time = 1): ProcessRecord => ({ guid, parent, time, pid: 1, image: `C:\\x\\${guid}.exe`, command: null, user: "", ended: null });
const outline = (nodes: TreeNode[]): string => nodes.map((n) => n.record.guid + (n.children.length ? `(${outline(n.children)})` : "")).join(" ");
const status = (change: Partial<Status>): Status => ({ version: "1", rules: 1, events: 1, last_event: 1000, unreadable: 0, problem: null, ...change });

describe("service helpers", () => {
  it("nests processes under the one that started them", () => {
    expect(outline(buildTree([record("b", "a", 2), record("a", "gone"), record("d", "b", 4), record("c", "b", 3)]))).toBe("a(b(c d))");
  });
  it("shows every process once even when links loop", () => {
    const text = outline(buildTree([record("a", "b"), record("b", "a"), record("c", "a"), record("s", "s")]));
    for (const name of ["a", "b", "c", "s"]) expect(text.split(name).length).toBe(2);
  });
  it("reports when watching is not working", () => {
    expect(describeProblem(status({}), 1060)).toBeNull();
    expect(describeProblem(status({}), 1000 + 20 * 60)).toContain("20 minutes");
    expect(describeProblem(status({ problem: "Log missing." }), 1000)).toContain("Log missing.");
    expect(describeProblem(status({ last_event: null }), 1000)).toContain("no activity");
  });
  const signal = (change: Partial<Signal>) => ({ level: "high", title: "T", image: "C:\\a.exe", pid: 5, started: 100, ended: false, ...change }) as Signal;
  const story = (change: Partial<Story>): Story => ({ id: "s", first: 1000, last: 1000, score: 60, level: "serious", root: null, mine: false, signals: [signal({})], ...change });
  it("puts recent serious warnings in the headline unless they are yours", () => {
    expect(seriousHeadline([story({ level: "check" }), story({ mine: true })], 1000)).toBeNull();
    expect(seriousHeadline([story({})], 1000 + 25 * 3600)).toBeNull();
    expect(seriousHeadline([story({ signals: [signal({ level: "low", title: "Weak" }), signal({})] })], 1001)?.detail).toContain("Latest: T.");
  });
  it("sorts warnings and always keeps marked ones visible", () => {
    const sorted = sortStories([story({ id: "check", level: "check", last: 9000 }), story({ id: "serious" }), story({ id: "mine", mine: true }), story({ id: "minor", level: "minor" })]);
    expect([sorted.active, sorted.mine, sorted.minor].map((l) => l.map((s) => s.id))).toEqual([["serious", "check"], ["mine"], ["minor"]]);
  });
  it("offers to stop only the exact program that is still running", () => {
    const apps = (change: object) => [{ path: "C:\\A.exe", processes: [{ pid: 5, start_time: 101, protected: false, ...change }] }] as never;
    expect(runningProcesses(story({}), apps({}))).toHaveLength(1);
    for (const change of [{ start_time: 200 }, { pid: 6 }, { protected: true }]) expect(runningProcesses(story({}), apps(change))).toHaveLength(0);
    expect(runningProcesses(story({ signals: [signal({ image: "C:\\b.exe" })] }), apps({}))).toHaveLength(0);
    expect(runningProcesses(story({ signals: [signal({ ended: true })] }), apps({}))).toHaveLength(0);
  });
  it("reads file names", () => { expect(fileName("C:\\a\\b.exe")).toBe("b.exe"); expect(fileName("System")).toBe("System"); });
});
