import { describe, expect, it } from "vitest";
import type { AppGroup, Snapshot } from "./api";
import { describeLoad, describeOutcomes, formatMemory, formatPercent, publisherText, selectApps, splitGaps } from "./logic";

const app = (name: string, cpu: number, memory: number, status: "unsigned" | "package" = "package"): AppGroup => ({
  key: `c:\\${name.toLowerCase()}.exe`, name, path: null, publisher: { status }, cpu, memory, protected: false,
  processes: [{ pid: memory, start_time: 1, name: `${name}.exe`, cpu, memory, protected: false }],
});
const apps = [app("Beta", 5, 10), app("Alpha", 1, 30, "unsigned")];
const snapshot = (cpu: number, used: number): Snapshot => ({ time: 1, cpu, memory_used: used, memory_total: 100, apps });

describe("logic", () => {
  it("formats numbers", () => {
    expect([formatPercent(0), formatPercent(0.04), formatPercent(0.44), formatPercent(42.4)]).toEqual(["0%", "0%", "0.4%", "42%"]);
    expect([formatMemory(5 * 1024 ** 2), formatMemory(1536 * 1024 ** 2)]).toEqual(["5 MB", "1.5 GB"]);
  });
  it("names the app responsible for load and never claims safety", () => {
    expect(describeLoad(snapshot(10, 95)).detail).toContain("Alpha");
    expect(describeLoad(snapshot(90, 50)).detail).toContain("Beta");
    const calm = describeLoad(snapshot(10, 50));
    expect(calm.busy).toBe(false);
    expect(calm.title + calm.detail).not.toMatch(/safe|secure|protected/i);
  });
  it("does not call unsigned apps harmful", () => {
    expect(publisherText({ status: "unsigned" }).tone).toBe("neutral");
    expect(publisherText({ status: "invalid" }).tone).toBe("warn");
  });
  it("searches, filters and sorts", () => {
    const names = (...a: Parameters<typeof selectApps>) => selectApps(...a).map((x) => x.name);
    expect(names(apps, "", false, "cpu")).toEqual(["Beta", "Alpha"]);
    expect(names(apps, "", false, "name")).toEqual(["Alpha", "Beta"]);
    expect(names(apps, " BETA.exe ", false, "cpu")).toEqual(["Beta"]);
    expect(names(apps, "30", false, "cpu")).toEqual(["Alpha"]);
    expect(names(apps, "", true, "cpu")).toEqual(["Alpha"]);
  });
  it("reports partial failures honestly", () => {
    expect(describeOutcomes("X", ["ended", "alreadyClosed"])).toBe("X was closed.");
    expect(describeOutcomes("X", ["ended", "needsAdmin"])).toContain("1 need administrator");
  });
  it("breaks the line where recording stopped", () => {
    const p = (time: number) => ({ time, cpu: 1, memory: 1 });
    expect(splitGaps([p(0), p(60), p(600)], 60).map((r) => r.length)).toEqual([2, 1]);
    expect(splitGaps([], 60)).toEqual([]);
  });
});
