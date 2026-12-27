import { invoke } from "@tauri-apps/api/core";

export type Publisher =
  | { status: "verified"; name: string }
  | { status: "package" | "unsigned" | "invalid" | "unknown" | "checking" };
export interface Process { pid: number; start_time: number; name: string; cpu: number; memory: number; protected: boolean }
export interface AppGroup {
  key: string; name: string; path: string | null; publisher: Publisher;
  cpu: number; memory: number; protected: boolean; processes: Process[];
}
export interface Snapshot { time: number; cpu: number; memory_used: number; memory_total: number; apps: AppGroup[] }
export interface Point { time: number; cpu: number; memory: number }
export interface AppUsage { name: string; cpu: number; memory: number }
export interface Action { time: number; app: string; outcome: string }
export type Outcome = "ended" | "alreadyClosed" | "protected" | "needsAdmin" | "failed";

export const getSnapshot = () => invoke<Snapshot>("get_snapshot");
export const getTotals = (hours: number) => invoke<Point[]>("get_totals", { hours });
export const getAppsAt = (time: number) => invoke<AppUsage[]>("get_apps_at", { time });
export const getActions = () => invoke<Action[]>("get_actions");
export const endProcesses = (list: Process[]) =>
  invoke<Outcome[]>("end_processes", { targets: list.map(({ pid, start_time }) => ({ pid, start_time })) });
