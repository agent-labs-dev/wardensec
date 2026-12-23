import {
  builtInScope,
  freshGeneration,
  type HistoryRead,
  readCurrent,
} from "../rules/clauses/creation-history-record.js";

export interface CreatorHistoryStatus {
  readonly account: string;
  readonly state: "ready" | "loading" | "gap" | "unavailable";
  readonly readyThrough: number | null;
  readonly missingDays: readonly number[];
  readonly lag: number;
  readonly reason?: "failed" | "disagrees" | "stale";
}

export async function readCreatorHistoryStatus(
  get: HistoryRead,
  account: string,
  now: number,
  scopeSince: number | null,
): Promise<CreatorHistoryStatus> {
  const base = { account, readyThrough: null, missingDays: [], lag: 0 };
  try {
    const { pointer, generation: g } = await readCurrent(get, account);
    const coverage = g === null ? base : { ...base, readyThrough: g.end, lag: Math.max(0, now - g.end) };
    if ((pointer?.failures ?? 0) >= 3) return { ...coverage, state: "gap", reason: "failed" };
    if (g === null) return { ...base, state: "loading" };
    if (g.disagrees)
      return { ...coverage, state: "gap", reason: "disagrees", missingDays: Object.keys(g.days).map(Number) };
    if (!freshGeneration(g, now)) return { ...coverage, state: "gap", reason: "stale" };
    if (!builtInScope(g.started, scopeSince)) return { ...base, state: "loading" };
    return { ...coverage, state: "ready" };
  } catch {
    return { ...base, state: "unavailable" };
  }
}
