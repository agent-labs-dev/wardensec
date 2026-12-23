import type { ACT_STATE_WORDS } from "./act-state-words.js";

export type ActState = keyof Omit<typeof ACT_STATE_WORDS, "not_in_force">;

const STATE_KINDS: readonly string[] = [
  "undone_externally",
  "intent",
  "applied",
  "step_failed",
  "read_back_ok",
  "read_back_failed",
  "held_contested",
  "revert_held",
  "revert_intent",
  "revert_failed",
  "compensated",
  "moot",
  "reverted",
];

/** One ledger entry as the state reads it: its call's item, step and op, when it has a call. */
export interface StateEntry {
  readonly kind: string;
  readonly seq?: number;
  readonly item?: number;
  readonly step?: number;
  readonly op?: string;
  readonly outcome?: string;
  readonly mode?: string;
}

/** A verified forward effect remains part of the history after its undo. */
function effectReadBack<T extends StateEntry>(entries: readonly T[]): T | undefined {
  return entries.find((entry) => entry.kind === "read_back_ok");
}

/**
 * One item, its entries oldest first. A `step_failed` is a failure only when it closes an open forward intent on a
 * step not yet applied: a refused re-assertion on an applied step leaves the item in force to its box end.
 */
function itemState(entries: readonly StateEntry[]): ActState {
  const open = new Map<number, string | undefined>();
  const applied = new Set<number>();
  let failed = false;
  let effect: "applying" | "in_force" | "contested" = "applying";
  let retry = false;
  let undoPending = false;
  for (const e of entries) {
    const step = e.step ?? 0;
    if (e.kind === "read_back_ok") effect = "in_force";
    if (e.kind === "held_contested") effect = "contested";
    if (e.kind === "read_back_failed" && effect !== "applying")
      effect = e.outcome === "FenceMismatch" || effect === "contested" ? "contested" : "applying";
    if (e.kind === "revert_failed") return "failed_review";
    if (e.kind === "moot") return "ended";
    if (e.kind === "reverted" || e.kind === "undone_externally") return "undone";
    if (e.kind === "compensated") {
      if (e.outcome === "NoMutation")
        return entries.some((row) => row.kind === "intent") ? "failed_nothing" : "never_started";
      if (e.outcome === "KeeperUndoRequired") return "failed_review";
      if (e.outcome === "UndoVerified") return "ended";
    }
    if (e.kind === "revert_intent" || e.kind === "revert_held") undoPending = true;
    if (e.kind === "intent" && !applied.has(step)) {
      retry ||= open.has(step);
      open.set(step, e.op);
    } else if ((e.kind === "applied" || e.kind === "step_failed") && open.has(step) && open.get(step) === e.op) {
      open.delete(step);
      if (e.kind === "applied") {
        applied.add(step);
        if (e.outcome === "unknown") undoPending = true;
      } else failed = true;
    }
  }
  if (undoPending && effect !== "applying" && !failed) return "undoing";
  if ((undoPending && !failed) || (failed && (retry || applied.size > 0))) return "failed_undone";
  if (failed) return "failed_nothing";
  return effect;
}

/**
 * What an accepted action is now, item by item from its ledger entries: in force only once an item's effect was
 * read back after the write; failed only when every item failed. Undo and renew stay while any item is in force.
 */
export function actStateOf<T extends StateEntry>(
  entries: readonly T[],
): { state: ActState; firstReadBack: T | undefined } {
  const ordered = [...entries].sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0));
  return { state: currentState(ordered), firstReadBack: effectReadBack(ordered) };
}

function currentState(entries: readonly StateEntry[]): ActState {
  const items = new Map<number, StateEntry[]>();
  for (const e of entries) {
    if (!STATE_KINDS.includes(e.kind)) continue;
    const n = e.item ?? 0;
    items.set(n, [...(items.get(n) ?? []), e]);
  }
  const states = [...items.values()].map(itemState);
  const approved = entries.some((e) => e.kind === "revert_accepted");
  for (const s of [
    "contested",
    "in_force",
    "failed_review",
    "failed_undone",
    "undoing",
    "applying",
    "ended",
    "undone",
    "failed_nothing",
    "never_started",
  ] as const)
    if (states.includes(s))
      return approved && (s === "in_force" || s === "applying" || s === "contested") ? "undoing" : s;
  if (approved) return "undoing";
  return "applying";
}
