// Never silent: every signed plan ends in exactly one terminal notice, sent at once (not in the hourly digest), in the
// same words on the console's plan page.
//
// - **The state** is the plan's, both tranches: `complete`, `partial` (each unfinished step with its reason and the
//   offered alternative), `failed`, or `expired_unexecuted` (signed, but the verifier did not start it before it
//   expired, with why). `target_gone` counts only when no paired step failed (execute.ts `containedSteps`). A plan that
//   expired with steps never started (a held tranche never confirmed) ends with those steps `expired`.
// - **The words** are closed: per-step words from plan-words.ts `stepOutcomeWords`, the action's name, counts, the
//   case's code reference and the plan's first twelve hex digits. No target name, account or actor reaches them, since
//   the notice is mail; the plan page shows the same lines.
// - **Exactly once.** The notice is a write-once record (`defend/notices/plan-terminal/<plan_hash>.json`, If-None-Match)
//   that the console's plan page reads; whoever writes it first publishes it, and `.sent` beside it records the
//   delivery. A record without `.sent` (a crash between the two) is published again by a later sweep: the one repeat is
//   chosen over silence.
// - **The remainder.** When the case grew after the signature, the notice says so and offers the current plan:
//   "Contained 7 of 7 signed steps. The case grew by 2 actors after you signed; one touch contains them."

import { canon, parseCanonical } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { actionWords, churnWords, stepOutcomeWords, unconfirmedCount } from "../../defend/plan-words.js";
import { HEARTBEAT_STALE_S } from "../heartbeat.js";
import type { DefendEntry } from "../ledger.js";
import { PLAN_STATES, type PlanState, type PlanStepOutcome } from "../parse.js";
import { openTranches, trancheState } from "./execute.js";
import { containedSteps, outcomesOf, stepEnds } from "./outcomes.js";
import type { ResponsePlan } from "./records.js";

/** Why a signed plan was never started. */
export const EXPIRED_WHY = Object.freeze(["verifier_not_running", "not_started_in_time"] as const);
export type ExpiredWhy = (typeof EXPIRED_WHY)[number];

export interface TerminalNotice {
  readonly v: 1;
  readonly kind: "defend.plan_terminal";
  readonly plan_hash: string;
  readonly plan_id: string;
  readonly case_id: string;
  readonly state: PlanState;
  readonly contained: number;
  readonly steps: number;
  readonly subject: string;
  readonly lines: readonly string[];
}

export interface TerminalInput {
  readonly plan: ResponsePlan;
  readonly plan_hash: string;
  /** The ledger's entries, oldest first. */
  readonly entries: readonly DefendEntry[];
  /** Whether a signature over the plan is recorded. A plan nobody signed has no terminal notice. */
  readonly signed: boolean;
  readonly now: number;
  /** The heartbeat's age at the plan's expiry (heartbeat.ts), seconds; null when unread. */
  readonly heartbeat_age_s?: number | null;
  /** Actors of the case's newest version that no step served (rebuild.ts `grownActors`). */
  readonly grew_by?: number;
}

const ref = (case_id: string): string => `k-${case_id.slice(0, 8)}`;
const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

const STATE_SUBJECT: Readonly<Record<PlanState, string>> = Object.freeze({
  complete: "contained",
  partial: "partly contained",
  failed: "not contained",
  expired_unexecuted: "signed but not started",
});

const EXPIRED_WORDS: Readonly<Record<ExpiredWhy, string>> = Object.freeze({
  verifier_not_running: "Defend had not checked in, so it could not start the plan before it expired",
  not_started_in_time: "Defend did not start the plan before it expired",
});

/** Whether the plan has reached its end: every step final, or expired with no tranche still open. */
function atRest(x: TerminalInput, ends: ReadonlyMap<number, { outcome: PlanStepOutcome }>): boolean {
  const final = x.plan.steps.every((s) => {
    const o = ends.get(s.n)?.outcome;
    return o !== undefined && o !== "held_cap";
  });
  if (final) return true;
  const open = openTranches(x.entries).some((t) => t.plan_hash === x.plan_hash);
  return !open && x.now >= Date.parse(x.plan.expires_at);
}

/** The plan's one terminal notice, or null while it is not at rest (or nobody signed it). */
export function terminalNotice(x: TerminalInput): TerminalNotice | null {
  if (!x.signed || x.plan.drill) return null;
  const accepted = x.entries.some((e) => e.kind === "plan_accepted" && e.act_hash === x.plan_hash);
  const head = `Plan ${x.plan_hash.slice(0, 12)} for case ${ref(x.plan.case_id)}`;
  const m = x.plan.steps.length;
  if (!accepted) {
    if (x.now < Date.parse(x.plan.expires_at)) return null;
    const why: ExpiredWhy =
      x.heartbeat_age_s === undefined || x.heartbeat_age_s === null || x.heartbeat_age_s > HEARTBEAT_STALE_S
        ? "verifier_not_running"
        : "not_started_in_time";
    return freeze(x, "expired_unexecuted", 0, m, head, [
      `${head} was signed but not started: ${EXPIRED_WORDS[why]}. Nothing was done.`,
      "Open the case's current plan in the console and sign it.",
    ]);
  }
  const ends = stepEnds(x.entries, x.plan_hash);
  if (!atRest(x, ends)) return null;
  const last = outcomesOf(ends);
  for (const s of x.plan.steps) {
    const o = last.get(s.n);
    if (o === undefined || o === "held_cap") {
      last.set(s.n, "expired");
    }
  }
  const contained = containedSteps(x.plan, last);
  const started = x.entries.some((e) => e.kind === "plan_cursor" && e.act_hash === x.plan_hash) ? 1 : 0;
  const state = trancheState(
    x.plan.steps.map((s) => last.get(s.n) as PlanStepOutcome),
    started,
    contained.size,
  );
  const lines: string[] = [];
  if (state === "complete") lines.push(`${head}: contained ${contained.size} of ${m} signed steps.`);
  else if (state === "failed") lines.push(`${head}: not contained. No signed step was confirmed in place (0 of ${m}).`);
  else if (state === "expired_unexecuted") lines.push(`${head} expired before any step started. Nothing was done.`);
  else lines.push(`${head}: partly contained, ${contained.size} of ${m} signed steps. Steps without confirmation:`);
  lines.push(...unconfirmedCount([...ends.values()]));
  // A step done over attacker churn says so, whether or not it is in place.
  for (const s of x.plan.steps) {
    const churn = ends.get(s.n)?.churn ?? [];
    if (churn.length > 0) lines.push(`(${s.n}) ${actionWords(s.act).name}: ${churnWords(churn, contained.has(s.n))}`);
  }
  for (const s of x.plan.steps) {
    if (contained.has(s.n)) continue;
    const end = last.get(s.n) === "expired" ? { outcome: "expired" as const } : ends.get(s.n);
    if (!end) continue;
    const words = stepOutcomeWords({ ...end, target: s.target });
    // A target_gone not counted (its pair failed) says so beside the words.
    const pair = end.outcome === "target_gone" ? " It does not count: a step for the same actor did not hold." : "";
    lines.push(`(${s.n}) ${actionWords(s.act).name}: ${words}${pair}`);
  }
  const grew = x.grew_by ?? 0;
  if (grew > 0) {
    lines.push(
      `The case grew by ${plural(grew, "actor", "actors")} after you signed; one touch contains them. Open the case's current plan in the console.`,
    );
  } else if (state !== "complete") {
    lines.push("Open the case's current plan in the console for what to do next.");
  }
  return freeze(x, state, contained.size, m, head, lines);
}

function freeze(
  x: TerminalInput,
  state: PlanState,
  contained: number,
  steps: number,
  head: string,
  lines: string[],
): TerminalNotice {
  return Object.freeze({
    v: 1,
    kind: "defend.plan_terminal",
    plan_hash: x.plan_hash,
    plan_id: x.plan.plan_id,
    case_id: x.plan.case_id,
    state,
    contained,
    steps,
    subject: `Warden: ${head}, ${STATE_SUBJECT[state]}`,
    lines: Object.freeze(lines),
  });
}

/** The notice record's key, relative to the install's root; `.sent` beside it records the delivery. */
export function terminalNoticeKey(plan_hash: string): string {
  if (!/^[0-9a-f]{64}$/.test(plan_hash)) throw new RangeError("not a plan hash");
  return `defend/notices/plan-terminal/${plan_hash}.json`;
}

export function terminalNoticeBytes(n: TerminalNotice): Buffer {
  return Buffer.from(canon(n as unknown as Json), "utf8");
}

/** Reads a stored notice strictly (the console's plan page shows its lines); null for anything off its shape. */
export function readTerminalNotice(body: Uint8Array | null, plan_hash: string): TerminalNotice | null {
  if (body === null || body.byteLength > 64 * 1024) return null;
  const p = parseCanonical(Buffer.from(body).toString("utf8"));
  if (!p.ok) return null;
  const o = p.value as Record<string, unknown> | null;
  if (o === null || typeof o !== "object" || Array.isArray(o)) return null;
  const keys = ["case_id", "contained", "kind", "lines", "plan_hash", "plan_id", "state", "steps", "subject", "v"];
  if (Object.keys(o).sort().join(",") !== keys.join(",")) return null;
  if (o.v !== 1 || o.kind !== "defend.plan_terminal" || o.plan_hash !== plan_hash) return null;
  if (!(PLAN_STATES as readonly unknown[]).includes(o.state)) return null;
  if (!Array.isArray(o.lines) || o.lines.length > 80 || !o.lines.every((l) => typeof l === "string" && l.length <= 600))
    return null;
  if (typeof o.subject !== "string" || o.subject.length > 200) return null;
  return o as unknown as TerminalNotice;
}

/** The delivery's ports: a write-once put, a read, and the at-once publish (the pager topic's mail). */
export interface TerminalPorts {
  /** Writes the bytes only when nothing is at the key: true when written, false when something already was. */
  putOnce(rel: string, body: Buffer): Promise<boolean>;
  get(rel: string): Promise<Uint8Array | null>;
  publish(n: TerminalNotice): Promise<void>;
}

export type Delivery = "sent" | "already" | "failed";

/**
 * Delivers a plan's terminal notice at most once per record: the record is claimed write-once, published, then marked
 * sent. A claimed record without the mark is published again (a crash between the two). Never throws.
 */
export async function deliverTerminal(ports: TerminalPorts, n: TerminalNotice): Promise<Delivery> {
  const key = terminalNoticeKey(n.plan_hash);
  const sentKey = `${key}.sent`;
  try {
    let notice = n;
    if (!(await ports.putOnce(key, terminalNoticeBytes(n)))) {
      if ((await ports.get(sentKey)) !== null) return "already";
      // Claimed earlier and not marked sent: publish the record as stored, so the mail is the page's words.
      const stored = readTerminalNotice(await ports.get(key), n.plan_hash);
      if (stored === null) return "failed";
      notice = stored;
    }
    await ports.publish(notice);
    await ports.putOnce(sentKey, Buffer.from("{}", "utf8"));
    return "sent";
  } catch {
    return "failed";
  }
}
