// The sweep's step map: the first three steps and the effect gate (gaps; at the end of this file), and the Defend act
// mail (gaps). The verifier tells the keepers what Defend did through its own pager topic, with the console off the
// path. This module is the part of the step map that publishes those mails; the steps themselves (recover, reverts,
// hold_check, act_requests) write the ledger entries.
//
// - **Which events.** One mail per ledger entry of these kinds: `accepted`, `pending_quorum` (SIGN), `drill_passed`,
//   `reasserted` and `held_contested`, `revert_held`, `expiring` as ENDING, and `plan_done` as `acted` (one mail
//   per tranche at rest, with its counts and the outcome of each step not contained). A `held_contested` or
//   `revert_held` whose outcome is in ACT_ALERT_WORDS is worded by it and names the action alone. A plan or a standing
//   firing has no request body: what happens to its hold is worded by its hash, once the ledger holds what started it.
//   HOLD stays the hold step's (hold.ts publishes it before the held record exists) and CONFIRM the confirm step's.
//   Standing notices follow the firing and its recorded result.
// - **Words.** echo.ts `pagerMail`: fixed words, code references (act12, the plan's first twelve hex digits, the seal)
//   and counts. No target, account or actor reaches an event mail, because those names are attacker-written;
//   ENDING, like HOLD and CONFIRM, names the target an approver signed, through the strict reader's patterns.
// - **Once per event.** A cursor (the last ledger seq handled) moves past an entry only after its mail was published or
//   passed as unwordable. A crash between the publish and the cursor write repeats that one mail on the next sweep: one
//   repeat is chosen over silence, as the plan terminal notice does. With no cursor yet (a fresh install, or
//   the first sweep after an upgrade), start at the first standing notice owed, or the head if there is none.
// - **Failure changes nothing.** A publish that fails is logged (`defend.mail.failed`, the kind and seq only) and the
//   cursor stays, so the next sweep tries the same event again; no ledger entry, act, hold or step outcome is written
//   or changed by this module, and it never changes the outcome of the step it runs after. An entry that cannot be
//   worded (no body, a shape pagerMail refuses) is logged `defend.mail.unworded` and never blocks the mails behind it:
//   one that needs a person pages with fixed words instead, and any other is passed.
// - **Bounded.** At most MAILS_PER_SWEEP mails per call, and none once the sweep is within STEP_RESERVE_MS of its
//   timeout; the rest wait for the next sweep.

import { createHash } from "node:crypto";
import { canon, parseCanonical } from "../authority/kernel/canon.js";
import type { Now } from "../authority/kernel/clock.js";
import { defendConfig } from "../authority/kernel/defend-on.js";
import { type FoldInput, type FoldState, fold } from "../authority/kernel/fold.js";
import type { DefendConfig } from "../authority/kernel/kinds/defend.js";
import { readAuthority } from "../authority/kernel/read.js";
import { seqOfKey } from "../authority/kernel/record.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { CounterMark } from "../authority/kernel/webauthn.js";
import { ACT_ALERT_WORDS } from "../defend/words.js";
import type { ObsLine } from "../obs/line.js";
import type { DefendEntryKind, StepOp } from "./actions/table.js";
import { type AuthorityAnchor, type DefendAuthority, defendAuthority } from "./authority.js";
import AWS_RANGES from "./data/aws-ranges.json" with { type: "json" };
import SHARED_EGRESS from "./data/shared-egress.json" with { type: "json" };
import * as echo from "./echo.js";
import { followEvidence } from "./follow/step.js";
import type { VerifierEnv } from "./inputs.js";
import { type DefendEntry, EMPTY_STATE, type LedgerState, loadLedger } from "./ledger.js";
import type { PlanStepOutcome } from "./parse.js";
import type { CorePorts } from "./ports.js";
import { firingResults } from "./standing/firing-notice.js";
import { type DefendStore, ledgerKey } from "./store.js";
import * as sweep from "./sweep.js";

type Obj = { readonly [key: string]: Json };

/** The ledger entry kinds that page, and the mail kind each publishes. */
export const MAIL_OF_ENTRY: Readonly<Partial<Record<DefendEntryKind, echo.ActMailKind>>> = Object.freeze({
  accepted: "accepted",
  renewed: "bridge_renewal",
  pending_quorum: "pending_quorum",
  drill_passed: "drill_passed",
  reasserted: "reasserted",
  held_contested: "held_contested",
  policy_tampered: "policy_tampered",
  revert_held: "revert_held",
  revert_failed: "revert_failed",
  plan_done: "acted",
  keeper_task: "keeper_task",
  follow_fired: "followed",
  expiring: "ending",
  held_firing: "standing_notice",
  standing_fired: "standing_notice",
  read_back_ok: "standing_notice",
  read_back_failed: "standing_notice",
  step_failed: "standing_notice",
  compensated: "standing_notice",
});

/** The entries that ask for a person: one that cannot be worded still pages, with fixed words. */
const NEEDS_PERSON: ReadonlySet<DefendEntryKind> = new Set([
  "revert_failed",
  "policy_tampered",
  "held_contested",
  "revert_held",
  "keeper_task",
  "step_failed",
  "read_back_failed",
  "compensated",
  "held_firing",
] as const);

/** A follow firing's mail outcome; null for a record that pages nobody (a confirmation, a paused match). */
function followedOutcome(f: Obj): "contained" | "held" | "cap" | "contradicted" | null {
  if (f.outcome === "follow_contradicted") return "contradicted";
  if (f.outcome === "follow_cap") return f.page === true ? "cap" : null;
  // A firing whose derived record the ledger refused stands recorded as held, and pages.
  if (f.outcome === "follow_held") return f.page === true ? "held" : null;
  if (f.outcome !== "followed" || !Array.isArray(f.items)) return null;
  if (f.items.length > 0) return "contained";
  return typeof f.held === "number" && f.held > 0 ? "held" : null;
}

/** Whether an entry of a paging kind pages nobody: it is passed over, never counted as unworded. */
export function mailSilent(entry: DefendEntry): boolean {
  if (entry.kind === "renewed") return entry.bridge !== true;
  const f = obj(entry.follow);
  return entry.kind === "follow_fired" && (f === null || followedOutcome(f) === null);
}

/** Whether a paging entry asks for a person. A follow firing does, unless it contained its targets. */
function needsPerson(entry: DefendEntry): boolean {
  if (entry.kind === "follow_fired") return followedOutcome(obj(entry.follow) ?? {}) !== "contained";
  return NEEDS_PERSON.has(entry.kind);
}

/** The steps that write those entries; the mail runs after each, so a mail goes out in the sweep that made it. */
export const MAIL_AFTER: readonly sweep.StepId[] = Object.freeze([
  "recover",
  "reverts",
  "hold_check",
  "act_requests",
  "standing_orders",
]);

export const MAILS_PER_SWEEP = 10;

/** An act as the step map knows it: its canonical body and the keepers who signed it, with their key class. */
export interface ActForMail {
  readonly body_c14n: string;
  readonly signers: readonly echo.Signer[];
}

/** The last ledger seq whose mail was handled. Null when none was ever written. */
export interface MailCursor {
  deliver(seq: number, send: () => Promise<"ok" | "failed">): Promise<"ok" | "failed" | "busy">;
  read(): Promise<number | null>;
  write(seq: number): Promise<void>;
}

export interface ActMailPorts {
  /** The ledger's entries, oldest first. */
  readonly entries: () => Promise<readonly DefendEntry[]>;
  readonly cursor: MailCursor;
  /** The stored act request behind an act hash (SIGN and drill entries carry no body). */
  readonly act: (act_hash: string) => Promise<ActForMail | null>;
  readonly topic: echo.PagerTopic;
  readonly mail: echo.MailContext;
  readonly log: ObsLine;
}

export interface ActMailReport {
  readonly sent: number;
  readonly failed: number;
  readonly unworded: number;
}

const COMPLETE_OUTCOMES: ReadonlySet<PlanStepOutcome> = new Set(["applied", "already", "target_gone"]);

function obj(v: Json | undefined): Obj | null {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Obj) : null;
}

/** The plan tranche's `acted` input from the ledger: its accepted steps, their last outcomes, and the done counts. */
function actedInput(entry: DefendEntry, entries: readonly DefendEntry[]): echo.MailInput | null {
  const done = obj(entry.done);
  const plan_hash = entry.act_hash;
  if (done === null || typeof plan_hash !== "string") return null;
  let accepted: Obj | null = null;
  const last = new Map<number, Obj>();
  for (const e of entries) {
    if (e.seq >= entry.seq) break;
    if (e.act_hash !== plan_hash) continue;
    const plan = obj(e.plan);
    if (e.kind === "plan_accepted" && plan?.tranche === done.tranche) accepted = plan;
    const step = obj(e.step);
    if (e.kind === "plan_step_outcome" && step !== null && typeof step.n === "number") last.set(step.n, step);
  }
  if (accepted === null || !Array.isArray(accepted.steps)) return null;
  const ends: echo.PlanStepEnd[] = [];
  for (const n of accepted.steps as readonly Json[]) {
    const step = typeof n === "number" ? last.get(n) : undefined;
    if (step === undefined || COMPLETE_OUTCOMES.has(step.outcome as PlanStepOutcome)) continue;
    ends.push({
      n: n as number,
      outcome: step.outcome as PlanStepOutcome,
      ...(typeof step.why === "string" ? { why: step.why as echo.PlanStepEnd["why"] } : {}),
      ...(typeof step.code === "string" ? { code: step.code } : {}),
    });
  }
  return {
    kind: "acted",
    plan_hash,
    plan_id: accepted.plan_id as string,
    tranche: done.tranche as "now" | "held",
    state: done.state as Extract<echo.MailInput, { kind: "acted" }>["state"],
    contained: done.contained as number,
    steps: done.steps as number,
    drill: entry.drill === true,
    ends,
  };
}

/** The canonical body of the act an entry names: its own on `accepted`, else the stored request, else the act's `accepted` entry. */
function bodyOf(entry: DefendEntry, entries: readonly DefendEntry[], act: ActForMail | null): string | null {
  const own = obj(obj(entry.request)?.body);
  if (own !== null) return canon(own);
  if (act !== null) return act.body_c14n;
  for (const e of entries) {
    if (e.kind !== "accepted" || e.act_hash !== entry.act_hash) continue;
    const body = obj(obj(e.request)?.body);
    if (body !== null) return canon(body);
  }
  return null;
}

/** Whether an entry is the first to end an item of a signed act that made no call and that nobody undid. */
function neverStarted(entry: DefendEntry, entries: readonly DefendEntry[]): boolean {
  if (entry.kind !== "compensated") return false;
  const mine = entries.filter((e) => e.act_hash === entry.act_hash);
  const begun = new Set(mine.filter((e) => e.kind === "intent").map((e) => obj(e.call)?.item));
  const ended = mine.find((e) => {
    const call = obj(e.call);
    return e.kind === "compensated" && call?.outcome === "NoMutation" && !begun.has(call.item);
  });
  const signed = mine.some((e) => e.kind === "accepted") && !mine.some((e) => e.kind === "revert_accepted");
  return signed && ended?.seq === entry.seq;
}

/** The mail one ledger entry publishes, or null when the entry does not page or cannot be worded. */
export async function mailInputFor(
  entry: DefendEntry,
  entries: readonly DefendEntry[],
  ports: Pick<ActMailPorts, "act">,
  results = firingResults(entries),
): Promise<echo.MailInput | null> {
  const kind = MAIL_OF_ENTRY[entry.kind];
  if (kind === undefined) return null;
  if (kind === "acted") return actedInput(entry, entries);
  if (kind === "standing_notice") {
    if (entry.kind === "held_firing")
      return typeof entry.order === "string" ? { kind, ref: entry.order, state: "held" } : null;
    const ref = entry.act_hash;
    if (typeof ref !== "string") return null;
    const result = results.get(ref);
    if (!result && neverStarted(entry, entries)) return { kind: "never_started", act_hash: ref };
    if (!result && entry.kind === "read_back_ok" && entries.some((e) => e.kind === "accepted" && e.act_hash === ref))
      return { kind: "verified_item", act_hash: ref };
    if (result?.entry.seq !== entry.seq) return null;
    if (entry.kind === "read_back_ok" && obj(entry.call)?.op === "deactivate_access_key")
      return { kind, ref, state: result.state, key_held: true };
    return { kind, ref, state: result.state };
  }
  if (kind === "keeper_task") {
    const t = obj(entry.task);
    if (t === null || typeof entry.act_hash !== "string" || typeof t.op !== "string") return null;
    return { kind, act_hash: entry.act_hash, op: t.op as StepOp };
  }
  if (kind === "followed") {
    const f = obj(entry.follow);
    const outcome = f === null ? null : followedOutcome(f);
    if (f === null || outcome === null || typeof entry.act_hash !== "string") return null;
    const n = (v: Json | undefined): number => (Array.isArray(v) ? v.length : typeof v === "number" ? v : 0);
    const source =
      outcome === "contradicted"
        ? entries.find(
            (e) =>
              e.act_hash === entry.act_hash &&
              e.kind === "follow_fired" &&
              obj(e.follow)?.n === f.n &&
              Array.isArray(obj(e.follow)?.items),
          )
        : entry;
    const evidence = source ? followEvidence(entries, source) : [];
    const items = evidence.filter((r) => r?.kind === "read_back_ok").length;
    const pending = evidence.filter((r) => !r).length;
    return {
      kind,
      plan_hash: entry.act_hash,
      outcome,
      items: outcome === "contradicted" ? evidence.length : items,
      pending,
      unconfirmed: evidence.length - items - pending,
      held: n(f.held),
      tasks: n(f.tasks),
    };
  }
  if (typeof entry.act_hash !== "string") return null;
  const alert = String(obj(entry.call)?.outcome);
  if ((kind === "held_contested" || kind === "revert_held") && Object.hasOwn(ACT_ALERT_WORDS, alert))
    return { kind: "act_alert", act_hash: entry.act_hash, alert: alert as keyof typeof ACT_ALERT_WORDS };
  if (kind === "revert_failed") {
    const call = obj(entry.call);
    return { kind, act_hash: entry.act_hash, op: call?.op as StepOp, reason: String(call?.outcome ?? "") };
  }
  if (kind === "bridge_renewal") return mailSilent(entry) ? null : { kind, act_hash: entry.act_hash };
  if (kind === "ending" && typeof entry.expires_at === "string") {
    const taken = entries.find((e) => e.kind === "plan_accepted" && e.act_hash === entry.act_hash);
    const plan_id = obj(taken?.plan)?.plan_id;
    if (typeof plan_id === "string")
      return { kind: "plan_ending", plan_hash: entry.act_hash, plan_id, box_end: entry.expires_at };
  }
  const act = await ports.act(entry.act_hash);
  const body_c14n = bodyOf(entry, entries, act);
  if (body_c14n === null) {
    const from = entries.find(
      (e) => (e.kind === "plan_accepted" || e.kind === "standing_fired") && e.act_hash === entry.act_hash,
    );
    if (from === undefined || !echo.HELD_KINDS.includes(kind)) return null;
    const plan = from.kind === "plan_accepted";
    return { kind: "held_ref", ref: entry.act_hash, plan, held: kind as echo.HeldKind };
  }
  const signers = act?.signers ?? [];
  if ((kind === "accepted" || kind === "ending") && typeof entry.expires_at === "string")
    return { kind, body_c14n, signers, box_end: entry.expires_at };
  return {
    kind: kind as echo.ActKind,
    body_c14n,
    signers,
  };
}

/**
 * Publishes the mail of every paging entry after the cursor, oldest first, each once. Never throws: a failure is
 * logged and leaves the cursor on the event, for the next sweep.
 */
export async function publishActMail(ports: ActMailPorts, elapsed: () => number = () => 0): Promise<ActMailReport> {
  let sent = 0;
  let failed = 0;
  let unworded = 0;
  const entries = await ports.entries();
  const head = entries.length === 0 ? 0 : (entries[entries.length - 1] as DefendEntry).seq;
  const from = await ports.cursor.read();
  const firstStanding =
    from === null ? entries.find((e) => e.kind === "standing_fired" || e.kind === "held_firing") : undefined;
  let cursor = from ?? (firstStanding === undefined ? head : firstStanding.seq - 1);
  const results = firingResults(entries);
  for (const entry of entries) {
    if (entry.seq <= cursor) continue;
    const kind = MAIL_OF_ENTRY[entry.kind];
    if (kind !== undefined && !mailSilent(entry)) {
      if (sent >= MAILS_PER_SWEEP || elapsed() > sweep.SWEEP_TIMEOUT_MS - sweep.STEP_RESERVE_MS) break;
      let mail: { subject: string; text: string } | null = null;
      let silent = false;
      try {
        const input = await mailInputFor(entry, entries, ports, results);
        // A step of any other act has no firing to report. An entry that names no act or order cannot be told apart.
        const named = typeof (entry.kind === "held_firing" ? entry.order : entry.act_hash) === "string";
        silent = input === null && kind === "standing_notice" && (named || !needsPerson(entry));
        mail = input === null ? null : echo.pagerMail(input, ports.mail);
      } catch (e) {
        if (!(e instanceof echo.EchoError)) throw e;
      }
      if (mail === null && !silent) {
        unworded++;
        ports.log.warn("defend.mail.unworded", { kind, seq: entry.seq });
        if (needsPerson(entry)) mail = echo.unwordedAlert(ports.mail);
      }
      const page = mail;
      if (page !== null) {
        const result = await ports.cursor.deliver(entry.seq, () => echo.publishMail(ports.topic, page));
        if (result === "busy") break;
        if (result === "failed") {
          failed++;
          ports.log.warn("defend.mail.failed", { kind, seq: entry.seq });
          break;
        }
        sent++;
      }
    }
    cursor = entry.seq;
  }
  if (cursor !== from) await ports.cursor.write(cursor);
  return { sent, failed, unworded };
}

function mailAfter(step: sweep.Step, ports: ActMailPorts): sweep.Step {
  return async (ctx: sweep.SweepContext) => {
    const outcome = await step(ctx);
    try {
      await publishActMail(ports, ctx.elapsed);
    } catch {
      // A ledger or cursor read that failed: the mail waits for the next sweep, and the step's outcome stands.
      ports.log.warn("defend.mail.failed", { kind: "read", seq: 0 });
    }
    return outcome;
  };
}

/**
 * The step map with the act mail run after each step that writes a paging entry. The base step's outcome is returned
 * unchanged, so an unbuilt step stays unbuilt and a mail never makes a sweep healthy or unhealthy. Null ports (the
 * verifier has no pager topic yet) leave the map as it is.
 */
export function withActMail(steps: sweep.Steps, ports: ActMailPorts | null): sweep.Steps {
  if (ports === null) return steps;
  const out: Record<string, sweep.Step> = { ...steps };
  for (const id of MAIL_AFTER) out[id] = mailAfter(steps[id], ports);
  return Object.freeze(out) as sweep.Steps;
}

// ---- The first three steps and the effect gate ---------------------------------------------------------
//
// - **baked (step 1).** Every data file baked into the zip is hashed, in canonical form, against the sha256 pinned
//   here; steps.test.ts holds the pins equal to the files on disk. A mismatch fails the step, and the step is fail
//   closed, so nothing else runs. The authenticator roots and license keys are the kernel's, and the kernel checks its
//   own trust files in every fold.
// - **fold (step 2).** The kernel's own reader and fold, never a reduced copy, from the
//   genesis whose sha256 is WD_GENESIS_SHA256: a position 0 that does not hash to it is read as an unread ledger, so
//   the fold is degraded and nothing new can act. The adapter (`defendAuthority`) turns the fold into the
//   roster, enablement, limits and anchor the judge reads, against the anchor in the Defend ledger's newest entry and
//   this warm process's last clean fold (refolded at its own instant). The kernel's sha256 is taken from the ledger's
//   adopted release only when that release is the one this verifier is (WD_RELEASE): the template pins the function's
//   code to that release's digest (CodeSha256 and code signing), so the running kernel is the adopted kernel exactly
//   then; any other release is `kernel_not_adopted`. The step is ok only when the fold is healthy.
// - **tamper (step 3).** The verifier lists its own write-once records by version. Any delete marker or
//   extra version is `tampered`. The head is the one key written by swap and is checked by its own read. The
//   heartbeat and the intake and mail cursors are rewritten on purpose and are not listed here.
// - **The effect gate.** A step from `parts` asks `mayStartEffect` before every effecting call. Once tamper is
//   found it answers false in every step but `reverts` ("no new acts... reverts continue"): a revert only
//   ends containment that is due to end. While the fold is not healthy it answers false in every step but `recover`,
//   `renewals` and `reverts` (renewals and reverts continue on the last good roster; recovery finishes what
//   the ledger already describes), and the judge's check 6 still refuses anything new among them. With the baked data
//   unchecked it answers false everywhere.

/** The baked data files and the sha256 of each one's canonical form (step 1). */
export const BAKED = Object.freeze([
  {
    file: "src/verifier/data/aws-ranges.json",
    value: AWS_RANGES as unknown as Json,
    sha256: "d4f55de90f1d5c333aa745181e27ffe61d9cc296494822e3d94c0414edfd293a",
  },
  {
    file: "src/verifier/data/shared-egress.json",
    value: SHARED_EGRESS as unknown as Json,
    sha256: "26ca2e6fe46155e2925b2c36fb8b716c66bff7f3eaf6f3a8d536ac9c3b027a37",
  },
] as const);

export function bakedSha256(value: Json): string {
  return createHash("sha256").update(canon(value), "utf8").digest("hex");
}

/** True only when every baked file hashes to its pin. Never throws. */
export function bakedIntact(table: readonly { readonly value: Json; readonly sha256: string }[] = BAKED): boolean {
  try {
    return table.length > 0 && table.every((b) => bakedSha256(b.value) === b.sha256);
  } catch {
    return false;
  }
}

/** Only verifier-owned write-once records share the full integrity scan. */
export const TAMPER_PREFIXES: readonly string[] = Object.freeze(
  ["ledger", "verdicts", "plans", "slots", "probe", "holds", "confirm"].map((d) => `defend/${d}/`),
);

/** The steps that may still start effects while tamper is found. */
export const EFFECTS_DESPITE_TAMPER: ReadonlySet<sweep.StepId> = new Set<sweep.StepId>(["reverts"]);
/** The steps that may still start effects while the fold is not healthy (step 2). */
export const EFFECTS_DESPITE_LEDGER: ReadonlySet<sweep.StepId> = new Set<sweep.StepId>([
  "recover",
  "renewals",
  "reverts",
]);

/** What the first three steps of one sweep learned, for the steps after them. A fresh one per wake. */
export interface SweepFacts {
  baked: boolean;
  /** The adapter's view of this sweep's fold; null until the fold step ran. */
  authority: DefendAuthority | null;
  /** The signed Defend configuration of the fold the adapter served from (the fold's own or the last known good). */
  config: DefendConfig | null;
  /** The Defend ledger as loaded this sweep; null when it could not be. */
  ledger: LedgerState | null;
  tampered: boolean;
  /** The fold the view served from (its install facts and genesis), or null. */
  served: FoldState | null;
  /** The adopted release's sha256 when this verifier is that release: every ledger entry's `verifier_build`. */
  build: string | null;
  /** Every live key the tamper step listed (step 3), for the steps after it; null before it ran. */
  listing: ReadonlySet<string> | null;
}

export function newFacts(): SweepFacts {
  return {
    baked: false,
    authority: null,
    config: null,
    ledger: null,
    tampered: false,
    served: null,
    build: null,
    listing: null,
  };
}

/** May step `id` start effects in this sweep, by what the first three steps found (see the head of this part). */
export function effectsAllowed(facts: SweepFacts, id: sweep.StepId): boolean {
  if (!facts.baked || facts.listing === null) return false;
  if (facts.tampered) return EFFECTS_DESPITE_TAMPER.has(id);
  return facts.authority?.health === "healthy" || EFFECTS_DESPITE_LEDGER.has(id);
}

/** What a warm process keeps between sweeps: its last clean fold's input and instant, and the Defend ledger. */
export interface FoldMemo {
  lkg: { readonly input: FoldInput; readonly at: Now } | null;
  ledger: LedgerState | null;
}
export function newFoldMemo(): FoldMemo {
  return { lkg: null, ledger: null };
}

export interface CoreStepPorts {
  readonly env: Pick<VerifierEnv, "WD_GENESIS_SHA256" | "WD_RELEASE">;
  readonly ports: Pick<CorePorts, "store" | "hub" | "tags" | "bucket">;
  readonly memo: FoldMemo;
  readonly now: () => number;
  readonly log: ObsLine;
  /** The Defend ledger's highest counter per credential; none until the act steps record them. */
  readonly marks?: () => Promise<ReadonlyMap<string, CounterMark>>;
  /** The baked table; the release's own unless a test passes another. */
  readonly baked?: readonly { readonly value: Json; readonly sha256: string }[];
}

/** The sweep's instant for the kernel: the function's clock, whole seconds. */
export function sweepNow(ms: number): Now {
  const t = Math.floor(ms / 1000) * 1000;
  return { early: t, late: t };
}

function sha256Bytes(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** True when the hub's position 0, as read, is exactly the pinned genesis. */
export function genesisPinned(input: FoldInput, genesis_sha256: string): boolean {
  if (input.hub === null) return false;
  const zero = input.hub.filter((v) => !v.delete_marker && v.bytes !== null && seqOfKey(v.key) === 0);
  return zero.length === 1 && sha256Bytes(zero[0]?.bytes as Uint8Array) === genesis_sha256;
}

/** The running release's sha256 when it is the adopted one, else null. */
export function runningBuild(state: FoldState, release: string): string | null {
  const a = state.trust.adopted;
  return a !== null && runningKernel(state, release) !== "" ? a.release_sha256 : null;
}

/** The kernel sha256 this verifier runs: the adopted release's, when that release is this one (see the head). */
export function runningKernel(state: FoldState, release: string): string {
  const a = state.trust.adopted;
  if (a === null) return "";
  return release === a.version || release === `v${a.version}` ? a.kernel_sha256 : "";
}

/** The authority anchor recorded in the Defend ledger's newest entry, or null when there is none. */
async function lastAnchor(store: DefendStore, ledger: LedgerState): Promise<AuthorityAnchor | null> {
  if (ledger.tip === null) return null;
  const r = await store.read(ledgerKey(ledger.tip.seq));
  if (r.state !== "present") throw new RangeError("ledger tip unreadable");
  const parsed = parseCanonical(r.text);
  const a = parsed.ok ? obj(obj(parsed.value)?.authority_anchor) : null;
  if (a === null || typeof a.seq !== "number" || typeof a.hash !== "string") throw new RangeError("tip anchor");
  return { head_seq: a.seq, head_hash: a.hash, mailbox_seen: typeof a.count === "number" ? a.count : 0 };
}

function bakedStep(p: CoreStepPorts, facts: SweepFacts): sweep.Step {
  return () => {
    facts.baked = bakedIntact(p.baked ?? BAKED);
    return Promise.resolve(facts.baked ? "ok" : "failed");
  };
}

/** One refold through the kernel and the adapter, or why there is none. */
export type FoldOutcome =
  | {
      readonly ok: true;
      readonly view: DefendAuthority;
      /** The signed Defend configuration of the fold the view served from; null when that fold has none. */
      readonly config: DefendConfig | null;
      /** The Defend ledger as loaded; null when the caller asked for no anchor. */
      readonly ledger: LedgerState | null;
      /** Position 0 is the pinned genesis. */
      readonly pinned: boolean;
      /** The fold the view served from. */
      readonly served: FoldState | null;
      /** The running release's sha256, when it is the adopted one. */
      readonly build: string | null;
    }
  | { readonly ok: false; readonly reason: "no_bucket" | "ledger_broken" | "tampered" };

/**
 * Reads and folds the authority ledger (step 2). With `anchored`, the Defend ledger is loaded and its newest entry's
 * anchor is held to the fold (rollback); without, no anchor is compared (the intake's scope, which starts nothing).
 * Updates the warm memo: the last clean fold, and the Defend ledger.
 */
export async function foldAuthority(p: CoreStepPorts, anchored: boolean): Promise<FoldOutcome> {
  const { store, hub, tags, bucket } = p.ports;
  if (bucket === null) return { ok: false, reason: "no_bucket" };
  const at = sweepNow(p.now());
  const read = await readAuthority({
    hub,
    mailbox: null,
    tags,
    checkpoint: null,
    bucket,
    sts_account_id: null,
    trust: { models: [] },
  });
  const defendMarks = p.marks === undefined ? new Map<string, CounterMark>() : await p.marks();
  const pinned = genesisPinned(read.input, p.env.WD_GENESIS_SHA256);
  const baseInput: FoldInput = pinned ? read.input : { ...read.input, hub: null };
  const input: FoldInput = defendMarks.size === 0 ? baseInput : { ...baseInput, counter_floors: defendMarks };
  const state = fold(input, at);
  const lkg =
    p.memo.lkg === null
      ? null
      : fold(
          {
            ...p.memo.lkg.input,
            hold_at: p.memo.lkg.at,
            ...(defendMarks.size === 0 ? {} : { counter_floors: defendMarks }),
          },
          at,
        );
  let ledger: LedgerState | null = null;
  let anchor: AuthorityAnchor | null = null;
  if (anchored) {
    const loaded = await loadLedger(store, p.memo.ledger ?? EMPTY_STATE);
    if (!loaded.ok) {
      p.memo.ledger = null;
      return { ok: false, reason: loaded.reason };
    }
    ledger = loaded.state;
    p.memo.ledger = loaded.state;
    anchor = await lastAnchor(store, loaded.state);
  }
  const view = defendAuthority({
    fold: state,
    lkg,
    anchor,
    kernel_sha256: runningKernel(state, p.env.WD_RELEASE),
    defend_marks: defendMarks,
    now: at,
  });
  const fromLkg = view.fault === "degraded" || view.fault === "awaiting_genesis" || view.fault === "rollback";
  const served = fromLkg ? lkg : state;
  const config = served === null || served.degraded !== null ? null : defendConfig(served);
  if (view.fault === null && state.degraded === null && state.status === "folded") p.memo.lkg = { input, at };
  return {
    ok: true,
    view,
    config,
    ledger,
    pinned,
    served: served?.degraded === null ? served : null,
    build: runningBuild(state, p.env.WD_RELEASE),
  };
}

export function foldStep(p: CoreStepPorts, facts: SweepFacts): () => Promise<sweep.StepOutcome> {
  return async () => {
    const r = await foldAuthority(p, true);
    if (!r.ok) {
      if (r.reason === "tampered") facts.tampered = true;
      p.log.warn("defend.fold.unhealthy", { health: "ledger_broken", fault: r.reason, pinned: false });
      return "failed";
    }
    facts.authority = r.view;
    facts.config = r.config;
    facts.ledger = r.ledger;
    facts.served = r.served;
    facts.build = r.build;
    if (r.view.health !== "healthy") {
      p.log.warn("defend.fold.unhealthy", { health: r.view.health, fault: r.view.fault ?? "none", pinned: r.pinned });
      return "failed";
    }
    return "ok";
  };
}

export function tamperStep(
  p: CoreStepPorts,
  facts: SweepFacts,
  prefixes?: readonly string[],
): () => Promise<sweep.StepOutcome> {
  return async () => {
    // Only verifier-owned records gate recovery and expiry. Console requests are checked at intake.
    facts.listing = null;
    const scan = await p.ports.store.scan(prefixes ?? TAMPER_PREFIXES);
    const head = await p.ports.store.readHead();
    const n = scan.tampered.length + (head.state === "tampered" ? 1 : 0);
    facts.listing = new Set(scan.keys);
    if (n > 0) {
      facts.tampered = true;
      p.log.error("defend.tamper.found", { count: n });
    }
    return facts.tampered ? "tampered" : "ok";
  };
}

/** The gate every later step sees: shut for new effects once the fold is unhealthy or tamper is found. */
function gated(id: sweep.StepId, step: sweep.Step, facts: SweepFacts): sweep.Step {
  if (!sweep.mayEffect(id)) return step;
  return (ctx: sweep.SweepContext) =>
    step(
      Object.freeze({
        ...ctx,
        mayStartEffect: (): boolean => ctx.mayStartEffect() && effectsAllowed(facts, id),
      }),
    );
}

const unbuiltStep: sweep.Step = async () => "unbuilt";

/**
 * The verifier's step map: baked, fold and tamper built here, every other step from `parts`, or
 * unbuilt. Every step that starts effects runs behind the effect gate. `health` is the tick's own (tick.ts).
 */
export function buildSteps(core: CoreStepPorts, facts: SweepFacts, parts: Partial<sweep.Steps> = {}): sweep.Steps {
  const out: Record<string, sweep.Step> = {};
  for (const id of sweep.STEP_IDS) out[id] = gated(id, parts[id] ?? unbuiltStep, facts);
  out.baked = bakedStep(core, facts);
  out.fold = foldStep(core, facts);
  out.tamper = tamperStep(core, facts);
  return Object.freeze(out) as sweep.Steps;
}
