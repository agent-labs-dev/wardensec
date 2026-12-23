// The plan judge: `decidePlan(ctx)`, pure. One stored, signed response plan in; a decision out: refused with one code,
// or accepted with its now tranche and the state of its held tranche. The plan's acts run only through a decision this
// function made (executes it).
//
// In order, each failing check refusing the whole plan:
//  1. licence (a plan is a new act; a licence problem stops Defend, never the watch);
//  2. enablement: Defend on, not paused, every step's class enabled;
//  3. schema: the stored `{plan, sigs}` is canonical, the plan passes the record reader, names this install and was
//     built by this verifier build (`plan_stale` otherwise);
//  4. freshness: stored no earlier than five minutes before `created` (`future`) and by `expires_at` (`expired`);
//     first seen after `expires_at`, it is `expired`;
//  5. replay on `plan_hash`: a verdict or a decided index entry for it refuses `replay`;
//  6. the fold is healthy and nothing is tampered;
//  7. the words: `preview`, each undo preview and each keeper task's words equal planWords (`preview_mismatch`);
//  8. Every session cutoff binds the exact managed policy.
//  9. evidence and tranches: each step's evidence is recomputed from the verifier's own event index
//     (indexed, or confirmed by LookupEvents); a step whose signed evidence is stronger than the index now shows, or
//     whose tranche differs from `assignTranches` over the recomputed steps, refuses `tranche_mismatch`;
// 10. the caps: recomputed from the steps and follow clause, judged against the effective limits;
// 11. signatures over `WDR1 ‖ canonical(plan)`: every one verifies, at least one, all at the `defend` key floor. One
//     signature executes the now tranche.
// Then the held tranche, judged as one critical act over the same `plan_hash` (quorum.ts check 8): a second keeper's
// signature or the mailed confirmation that names the plan hash, and with one keeper the solo hold; a verified cancel
// of the plan cancels it, and the now tranche stands. `counts_toward_day` says whether the plan takes a slot of the
// keeper's daily plan budget (plan-caps.ts `claimKeeperPlan`), which the caller claims.

import { meetsFloor } from "../../authority/kernel/assurance.js";
import { canon, parseCanonical } from "../../authority/kernel/canon.js";
import { type Now, parseUtcSeconds } from "../../authority/kernel/clock.js";
import type { LicenseStatus } from "../../authority/kernel/licstate.js";
import { census } from "../../authority/kernel/quorum.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { planWordsMismatch } from "../../defend/plan-words.js";
import { fencePolicyArn } from "../actions/fence.js";
import { actionOf, type RefusalCode } from "../actions/table.js";
import { RESPONSE_PLAN_TAG } from "../challenge.js";
import { type AttemptStore, judgeConfirm, type SendPorts, sendPlanConfirm } from "../confirm.js";
import type { Signer } from "../echo.js";
import { announcePlanHold, cancels, type HeldRecord, type HoldPorts, holdGate, judgeCancel } from "../hold.js";
import { defendLicenseGate } from "../license.js";
import { planHash } from "../plan/challenge.js";
import { type PlanRefusal, type ResponsePlan, readResponsePlan, type Step } from "../plan/records.js";
import { readSignature } from "../signed-request.js";
import { BUILT_ACTS } from "./actor-acts.js";
import type { Enablement } from "./checks.js";
import type { Limits } from "./limits.js";
import { bindsContainment } from "./plan.js";
import { countsTowardKeeperDay, planCapHit } from "./plan-caps.js";
import {
  type AcceptedConfirm,
  type CountedSig,
  floorFor,
  judgeQuorum,
  judgeSignatures,
  type Roster,
} from "./quorum.js";
import { assignTranches, type EventStanding } from "./response-plan.js";

/** At most this many signatures on one plan request: two keepers, each with a spare. */
export const MAX_PLAN_SIGS = 4;
/** A stored plan request's cap: the plan's 160 KiB and its signatures. */
export const MAX_PLAN_REQUEST_CHARS = 200 * 1024;
const FUTURE_MS = 300_000;

export type PlanJudgeRefusal = RefusalCode | Extract<PlanRefusal, "preview_mismatch" | "tranche_mismatch">;

export interface PlanContext {
  /** The request object's bytes, as stored: canonical `{plan, sigs}`. */
  readonly stored: string;
  /** Its S3 LastModified. */
  readonly last_modified_ms: number;
  readonly now: Now;
  readonly env: { readonly instance_id: string; readonly hub_account_id: string; readonly verifier_build: string };
  readonly license: () => LicenseStatus;
  readonly enablement: Enablement;
  readonly replay: { readonly verdict_exists: (h: string) => boolean; readonly decided: (h: string) => boolean };
  readonly fold: { readonly state: "healthy" | "ledger_broken" | "anchor_rollback"; readonly tampered: boolean };
  readonly roster: Roster;
  /** The counters this plan counted at its first judgement, by credential; absent on first sight. */
  readonly counted?: ReadonlyMap<string, number>;
  /** The verifier's own event index and LookupEvents confirmations, by event id. */
  readonly events: ReadonlyMap<string, EventStanding>;
  /** The identities of the case actors' exact targets, as the verifier holds the case. */
  readonly actor_targets: ReadonlySet<string>;
  readonly limits: Limits;
  /** Mailed confirmations confirm.ts accepted for this plan hash. */
  readonly confirmations: readonly AcceptedConfirm[];
  /** A verified Defend cancel names this plan hash: its held tranche is cancelled. */
  readonly cancelled: boolean;
  /**
   * The held tranche's HOLD record, written when check 8 held it (a solo keeper's confirmation met, in time). Past
   * `expires_at` the held tranche is judged from it: held until its end, then run within one sweep window of it
   * (hold.ts `holdGate`), as a single act's solo hold is; the confirmation that met it is not judged again.
   */
  readonly held_record?: HeldRecord | null;
}

export type HeldState =
  | { readonly state: "none" }
  | { readonly state: "pending_quorum"; readonly until_ms: number }
  | { readonly state: "held"; readonly until_ms: number; readonly hold_s: number }
  | { readonly state: "met"; readonly keepers: readonly string[]; readonly solo: boolean }
  | { readonly state: "cancelled" }
  | { readonly state: "refused"; readonly why: RefusalCode };

export type PlanDecision =
  | { readonly outcome: "refused"; readonly why: PlanJudgeRefusal; readonly plan_hash: string | null }
  | {
      readonly outcome: "accepted";
      readonly plan_hash: string;
      readonly plan: ResponsePlan;
      readonly signers: readonly CountedSig[];
      /** Step numbers one signature executes now, in order. */
      readonly now_steps: readonly number[];
      readonly held_steps: readonly number[];
      readonly held: HeldState;
      /** The act starts at this instant. */
      readonly apply_ms: number;
      readonly counts_toward_day: boolean;
    };

type Obj = { readonly [key: string]: Json };
type Sig = { readonly [key: string]: unknown };

const refuse = (why: PlanJudgeRefusal, plan_hash: string | null = null): PlanDecision =>
  Object.freeze({ outcome: "refused", why, plan_hash });

function readStored(stored: string): { plan: ResponsePlan; sigs: Sig[]; c14n: string } | null {
  if (typeof stored !== "string" || stored.length > MAX_PLAN_REQUEST_CHARS) return null;
  const p = parseCanonical(stored);
  if (!p.ok) return null;
  const v = p.value as Obj;
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const keys = Object.keys(v).sort();
  if (keys.length !== 2 || keys[0] !== "plan" || keys[1] !== "sigs") return null;
  const r = readResponsePlan(v.plan);
  if (!r.ok) return null;
  const raw = v.sigs;
  if (!Array.isArray(raw) || raw.length < 1 || raw.length > MAX_PLAN_SIGS) return null;
  try {
    const sigs = raw.map((s, i) => readSignature(s, `plan.sigs[${i}]`) as unknown as Sig);
    return { plan: r.value, sigs, c14n: canon(v.plan) };
  } catch {
    return null;
  }
}

/** A step's evidence as the verifier's own index shows it now. */
export function indexedEvidence(
  s: Pick<Step, "because">,
  events: ReadonlyMap<string, EventStanding>,
): Step["evidence"] {
  const ev = s.because.events;
  if (ev.length === 0) return "unconfirmed";
  const st = ev.map((e) => events.get(e.event_id));
  if (st.some((x) => x === undefined)) return "unconfirmed";
  return st.every((x) => x === "indexed") ? "indexed" : "confirmed";
}

const STRENGTH: Readonly<Record<Step["evidence"], number>> = { unconfirmed: 0, confirmed: 1, indexed: 2 };

/** Every session cutoff binds the exact policy attachment. */
function bindsFencePolicy(plan: ResponsePlan): boolean {
  for (const s of plan.steps) {
    for (const f of s.binding.forward as readonly Obj[]) {
      if (f.op !== "write_role_fence" && f.op !== "write_user_fence") continue;
      const p = f.params as Obj | undefined;
      const arn = fencePolicyArn(String(s.target.arn), plan.instance_id);
      if (p?.PolicyArn !== arn || Object.keys(p).length !== 1) return false;
    }
  }
  return true;
}

export function decidePlan(ctx: PlanContext): PlanDecision {
  // 1. Licence: a plan is new power.
  if (!defendLicenseGate("act", ctx.license, ctx.now).ok) return refuse("unlicensed");
  // 2. Enablement.
  const e = ctx.enablement;
  if (e.state !== "enabled") return refuse("disabled");
  if (e.paused) return refuse("paused");

  // 3. Schema.
  const parsed = readStored(ctx.stored);
  if (parsed === null) return refuse("schema");
  const { plan, sigs, c14n } = parsed;
  const hash = planHash(c14n);
  if (plan.instance_id !== ctx.env.instance_id || plan.hub_account_id !== ctx.env.hub_account_id) {
    return refuse("schema", hash);
  }
  if (plan.verifier_build !== ctx.env.verifier_build) return refuse("plan_stale", hash);
  // The held tranche is judged as one critical act: a plan with one needs the critical class enabled too.
  if (!e.classes.includes(plan.class) || plan.steps.some((s) => !e.classes.includes(s.class))) {
    return refuse("class_disabled", hash);
  }

  // A step no hand executes is refused now, at the judge, not left to stop at execution.
  for (const s of plan.steps) {
    const action = actionOf(s.act);
    if (!action || !BUILT_ACTS.has(s.act) || !bindsContainment(action, s.target, s.binding))
      return refuse("not_allowed", hash);
  }

  // 4. Freshness.
  const created = parseUtcSeconds(plan.created);
  const expires = parseUtcSeconds(plan.expires_at);
  if (created === null || expires === null) return refuse("schema", hash);
  if (ctx.last_modified_ms < created - FUTURE_MS) return refuse("future", hash);
  if (ctx.last_modified_ms > expires) return refuse("expired", hash);
  if (ctx.now.late > expires && ctx.counted === undefined) return refuse("expired", hash);

  // 5. Replay on the plan hash.
  if (ctx.replay.verdict_exists(hash) || ctx.replay.decided(hash)) return refuse("replay", hash);
  // 6. The fold.
  if (ctx.fold.state !== "healthy") return refuse(ctx.fold.state, hash);
  if (ctx.fold.tampered) return refuse("tampered", hash);

  // 7. The words.
  if (planWordsMismatch(plan) !== null) return refuse("preview_mismatch", hash);
  // 8. The exact policy.
  if (!bindsFencePolicy(plan)) return refuse("plan_mismatch", hash);

  // 9. Evidence and tranches, recomputed from the verifier's own index.
  if (plan.steps.some((s) => STRENGTH[s.evidence] > STRENGTH[indexedEvidence(s, ctx.events)])) {
    return refuse("tranche_mismatch", hash);
  }
  const want = assignTranches(plan.steps, ctx.actor_targets, ctx.limits.plan_unheld_items);
  if (want.some((t, i) => t !== plan.steps[i]?.tranche)) return refuse("tranche_mismatch", hash);
  const now = plan.steps.filter((s) => s.tranche === "now");
  const held = plan.steps.filter((s) => s.tranche === "held");

  // 10. The caps.
  if (planCapHit(plan, ctx.limits) !== null) return refuse("blast_cap", hash);

  // 11. Signatures: every one verifies at the `defend` floor; one executes the now tranche.
  const sig = judgeSignatures(
    {
      tag: RESPONSE_PLAN_TAG,
      body_c14n: c14n,
      created_ms: created,
      last_modified_ms: ctx.last_modified_ms,
      ...(ctx.counted === undefined ? {} : { counted: ctx.counted }),
      cls: "standard",
      renew: false,
    },
    sigs,
    ctx.roster,
  );
  if (!sig.ok) return refuse(sig.why, hash);
  if (sig.signers.length === 0) return refuse("signature", hash);
  // A first sight past `expires_at` was refused above; a later judgement still runs the now tranche only in time.
  const nowOpen = ctx.now.late <= expires;

  // The held tranche: one critical act over the same plan hash. With two or more keepers at the critical floor, a
  // second keeper's own signature over the plan hash meets it; otherwise check 8 decides: that keeper's mailed
  // confirmation, and with one keeper the confirmation and the solo hold. Under the signed opt-in
  // `assurance.second_path: terminal` there is no shortcut: check 8's terminal branch decides, and it needs a terminal
  // `sshsig` over the plan hash among the critical signers, exactly as it does for a single critical act.
  let heldState: HeldState = { state: "none" };
  if (held.length > 0) {
    const criticalFloor = floorFor("critical", ctx.roster.read);
    const critical = sig.signers.filter((s) => meetsFloor(s.key_class, criticalFloor));
    const k = census(ctx.roster.keepers, null, criticalFloor);
    const keepers = [...new Set(critical.map((s) => s.keeper_id))];
    const terminal = ctx.roster.read("assurance.second_path") === "terminal";
    const record = ctx.held_record ?? null;
    const recordUntil = record?.act_hash === hash ? parseUtcSeconds(record.hold_until) : null;
    if (ctx.cancelled) heldState = { state: "cancelled" };
    else if (!nowOpen && record !== null && recordUntil !== null)
      heldState = { state: "held", until_ms: recordUntil, hold_s: record.hold_s };
    else if (!terminal && k >= 2 && keepers.length >= 2 && nowOpen) heldState = { state: "met", keepers, solo: false };
    else {
      const q = judgeQuorum(
        {
          cls: "critical",
          plan_cls: "critical",
          intent: "apply",
          drill: plan.drill,
          terminal_required: terminal,
          box_s: Math.max(...held.map((s) => s.time_box_s)),
          not_after_ms: expires,
          last_modified_ms: ctx.last_modified_ms,
          signers: critical,
          confirmations: ctx.confirmations,
          cancelled: false,
          live_act: null,
          now: ctx.now,
        },
        ctx.roster,
      );
      heldState =
        q.outcome === "refused"
          ? { state: "refused", why: q.why }
          : q.outcome === "pending_quorum"
            ? { state: "pending_quorum", until_ms: q.until_ms }
            : q.outcome === "held"
              ? { state: "held", until_ms: q.until_ms, hold_s: q.hold_s }
              : { state: "met", keepers: q.keepers, solo: q.solo };
    }
  }

  return Object.freeze({
    outcome: "accepted",
    plan_hash: hash,
    plan,
    signers: sig.signers,
    now_steps: Object.freeze(nowOpen ? now.map((s) => s.n) : []),
    held_steps: Object.freeze(held.map((s) => s.n)),
    held: Object.freeze(heldState),
    apply_ms: Math.max(ctx.now.late, ctx.last_modified_ms),
    counts_toward_day: countsTowardKeeperDay(plan),
  });
}

// ---- the held tranche, sweep by sweep

export interface PlanSettlePorts {
  /** The confirm key and topic (confirm.ts): the CONFIRM mail goes to the confirm topic, never the pager. */
  readonly confirm: SendPorts;
  /** The pager topic and the held-record store (hold.ts). */
  readonly hold: HoldPorts;
  /** The confirmation attempt slots (confirm.ts). */
  readonly attempts: AttemptStore;
}

/** One stored object the sweep listed: its bytes and its S3 LastModified. */
export interface Listed {
  readonly discard?: (why: string) => void;
  readonly stored: string;
  readonly last_modified_ms: number;
}

export interface PlanSettleInput {
  readonly decision: Extract<PlanDecision, { outcome: "accepted" }>;
  /** The plan request's S3 LastModified: the start of the confirmation latency. */
  readonly signed_ms: number;
  /** A CONFIRM for this plan hash went out on an earlier sweep. */
  readonly confirm_sent: boolean;
  /** Confirmations listed under `console/defend/confirms/<plan_hash>/`, every credential's directory. */
  readonly filings: readonly Listed[];
  /** Cancels listed under `cancelDir(plan_hash)`. */
  readonly cancels: readonly Listed[] | AsyncIterable<Listed>;
  /** The held record read this sweep, or null. */
  readonly record: HeldRecord | null;
  readonly now: Now;
  readonly env: { readonly instance_id: string; readonly hub_account_id: string };
  readonly roster: Roster;
}

export interface PlanSettlement {
  /** Whether the held tranche may run in this sweep. */
  readonly gate: "none" | "execute" | "wait" | "cancelled" | "expired" | "refused";
  /** The confirmations accepted this sweep, for the plan's next judgement. */
  readonly confirmations: readonly AcceptedConfirm[];
  readonly cancelled: boolean;
  readonly sent: boolean;
  /** The held record this sweep wrote, when it announced the hold. */
  readonly announced: HeldRecord | null;
  readonly alarms: readonly "DEFEND_CONFIRM_FAILED"[];
  /** Lines for the echo group: closed outcomes, no word. */
  readonly lines: readonly string[];
}

/**
 * One sweep's work on an accepted plan's held tranche: judge its cancels and its mailed confirmations (`judgeCancel`,
 * `judgeConfirm`), send the CONFIRM mail once while it waits for its quorum (`sendPlanConfirm`), announce the solo
 * hold once it is held (`announcePlanHold`), and pass it through the hold gate (`holdGate`). A third wrong set of
 * words voids the held tranche and raises DEFEND_CONFIRM_FAILED. The now tranche is never touched here.
 */
export async function settlePlanHeld(ports: PlanSettlePorts, x: PlanSettleInput): Promise<PlanSettlement> {
  const d = x.decision;
  const h = d.plan_hash;
  const expires = parseUtcSeconds(d.plan.expires_at) as number;
  const waiting = d.held.state === "pending_quorum" || d.held.state === "held";
  const lines: string[] = [];
  const alarms: "DEFEND_CONFIRM_FAILED"[] = [];

  let vetoed = false;
  for await (const c of x.cancels) {
    const verdict = judgeCancel({ ...c, env: x.env, roster: x.roster, waiting: (a) => a === h && waiting });
    if (verdict.outcome === "refused") c.discard?.(verdict.why);
    if (cancels([verdict], h)) {
      vetoed = true;
      break;
    }
  }

  const cancelled = d.held.state === "cancelled" || vetoed;
  const confirmations: AcceptedConfirm[] = [];
  let voided = false;
  for (const f of x.filings) {
    const v = await judgeConfirm({
      stored: f.stored,
      last_modified_ms: f.last_modified_ms,
      now: x.now,
      env: x.env,
      roster: x.roster,
      pending: (a) =>
        a === h && waiting && !cancelled
          ? { act_hash: h, not_after_ms: expires, signed_ms: x.signed_ms, renew: false }
          : null,
      key: ports.confirm.key,
      attempts: ports.attempts,
    });
    if (v.line !== null) lines.push(v.line);
    if (v.outcome === "accepted") confirmations.push(v.confirm);
    if (v.outcome === "voided") {
      voided = true;
      alarms.push(v.alarm);
    }
  }

  const out = (gate: PlanSettlement["gate"], o: Partial<PlanSettlement> = {}): PlanSettlement =>
    Object.freeze({
      gate,
      confirmations: Object.freeze(confirmations),
      cancelled,
      sent: false,
      announced: null,
      alarms: Object.freeze(alarms),
      lines: Object.freeze(lines),
      ...o,
    });
  if (d.held.state === "none") return out("none");
  if (cancelled) return out("cancelled");
  if (voided || d.held.state === "refused") return out("refused");
  if (d.held.state === "met") return out("execute");
  const signers: Signer[] = d.signers.map((s) => ({ keeper: s.keeper_id, key_class: s.key_class }));
  if (d.held.state === "pending_quorum") {
    if (x.confirm_sent) return out("wait");
    const sent = await sendPlanConfirm(ports.confirm, { plan: d.plan, signers });
    lines.push(sent.line);
    return out("wait", { sent: sent.outcome === "sent", lines: Object.freeze([...lines]) });
  }
  // Held: announce once, then the gate.
  let record = x.record;
  let announced: HeldRecord | null = null;
  if (record === null) {
    const a = await announcePlanHold(ports.hold, {
      plan: d.plan,
      plan_hash: h,
      signers: d.signers,
      until_ms: d.held.until_ms,
      hold_s: d.held.hold_s,
      now: x.now,
    });
    if (a.state === "announced") {
      record = a.record;
      announced = a.record;
    }
  }
  const gate = holdGate({ act_hash: h, record, not_after_ms: expires, now: x.now, cancelled });
  return out(gate, { announced });
}
