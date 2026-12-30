// Signed response plans, judged and executed on a real install (WIRING-AUDIT-2). Step 11 (steps-plans.ts) builds a
// plan; the console files the keeper's signature over the verifier's own bytes at
// `console/defend/signed-plans/<hour>/<plan_hash>.json` and a further keeper's at
// `console/defend/plan-sigs/<plan_hash>/ <credential>.json`. This file is the rest, inside the act steps' one sweep
// ledger (steps-acts.ts `ActShared`):
//
// - **act_requests (step 10).** The signed plans of the current and the two previous UTC hours, oldest first, at most
//   PLANS_JUDGED_PER_SWEEP, each one not already decided. Each is judged by `decidePlan` over the fold of step 2, the
//   tamper of step 3, the verifier's own event index and the case the scanner handed Defend; refused, one `refused`
//   entry and the verdict. Accepted: the keeper's daily plan budget is claimed (`claimKeeperPlan`), and the now
//   tranche runs through `planExecuteStep` (plan/execute.ts), write-ahead, behind the sweep's effect gate. The held
//   tranche waits for its quorum, its mailed confirmation or its solo hold (`settlePlanHeld`), and then runs the same
//   way. The verdict is written once every tranche the plan has is taken or ended.
// - **recover (step 4).** After the single act's reconciliation, `planRecoverStep` settles every started step that came
//   to rest and resumes the steps after its cursor.
// - Renewals and reverts of a plan are envelope acts (steps-acts.ts `planLive`), judged like any act.
//
// The plan's steps are bound under its hash (tags.ts `plan_hash`), so the hands' sessions carry it; the plan body is
// always the verifier's own, hashed again at use (plan/execute.ts `planIsHash`). Nothing here reads a word a model or
// an actor wrote: the log lines carry closed codes and counts only.

import { canon, parseCanonical } from "../authority/kernel/canon.js";
import { formatUtcSeconds, fromLastModified, parseUtcSeconds } from "../authority/kernel/clock.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { type CaseForDefend, parseCaseForDefend } from "../defend/case-input.js";
import type { ObsLine } from "../obs/line.js";
import { own } from "../rules/clauses/event-fields.js";
import type { RefusalCode } from "./actions/table.js";
import { protectedPins } from "./authority.js";
import { CONFIRM_SLOTS_PREFIX, type ConfirmKey, judgeConfirm } from "./confirm.js";
import { mailContext, type PagerTopic } from "./echo.js";
import { filings, intakeRead, requestKeys, withKeeperSigs } from "./filings.js";
import { scoped } from "./hands/containment.js";
import { countedOf, type HeldRecord, holdKey, readHeldRecord } from "./hold.js";
import { type IntakeStore, readIndex } from "./intake/event-index.js";
import { targetRaises } from "./judge/actor-acts.js";
import { identityOf } from "./judge/plan.js";
import { claimKeeperPlan, type LiveItemView } from "./judge/plan-caps.js";
import { decidePlan, type PlanDecision, type PlanJudgeRefusal, settlePlanHeld } from "./judge/plan-judge.js";
import { identityProtected } from "./judge/protect.js";
import { type AcceptedConfirm, HELD_GRACE_S } from "./judge/quorum.js";
import { actorTargetIds, actorTargetKey, type EventStanding } from "./judge/response-plan.js";
import { type DefendEntry, orderActs, planUndoAccepted } from "./ledger.js";
import { NEVER_ACTED_ON, type PlanProtectedWhy } from "./parse.js";
import { planAtRest } from "./plan/at-rest.js";
import { planHash } from "./plan/challenge.js";
import { causeOf, changeBy, churnPage, classAtApply, type JudgedClassChange } from "./plan/churn.js";
import {
  type PlanContext,
  type PlanPorts,
  planExecuteStep,
  planRecoverStep,
  type Tranche,
  type TrancheInput,
} from "./plan/execute.js";
import { type Step as PlanStep, type ResponsePlan, readResponsePlan } from "./plan/records.js";
import type { SweepFacts } from "./steps.js";
import { type ActShared, type ActSweep, enablementNow, entriesNow, loadPlan, planKey } from "./steps-acts.js";
import { CASES_PREFIX, INDEX_WINDOW_MS, type PlanStepPorts, signedFacts, sweepReads } from "./steps-plans.js";
import { CONSOLE_DEFEND_PREFIX, type DefendStore, hours, verdictKey } from "./store.js";
import { chainSteps, EFFECT_CUTOFF_MS, type Step, type SweepContext } from "./sweep.js";

type Obj = { readonly [key: string]: Json };

export const SIGNED_PLANS_PREFIX = `${CONSOLE_DEFEND_PREFIX}signed-plans/`;
export const PLAN_SIGS_PREFIX = `${CONSOLE_DEFEND_PREFIX}plan-sigs/`;
/** Signed plans judged in one sweep: each may cost an index and a case read, and its live identity reads. */
export const PLANS_JUDGED_PER_SWEEP = 10;
/** Signed plan objects read in one sweep at most, decided ones included. */
export const PLAN_READS_PER_SWEEP = 50;
/** Only confirmations that pass verification count toward the limit. */
const FILINGS_PER_PLAN = 8;

const SLOT_TEXT = canon({ v: 1, kind: "slot" });

export interface PlanActPorts {
  readonly planning: PlanStepPorts;
  readonly store: DefendStore;
  /** The state bucket as the intake reads it (absolute keys): the event index and the scanner's case objects. */
  readonly inputs: IntakeStore;
  readonly hub_account_id: string;
  /** The confirm key (WD_CONFIRM_MAC_ARN) and the confirm topic: the held tranche's CONFIRM mail. */
  readonly confirm: { readonly key: ConfirmKey; readonly topic: PagerTopic };
  /** The pager topic: the held tranche's HOLD notice. */
  readonly pager: PagerTopic;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
  readonly random: () => number;
  readonly log: ObsLine;
}

/** What a warm process keeps: signed plan keys read as junk or decided, never read again while listed; and the plans
 * whose notice and timeline are written.
 */
export interface PlanActMemo {
  skip: Set<string>;
  readonly rested: Set<string>;
}
export function newPlanActMemo(): PlanActMemo {
  return { skip: new Set(), rested: new Set() };
}

const isObj = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

/** The hour directories a sweep lists: the current UTC hour and the two before it (a plan lives 15 minutes). */
export function signedPlanHours(ms: number): readonly string[] {
  return hours(SIGNED_PLANS_PREFIX, ms);
}

/** The ledger refusal for a plan judge's code: the two plan-only codes say the plan is not what was signed. */
export function planRefusal(why: PlanJudgeRefusal): RefusalCode {
  return why === "preview_mismatch" || why === "tranche_mismatch" ? "plan_mismatch" : why;
}

/** Whether the ledger holds this plan's tranche as taken (`plan_accepted`). */
export function taken(entries: readonly DefendEntry[], plan_hash: string, tranche: Tranche): boolean {
  return entries.some(
    (e) => e.kind === "plan_accepted" && e.act_hash === plan_hash && isObj(e.plan) && e.plan.tranche === tranche,
  );
}

/**
 * The case's actor target keys as the judge holds them (plan-judge.ts `actor_targets`): the case object's own, and a
 * pinned step target whose ARN the case named without an id. Step 11 pins a principal the case named by ARN alone to
 * the id IAM returned; the step then names that id, and apply-time precheck reads it live again.
 */
export function judgedActorTargets(c: CaseForDefend | null, plan: ResponsePlan): Set<string> {
  const out = c === null ? new Set<string>() : actorTargetIds(c);
  for (const s of plan.steps) {
    const t = s.target as unknown as Record<string, Json>;
    if (typeof t.unique_id !== "string") continue;
    const { unique_id: _u, ...byArn } = t;
    if (out.has(identityOf(byArn as unknown as PlanStep["target"]))) out.add(actorTargetKey(s.target));
  }
  return out;
}

interface Judged {
  readonly key: string;
  readonly plan_hash: string;
  readonly plan: ResponsePlan;
  readonly stored: string;
  readonly lm: number;
}

/** The plan judge and executor over the act steps' sweep: step 10's plan part and step 4's. */
export function planActSteps(
  p: PlanActPorts,
  facts: SweepFacts,
  shared: ActShared,
  memo: PlanActMemo,
): { readonly act_requests: Step; readonly recover: Step } {
  const rest = { store: p.store, intake: p.inputs, pager: p.pager, now: p.now };
  const nowOf = () => {
    const t = Math.floor(p.now() / 1000) * 1000;
    return { early: t, late: t };
  };
  const env = () => ({ instance_id: facts.served?.install?.instance_id ?? "", hub_account_id: p.hub_account_id });
  const mail = () => mailContext(facts.served);

  const verdict = async (
    h: string,
    v: "accepted" | "refused" | "drill_passed",
    ctx: SweepContext,
    why?: RefusalCode,
  ) => {
    const at = formatUtcSeconds(nowOf().early);
    await p.store.putOnce(verdictKey(h), canon({ v: 1, act_hash: h, verdict: v, at, ...(why ? { why } : {}) }));
    if (v !== "drill_passed") ctx.tally.verdict(v);
  };

  /** The signed plans listed this sweep that are not decided: read, their hash recomputed, oldest first. */
  async function pending(s: ActSweep): Promise<Judged[]> {
    const keys = await requestKeys(p.store, signedPlanHours(p.now()), s.filings, p.log);
    memo.skip = new Set(keys.filter((k) => memo.skip.has(k)));
    const out: Judged[] = [];
    let reads = PLAN_READS_PER_SWEEP;
    for (const key of keys) {
      if (memo.skip.has(key) || out.length >= PLANS_JUDGED_PER_SWEEP || reads-- <= 0) continue;
      const h = /\/([0-9a-f]{64})\.json$/.exec(key)?.[1];
      if (!s.filings.timeLeft()) {
        s.filings.failed.add(key);
        break;
      }
      const r = await intakeRead(p.store, key, s.filings);
      if (!r) continue;
      const v = r.state === "present" && r.lm !== undefined ? parseCanonical(r.text) : null;
      const plan = v?.ok && isObj(v.value) ? readResponsePlan(v.value.plan) : null;
      if (h === undefined || r.state !== "present" || r.lm === undefined || plan === null || !plan.ok) {
        memo.skip.add(key);
        continue;
      }
      const c14n = canon((v as { value: Obj }).value.plan as Json);
      // A file named by another hash than its own plan's is not the plan it says it is.
      if (planHash(c14n) !== h || s.ledger.state.decided.has(h) || planUndoAccepted(s.entries, h)) {
        memo.skip.add(key);
        continue;
      }
      const result = await intakeRead(p.store, verdictKey(h), s.filings);
      if (!result) continue;
      if (result.state !== "absent") {
        memo.skip.add(key);
        continue;
      }
      out.push({ key, plan_hash: h, plan: plan.value, stored: r.text, lm: r.lm });
    }
    return out.sort((a, b) => a.lm - b.lm || (a.key < b.key ? -1 : 1));
  }

  /** The verifier's own event index over the last six hours; null when it could not be read whole. */
  let events: Promise<ReadonlyMap<string, EventStanding> | null> | null = null;
  const indexed = (): Promise<ReadonlyMap<string, EventStanding> | null> => {
    events ??= readIndex(p.inputs, p.now() - INDEX_WINDOW_MS, p.now()).then(
      (r) => (r.complete ? new Map([...r.entries.values()].map((e) => [e.event_id, "indexed" as const])) : null),
      () => null,
    );
    return events;
  };

  /** The case object step 11 planned from (the scanner's hand-off), by its hash; null when it is not there. */
  async function caseOf(plan: ResponsePlan): Promise<CaseForDefend | null> {
    const got = await p.inputs.get(`${CASES_PREFIX}${plan.case_sha256}.json`);
    const parsed = got === null ? null : parseCaseForDefend(got.text);
    return parsed?.ok === true && parsed.value.case_id === plan.case_id && parsed.value.case_sha256 === plan.case_sha256
      ? parsed.value
      : null;
  }

  /** One judgement of a signed plan. Null while something it needs could not be read: the plan waits a sweep. */
  async function judge(s: ActSweep, j: Judged, confirmations: readonly AcceptedConfirm[]) {
    const a = facts.authority;
    if (a === null || facts.build === null) return null;
    const ev = await indexed();
    if (ev === null) return null;
    const c = await caseOf(j.plan);
    const entries = entriesNow(s);
    const record = await p.store
      .read(holdKey(j.plan_hash))
      .then((r) => (r.state === "present" ? readHeldRecord(r.text) : null));
    // Judged before: a tranche taken, or the CONFIRM mail sent for it (a first sight past `expires_at` is expired).
    const judged = taken(entries, j.plan_hash, "now") || (await p.store.read(sentKey(j.plan_hash))).state !== "absent";
    const parsed = parseCanonical(j.stored);
    if (!parsed.ok || !isObj(parsed.value) || !isObj(parsed.value.plan) || !Array.isArray(parsed.value.sigs))
      return null;
    const { plan } = parsed.value;
    const sigs = await withKeeperSigs(
      p.store,
      `${PLAN_SIGS_PREFIX}${j.plan_hash}/`,
      parsed.value.sigs,
      a.roster,
      {
        tag: "WDR1",
        body_c14n: canon(plan),
        created_ms: Date.parse(j.plan.created),
        last_modified_ms: j.lm,
        cls: "standard",
        renew: false,
        ...(record ? { counted: countedOf(record) } : {}),
      },
      Date.parse(j.plan.expires_at),
    );
    const d = decidePlan({
      stored: canon({ plan, sigs }),
      last_modified_ms: j.lm,
      now: nowOf(),
      env: { ...env(), verifier_build: facts.build },
      license: () => a.license,
      enablement: enablementNow(
        a,
        s.ledger.state,
        j.plan.steps.map((x) => ({ action: x.act })),
      ),
      // A verdict is written only once the plan is settled (it is not listed after); a taken tranche is not a verdict.
      replay: { verdict_exists: () => false, decided: (h) => s.ledger.state.decided.has(h) },
      fold: { state: a.health, tampered: facts.tampered },
      roster: a.roster,
      ...(record !== null ? { counted: countedOf(record) } : judged ? { counted: new Map() } : {}),
      events: ev,
      actor_targets: judgedActorTargets(c, j.plan),
      limits: a.limits,
      confirmations,
      // A cancel ends the held tranche through its gate (settlePlanHeld judges the cancels); the now tranche stands.
      cancelled: false,
      // A solo keeper's held tranche, held in time, is judged from its HOLD record past `expires_at`.
      held_record: record,
    });
    return { d, record };
  }

  const attempts = {
    putIfAbsent: async (key: string, b: string) => (await p.store.putOnce(key, b)) === "written",
    get: (key: string) => p.store.read(key).then((r) => (r.state === "present" ? r.text : null)),
  };
  const sentKey = (h: string) => `${CONFIRM_SLOTS_PREFIX}${h}/sent.json`;

  /**
   * The keeper's mailed confirmations naming the plan hash, judged with their three attempt slots before the plan is,
   * as a single act's are: they are the judge's input. A third wrong set of words voids the held tranche.
   */
  async function confirmationsOf(
    s: ActSweep,
    j: Judged,
  ): Promise<{ accepted: AcceptedConfirm[]; voided: boolean } | null> {
    const a = facts.authority;
    if (a === null) return null;
    const accepted: AcceptedConfirm[] = [];
    const expires = parseUtcSeconds(j.plan.expires_at) ?? 0;
    for await (const f of filings(p.store, j.plan_hash, a.roster, "confirm", s.filings)) {
      const v = await judgeConfirm({
        stored: f.stored,
        last_modified_ms: f.last_modified_ms,
        now: nowOf(),
        env: env(),
        roster: a.roster,
        pending: (h) =>
          h === j.plan_hash ? { act_hash: h, not_after_ms: expires, signed_ms: j.lm, renew: false } : null,
        key: p.confirm.key,
        attempts,
      });
      if (v.outcome === "refused") f.discard(v.why);
      if (v.outcome === "accepted") {
        accepted.push(v.confirm);
        if (accepted.length === FILINGS_PER_PLAN) break;
      }
      if (v.outcome === "voided") {
        p.log.error("defend.plan.held", { code: "DEFEND_CONFIRM_FAILED", count: 1 });
        return { accepted, voided: true };
      }
    }
    return { accepted, voided: false };
  }

  /** The held tranche, sweep by sweep (`settlePlanHeld`): its CONFIRM mail, its HOLD notice and its gate. */
  async function held(
    s: ActSweep,
    j: Judged,
    d: Extract<PlanDecision, { outcome: "accepted" }>,
    record: HeldRecord | null,
  ) {
    const a = facts.authority;
    if (a === null) return null;
    const st = await settlePlanHeld(
      {
        confirm: { ...p.confirm, ...mail() },
        hold: { now: p.now, store: p.store, topic: p.pager, mail: mail() },
        attempts,
      },
      {
        decision: d,
        signed_ms: j.lm,
        confirm_sent: (await p.store.read(sentKey(j.plan_hash))).state !== "absent",
        // Judged before the plan (confirmationsOf); their verdicts are the decision's already.
        filings: [],
        cancels: filings(p.store, j.plan_hash, a.roster, "cancel", s.filings),
        record,
        now: nowOf(),
        env: env(),
        roster: a.roster,
      },
    );
    if (st.sent)
      await p.store.putOnce(sentKey(j.plan_hash), canon({ v: 1, kind: "confirm_sent", act_hash: j.plan_hash }));
    return { gate: st.gate, record: st.announced ?? record };
  }

  /** The keeper's daily plan budget (plan-caps.ts): true when the now tranche may be taken. */
  async function claimed(j: Judged, d: Extract<PlanDecision, { outcome: "accepted" }>, s: ActSweep, ctx: SweepContext) {
    const a = facts.authority;
    const keeper = d.signers[0]?.keeper_id;
    if (a === null || keeper === undefined) return false;
    const slots = { putIfAbsent: async (k: string) => (await p.store.putOnce(k, SLOT_TEXT)) === "written" };
    const c = await claimKeeperPlan(
      slots,
      { keeper, at: fromLastModified(j.lm), plan: j.plan, confirmed: false },
      a.limits,
      new Set(facts.listing ?? []),
    );
    if (c.ok) return true;
    // A put that failed spends nothing it did not write: the plan is judged again next sweep.
    if (c.reason === "store_failed") return false;
    await refuse(s, j.plan_hash, "rate_limited", ctx);
    return false;
  }

  async function refuse(s: ActSweep, h: string, why: RefusalCode, ctx: SweepContext): Promise<void> {
    if (!s.entries.some((e) => e.kind === "refused" && e.act_hash === h)) {
      const r = await s.ledger.append({ kind: "refused", act_hash: h, refusal: why });
      if (!r.ok) return;
    }
    await verdict(h, "refused", ctx, why);
    p.log.info("defend.plan.judged", { outcome: "refused", why });
  }

  /**
   * Whether the plan signed is the verifier's own copy (`defend/plans/<plan_id>.json`, write-once,
   * written by step 11), which every later sweep's recovery, renewals and box-end reverts load: `own` when that copy
   * hashes to the signed plan's hash (so the two are byte-equal), `other` when it is there and does not, `unread` while
   * it is absent or could not be read. A plan that is not the verifier's own is never judged.
   */
  async function ownCopy(j: Judged): Promise<"own" | "other" | "unread"> {
    if ((await loadPlan(p.store, j.plan.plan_id, j.plan_hash).catch(() => null)) !== null) return "own";
    const r = await p.store.read(planKey(j.plan.plan_id)).catch(() => null);
    return r?.state === "present" ? "other" : "unread";
  }

  /** Step 10's plan part: every signed plan judged, and the tranches it may run now, oldest first. */
  async function accepted(s: ActSweep, ctx: SweepContext): Promise<TrancheInput[]> {
    const out: TrancheInput[] = [];
    s.filings.timeLeft = () => ctx.elapsed() < EFFECT_CUTOFF_MS;
    for (const j of await pending(s)) {
      if (s.filings.failed.has(j.plan_hash)) continue;
      try {
        out.push(...(await tranches(s, ctx, j)));
      } catch (error) {
        if (s.ledger.stopped) throw error;
        s.filings.failed.add(j.plan_hash);
      }
    }
    return out;
  }

  /** Keep tranches local until all required reads succeed, including the complete cancel walk. */
  async function tranches(s: ActSweep, ctx: SweepContext, j: Judged) {
    const out: TrancheInput[] = [];
    ctx.tally.actSeen();
    const entries = entriesNow(s);
    const hasHeld = j.plan.steps.some((x) => x.tranche === "held");
    const nowTaken = taken(entries, j.plan_hash, "now");
    if (nowTaken && (!hasHeld || taken(entries, j.plan_hash, "held"))) {
      await verdict(j.plan_hash, "accepted", ctx);
      return out;
    }
    const conf = hasHeld ? await confirmationsOf(s, j) : { accepted: [], voided: false };
    if (conf === null) return out;
    if (conf.voided && !nowTaken) {
      await refuse(s, j.plan_hash, "confirm_failed", ctx);
      return out;
    }
    const first = await judge(s, j, conf.voided ? [] : conf.accepted);
    if (first === null) return out;
    const { d } = first;
    if (d.outcome === "refused") {
      if (nowTaken) {
        // The now tranche ran; the held tranche cannot be judged (expired, a key frozen): it ends here.
        await verdict(j.plan_hash, "accepted", ctx);
        p.log.info("defend.plan.held", { outcome: "refused", why: d.why });
      } else if (d.plan_hash === j.plan_hash) {
        await refuse(s, j.plan_hash, planRefusal(d.why), ctx);
      }
      return out;
    }
    if (d.plan.steps.some((step) => !inScope(step))) {
      if (nowTaken) await verdict(j.plan_hash, "accepted", ctx);
      else await refuse(s, j.plan_hash, "not_allowed", ctx);
      return out;
    }
    if (!nowTaken) {
      // A plan the judge accepts acts only when it is the verifier's own: refused once its copy is read and differs,
      // waiting while that copy is absent or cannot be read.
      const own = await ownCopy(j);
      if (own === "unread") return out;
      if (own === "other") {
        await refuse(s, j.plan_hash, "plan_mismatch", ctx);
        return out;
      }
    }
    s.plans.set(j.plan_hash, d.plan);
    if (d.plan.drill) {
      const r = await s.ledger.append({ kind: "drill_passed", act_hash: j.plan_hash, drill: true });
      if (r.ok) await verdict(j.plan_hash, "drill_passed", ctx);
      return out;
    }
    if (!nowTaken && d.now_steps.length > 0) {
      if (!(await claimed(j, d, s, ctx))) return out;
      out.push({ plan_hash: j.plan_hash, plan: d.plan, tranche: "now", steps: d.now_steps, apply_ms: d.apply_ms });
    }
    if (!hasHeld) return out;
    if (conf.voided) {
      await verdict(j.plan_hash, "accepted", ctx);
      p.log.info("defend.plan.held", { outcome: "refused", why: "confirm_failed" });
      return out;
    }
    const h = await held(s, j, d, first.record);
    if (h === null) return out;
    if (h.gate === "execute") {
      const x = d;
      // A plan with no now tranche counts toward its keeper's day when its held tranche is taken.
      if (!nowTaken && d.now_steps.length === 0 && !(await claimed(j, x, s, ctx))) return out;
      // A tranche a solo hold gated starts within one sweep window of the hold's end, as a single act does.
      const until = h.record === null ? null : parseUtcSeconds(h.record.hold_until);
      const until_ms =
        until === null ? undefined : Math.max(Date.parse(x.plan.expires_at), until + HELD_GRACE_S * 1000);
      out.push({
        plan_hash: j.plan_hash,
        plan: x.plan,
        tranche: "held",
        steps: x.held_steps,
        apply_ms: x.apply_ms,
        ...(until_ms === undefined ? {} : { until_ms }),
      });
    } else if (h.gate === "cancelled" || h.gate === "expired" || h.gate === "refused") {
      p.log.info("defend.plan.held", { outcome: h.gate });
      // The verdict follows the now tranche's own `plan_accepted`: one taken this sweep is written by the next.
      if (nowTaken) await verdict(j.plan_hash, "accepted", ctx);
      else if (d.now_steps.length === 0) {
        const why: RefusalCode =
          h.gate === "cancelled"
            ? "cancelled"
            : h.gate === "expired"
              ? "expired"
              : d.held.state === "refused"
                ? d.held.why
                : "confirm_failed";
        await refuse(s, j.plan_hash, why, ctx);
      }
    }
    return out;
  }

  /** The people's live items the fold holds, each with its account (from its act's body or its plan's step). */
  function live(s: ActSweep): LiveItemView[] {
    const out: LiveItemView[] = [];
    const entries = entriesNow(s);
    const orders = orderActs(entries);
    for (const a of s.ledger.state.active.values()) {
      if (orders.has(a.act12)) continue;
      let account = "";
      const acc = entries.find((e) => e.kind === "accepted" && String(e.act_hash).startsWith(a.act12));
      const body = isObj(acc?.request) ? acc.request.body : undefined;
      const items = isObj(body) && isObj(body.plan) && Array.isArray(body.plan.items) ? body.plan.items : [];
      const item = items[a.item];
      if (isObj(item) && isObj(item.target)) account = String(item.target.account ?? "");
      for (const [h, plan] of s.plans) {
        if (!h.startsWith(a.act12)) continue;
        const step = plan.steps.find((x) => x.n === a.item);
        if (step !== undefined) account = String((step.target as unknown as Obj).account ?? "");
      }
      out.push({ account, targets: [a.target_sha256] });
    }
    return out;
  }

  /** The signed set that protects a step's target now (the signed configuration's protected ids, Warden's own). */
  function inScope(step: PlanStep): boolean {
    const scope = facts.config?.scope;
    return !!scope && scoped(step.target, new Set(scope.accounts), scope.clusters);
  }

  function protectedNow(step: PlanStep): PlanProtectedWhy | null {
    if (!inScope(step)) return "protected_customer";
    const ids = new Set(protectedPins(facts.authority));
    if (ids.has(identityOf(step.target)) || ids.has(String(step.target.arn))) return "protected_customer";
    if (NEVER_ACTED_ON.test(String(step.target.principal_arn ?? step.target.arn))) return "protected_wardensec";
    if (identityProtected(step.target, ids)) return "protected_customer";
    return null;
  }

  function planPorts(s: ActSweep, ctx: SweepContext): PlanPorts | null {
    const a = facts.authority;
    if (a === null) return null;
    // Every pause stops a tranche the judge accepted before it (execute.ts head): a keeper's, the recovery's, a signed
    // removal in force (authority.ts defendOf), and Defend not on. Started steps stand; their box ends and undo go on.
    const config = facts.config;
    if (!config) return null;
    const reads = sweepReads(p.planning, config, () => !facts.tampered && ctx.mayStartEffect(), a);
    const signed = signedFacts(config.settings);
    const checks = new Map<PlanStep, ReturnType<typeof classAtApply>>();
    async function changes(hash: string, step: PlanStep) {
      const previous = checks.get(step);
      if (previous) return previous;
      const plan = s.plans.get(hash);
      if (!plan) throw new RangeError("signed plan unread");
      const t = step.target;
      const account = String(t.account ?? String(t.cluster_arn).split(":")[4]);
      const changed: JudgedClassChange[] = [];
      const raised = (what: JudgedClassChange["what"]) =>
        changed.push({ what, by: "outside", at_ms: p.now(), event: null });
      if (signed.crown_jewel_accounts.includes(account)) raised("crown_jewel_account");
      if (signed.raise_class.includes(step.act)) raised("raised_by_settings");
      if (
        !changed.length &&
        step.class === "standard" &&
        (t.type === "ec2.instance" || String(t.type).startsWith("iam."))
      ) {
        if (t.type === "ec2.instance") {
          if (!(await reads.observe(plan.plan_id, step.act, t))) throw new RangeError("instance inventory unread");
        } else if (!(await reads.resolve(plan.plan_id, t, true))) throw new RangeError("principal inventory unread");
        // Only signed lineage targets can attribute a change. No unsigned case may expand that set.
        const principals = new Set(
          plan.steps
            .filter((x) => x.entry === "lineage")
            .flatMap((x) =>
              [x.target.unique_id, x.target.key_id, x.target.arn].filter((v): v is string => typeof v === "string"),
            ),
        );
        const from = Date.parse(plan.created);
        for (const what of targetRaises(step.act, t, reads.inventory)) {
          const match = await causeOf(t, what, reads.inventory, (name) => reads.mutations(account, name, from)).catch(
            () => null,
          );
          if (!match) {
            raised(what);
            continue;
          }
          const { region, event_id } = match;
          const at_ms = Date.parse(match.event_time);
          const id = match.detail.userIdentity;
          const by = changeBy(
            at_ms,
            { principal_id: String(own(id, "principalId")), access_key_id: String(own(id, "accessKeyId")) },
            { t0_ms: from, principals },
          );
          changed.push({ what, by, at_ms, event: { account, region, event_id } });
        }
      }
      const check = classAtApply(changed);
      checks.set(step, check);
      return check;
    }
    const halt = a.enablement.paused || a.enablement.state !== "enabled" ? "paused" : null;
    return {
      identity: (h, step) => {
        const read = s.hands.identity;
        return read === undefined ? Promise.reject(new RangeError("identity unread")) : read(h, step.n);
      },
      protectedNow: (_h, step) => Promise.resolve(protectedNow(step)),
      classRose: async (h, step) => (await changes(h, step)).rose,
      churn: async (h, step) => (await changes(h, step)).churn,
      attackerChurn: (h, step, changes) => p.pager.publish("Warden Defend plan change", churnPage(h, step, changes)),
      sleep: p.sleep,
      random: p.random,
      monotonic: () => performance.now(),
      // At its terminal state, the plan's one notice and its contain timeline, each written once.
      terminal: (plan, h, entries) => planAtRest(rest, plan, h, entries).then(() => undefined),
      stop: () => (facts.tampered ? "ledger_tampered" : halt),
      live: () => live(s),
      limits: a.limits,
    };
  }

  const deps = (judgeHere: boolean) => ({
    async open(
      sctx: SweepContext,
    ): Promise<{ readonly ctx: PlanContext; readonly entries: readonly DefendEntry[] } | null> {
      const s = await shared.open();
      const ports = s === null ? null : planPorts(s, sctx);
      if (s === null || ports === null) return null;
      const ctx: PlanContext = {
        ledger: s.ledger,
        hands: s.hands,
        now: p.now,
        // Between a release's adoption and its stack step, recovery settles started steps and starts no other.
        mayStartEffect: () => facts.build !== null && sctx.mayStartEffect(),
        ports,
      };
      return { ctx, entries: entriesNow(s) };
    },
    async load(plan_hash: string): Promise<ResponsePlan | null> {
      const s = await shared.open();
      return s?.plans.get(plan_hash) ?? null;
    },
    async accepted(sctx: SweepContext): Promise<readonly TrancheInput[]> {
      const s = await shared.open();
      if (!judgeHere || s === null) return [];
      return accepted(s, sctx);
    },
  });

  // A sweep with no ledger (no anchor, no adopted build) has nothing to judge or resume: as the act steps answer.
  const guarded =
    (step: Step, intake = false): Step =>
    async (ctx) => {
      const s = intake && facts.build === null ? null : await shared.open();
      if (s === null || facts.authority === null) return facts.authority?.health === "healthy" ? "failed" : "ok";
      const result = await step(ctx);
      return intake && s.filings.failed.size ? "failed" : result;
    };
  /**
   * After recovery, every plan the sweep holds that has come to rest (a held tranche that expired unconfirmed reaches
   * rest with no tranche running) gets its notice and timeline; each is asked once per process.
   */
  const rested: Step = async () => {
    const s = await shared.open();
    if (s === null) return "ok";
    for (const [h, plan] of s.plans) {
      if (memo.rested.has(h)) continue;
      if (await planAtRest(rest, plan, h, entriesNow(s))) memo.rested.add(h);
    }
    return "ok";
  };
  return {
    act_requests: guarded(planExecuteStep(deps(true)), true),
    recover: guarded(chainSteps(planRecoverStep(deps(false)), rested)),
  };
}
