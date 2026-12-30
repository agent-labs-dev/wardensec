// The Defend verifier's Lambda entry. An entry module, so its first two imports are the filled slots of
// tools/entry-order.test.ts: the kernel captures its crypto and buffer references, then the environment and stdout
// guards run, before anything else evaluates. The sweep order and its time budget are src/verifier/sweep.ts; the step
// map is src/verifier/steps.ts, the AWS ports src/verifier/ports.ts, and the health probe and the `tick` line
// src/verifier/tick.ts.
import "../authority/kernel/intrinsics.js";
import "../obs/boot.js";
import { createHash } from "node:crypto";
import { defendConfig } from "../authority/kernel/defend-on.js";
import { type ObsLine, obsLine } from "../obs/line.js";
import { HISTORY_MAX_BYTES } from "../rules/clauses/creation-history.js";
import { historyScopeSince } from "../rules/clauses/creation-history-scope.js";
import { HISTORY_VISIT_MS } from "../rules/clauses/creation-history-slice.js";
import { inventoryScope } from "../rules/clauses/standing-inventory.js";
import { addressGuard } from "./actions/ipset.js";
import { orderReviewedAt, ordersInForce, protectedPins } from "./authority.js";
import { mailContext, type PagerTopic, publishMail } from "./echo.js";
import { type FollowFacts, type FollowSweep, followSteps } from "./follow/step.js";
import { processEnv, readEnv, type VerifierEnv } from "./inputs.js";
import { LaneIds } from "./intake/event-index.js";
import * as intakeIo from "./intake/index.js";
import { boundedIntakeStore } from "./intake/store.js";
import { DEFAULT_LIMITS } from "./judge/limits.js";
import { identityProtected } from "./judge/protect.js";
import { actBodyOf, type DefendEntry } from "./ledger.js";
import { standingFireHold } from "./license.js";
import { FIRING_ACTIONS } from "./parse.js";
import { PLAN_WAKE_BUDGET_MS, planWake } from "./plan/rebuild-wake.js";
import * as awsIo from "./ports.js";
import { reconcile } from "./reconcile.js";
import { sweepCreatorHistory } from "./standing/creator-history.js";
import { type OrderAlarm, storeSlots } from "./standing/firing.js";
import { readStandingInventory, type StandingInventory, UNREAD_INVENTORY } from "./standing/inventory.js";
import { foldCreators } from "./standing/night-baseline.js";
import * as night from "./standing/step.js";
import * as coreSteps from "./steps.js";
import * as act from "./steps-acts.js";
import { type HoldMemo, holdSteps, newHoldMemo } from "./steps-hold.js";
import { newPlanActMemo, type PlanActMemo, planActSteps } from "./steps-plan-acts.js";
import { addressFacts, type PlanStepPorts, planSteps, scheduledPlans, sweepReads } from "./steps-plans.js";
import { SLOTS_PREFIX } from "./store/slots.js";
import { BUILT_STEPS, chainSteps, type Step, type StepOutcome, type Steps, type SweepContext, wake } from "./sweep.js";
import { type HealthPorts, newProbeMemo, type ProbeMemo, sweepAndTick, type TickedResult } from "./tick.js";
import { discardBatch, gapStep, pageDiscards, pageUndoneInGap } from "./upgrade-gap.js";

// Live as long as the warm process: the hour whose write probe this process already proved, and the last clean fold
// and Defend ledger it read (a cold start only costs one full read).
const memo = newProbeMemo();
const foldMemo = coreSteps.newFoldMemo();
const actMemo = act.newActMemo();
const holdMemo = newHoldMemo();
const planActMemo = newPlanActMemo();

type Environment = Readonly<Record<string, string | undefined>>;

/** What one verifier wake is built from. The handler passes the process's own; a test passes fakes of each. */
export interface VerifierWiring {
  readonly env: () => Environment;
  /** The AWS clients over the role's credentials (ports.ts `verifierAws`). A throw leaves the wake without ports. */
  readonly aws: (env: VerifierEnv, raw: Environment) => awsIo.VerifierAws;
  readonly now: () => number;
  readonly log: ObsLine;
  readonly memo: ProbeMemo;
  readonly foldMemo: coreSteps.FoldMemo;
  readonly actMemo: act.ActMemo;
  /** Each undo's grace and each confirmation key's last lookup. A test that runs one sweep may leave it out. */
  readonly holdMemo?: HoldMemo;
  /** The signed plan keys read as junk or decided. A test that runs one sweep may leave it out. */
  readonly planActMemo?: PlanActMemo;
  /** The hands' and plan steps' pauses (read-back, retry); the handler's is the timer, a test's moves its clock. */
  readonly sleep?: (ms: number) => Promise<void>;
  /** Steps a test puts in place of the built ones; every step neither built nor given is unbuilt. */
  readonly parts?: Partial<Steps>;
  /** The orders function's wake (index.orders): baked, fold, tamper and `ordersStep` only, and no tick. */
  readonly orders?: boolean;
}

/**
 * One wake: the ports over the verifier's own AWS client, the step map with baked, fold and tamper built, and the
 * health step with its tick. An environment that is refused, or a client that cannot be built (no region or
 * credentials), leaves the wake with no ports: every step then stays unbuilt, no tick is written, and the dead-man
 * pages rather than a tick claiming an ability the verifier does not have.
 */
export function verifierWake(w: VerifierWiring): Promise<TickedResult> {
  const raw = w.env();
  const read = readEnv(raw);
  let io: { readonly aws: awsIo.VerifierAws; readonly core: awsIo.CorePorts } | null = null;
  if (read.ok) {
    try {
      const aws = w.aws(read.env, raw);
      io = { aws, core: awsIo.corePorts(read.env, aws, w.now) };
    } catch {
      io = null;
    }
  }
  const facts = coreSteps.newFacts();
  let steps: Steps = BUILT_STEPS;
  let health: HealthPorts | null = null;
  if (io !== null && read.ok) {
    const { aws, core } = io;
    // The single act's steps (recover, renewals, reverts, act_requests) over the verifier's own transport.
    const planning = planningPorts(read.env, aws, core, w.now, w.log, facts);
    // Scope is checked against the latest fold on every judgement, including resumed forward work.
    let heldInventory: Promise<StandingInventory | null> | undefined;
    const inventory = () => {
      const state = facts.served;
      const cfg = state && defendConfig(state);
      if (!state || !cfg) return Promise.resolve(null);
      heldInventory ??= readStandingInventory(
        aws.s3,
        read.env.WD_STATE_BUCKET,
        core.store.root,
        state,
        cfg.scope.accounts,
        w.now(),
      );
      return heldInventory;
    };
    const ap = {
      ...awsIo.actPorts(
        read.env,
        aws,
        core,
        w.now,
        w.log,
        () => facts.config?.scope.accounts ?? [],
        w.sleep,
        () => new Set(protectedPins(facts.authority)),
        () => facts.config?.scope.clusters ?? [],
        planning.nodeGroupHash,
        planning.organization,
        (address) => {
          const guard = addressFacts(planning, facts.config?.settings ?? {});
          return guard.block_sets && !addressGuard(address, guard.guards);
        },
        () => facts.config?.settings.wardensec_node_groups,
      ),
      // Puts back and finishes what an order already did, which a pause leaves standing.
      standingScope: async () => nightScope(facts, w.now(), await inventory(), false),
    };
    const first = { env: read.env, ports: core, memo: w.foldMemo, now: w.now, log: w.log };
    const { shared, ...single } = act.actSteps(ap, facts, w.actMemo);
    // Signed plans, judged and run in step 10 after the single acts, and resumed in step 4 after reconciliation.
    const planned = planActSteps(
      {
        store: core.store,
        inputs: planning.inputs,
        planning,
        hub_account_id: read.env.WD_HUB_ACCOUNT,
        confirm: ap.confirm,
        pager: ap.pager,
        now: w.now,
        sleep: w.sleep ?? awsIo.timerSleep,
        random: Math.random,
        log: w.log,
      },
      facts,
      shared,
      w.planActMemo ?? newPlanActMemo(),
    );
    // A signed plan's follow clause, after the plans' tranches, and its confirmations after.
    let followReads: ReturnType<typeof sweepReads> | undefined;
    const follow = followParts(
      followSteps({
        store: core.store,
        intake: planning.inputs,
        reads: {
          ...awsIo.followReads(read.env, aws, w.now),
          async instance(planId, target, timeLeft) {
            if (!facts.config || identityProtected(target, new Set(protectedPins(facts.authority)))) return null;
            followReads ??= sweepReads(planning, facts.config, () => !facts.tampered && timeLeft(), facts.authority);
            return (await followReads.observe(planId, "aws.ec2.instance.isolate", target))?.observed ?? null;
          },
        },
        // No LookupEvents by event id outside an item's own session is wired: the verifier's own index confirms.
        lookup: () => Promise.resolve("unread" as const),
        now: w.now,
        log: w.log,
        closing: w.actMemo.closing,
      }),
      shared,
      facts,
    );
    const acts = {
      ...single,
      recover: chainSteps(single.recover, planned.recover),
      act_requests: chainSteps(single.act_requests, planned.act_requests, follow.act_requests),
    };
    // The hold check (re-assertion) and the CloudTrail confirmations, over the act steps' one ledger.
    const hp = { shared, iam_region: awsIo.iamRegionOf(awsIo.partitionOf(read.env)), now: w.now, log: w.log };
    const gap = { store: core.store, pager: ap.pager, now: w.now };
    const undoneInGap = (items: readonly string[]) => pageUndoneInGap(gap, facts, items);
    const held = holdSteps({ ...hp, memo: w.holdMemo ?? newHoldMemo(), undoneInGap }, facts);
    // Step 9, the night watch orders in force, over the order queues, the intake's objects and the act ledger.
    const d = { env: read.env, aws, facts, now: w.now, log: w.log, inventory };
    // The orders function folds the authority ledger again before each judgement (its fold step, built below).
    let refold: Step = () => Promise.resolve("failed");
    const standing =
      w.orders === true
        ? ordersStep({
            ...d,
            sleep: w.sleep ?? awsIo.timerSleep,
            shared: () => act.actSteps(ap, facts, w.actMemo).shared,
            refold: (c) => refold(c),
          })
        : chainSteps(
            gapStep(gap, facts),
            sweepStandingStep({ ...d, shared, sleep: w.sleep ?? awsIo.timerSleep }),
            pageDiscards(gap),
          );
    // Step 11, the response plans the console asked for and the scanner proposed, over the same store.
    const plans = planSteps(
      {
        ...planning,
        mailRefusal: async (message) => {
          await aws.sns.publish(read.env.WD_PAGER_TOPIC, message, { subject: "Warden Defend request refused" });
        },
        // Undo and renew requests are answered from the act steps' one ledger, as this sweep holds it.
        refs: async () => {
          const s = await shared.open();
          return s === null ? null : { state: s.ledger.state, entries: act.entriesNow(s), plan: (h) => s.plans.get(h) };
        },
      },
      facts,
    );
    const confirmed = { ...held, confirmations: chainSteps(held.confirmations, follow.confirmations) };
    const built = coreSteps.buildSteps(first, facts, {
      ...acts,
      ...confirmed,
      standing_orders: standing,
      ...plans,
      ...w.parts,
    });
    refold = built.fold;
    // Act mail after each step that writes a paging entry, over the same store and pager.
    steps = coreSteps.withActMail(
      built,
      act.actMailPorts(ap, facts, w.actMemo, () => mailContext(facts.served)),
    );
    // The probe assumes into the Defend accounts of the signed configuration the fold served (step 2).
    const accounts = () => facts.config?.scope.accounts ?? [];
    // The check-in the signer reads (heartbeat.ts), rewritten after each healthy sweep.
    const heartbeat = awsIo.heartbeatWriter(planning.inputs);
    health = { store: core.store, accounts, assumeObserve: core.assumeObserve, echo: core.echo, heartbeat };
  }
  if (w.orders === true) {
    const { baked, fold, tamper, standing_orders } = steps;
    const only = { ...BUILT_STEPS, baked, fold, tamper, standing_orders };
    return wake({ env: () => raw, steps: only, now: w.now, log: w.log }).then((result) => ({ result, tick: "none" }));
  }
  return sweepAndTick({ env: () => raw, steps, now: w.now, log: w.log, health, memo: w.memo });
}

/**
 * What the follow clause reads from the fold this sweep served: Defend's accounts, the signed crown-jewel accounts and
 * the live caps. Null while Defend is off, disabled or paused: no clause then admits anything. `paused` reads them under
 * a pause, for the caller that starts nothing.
 */
export function followFacts(facts: coreSteps.SweepFacts, paused = false): FollowFacts | null {
  const a = facts.authority;
  const cfg = facts.served === null ? null : defendConfig(facts.served);
  if (a === null || cfg === null || a.enablement.state !== "enabled" || (a.enablement.paused && !paused)) return null;
  const jewels = cfg.settings.crown_jewel_accounts;
  return {
    estate_accounts: new Set(cfg.scope.accounts),
    isolation_enabled:
      cfg.classes.includes("contain") &&
      !(Array.isArray(cfg.settings.raise_class) && cfg.settings.raise_class.includes("aws.ec2.instance.isolate")),
    crown_jewels: new Set(Array.isArray(jewels) ? jewels.filter((x): x is string => typeof x === "string") : []),
    limits: a.limits,
  };
}

/** The follow clause's two parts as sweep steps over the act steps' one ledger (steps-acts.ts `ActShared`). */
function followParts(
  f: ReturnType<typeof followSteps>,
  shared: act.ActShared,
  facts: coreSteps.SweepFacts,
): { readonly act_requests: Step; readonly confirmations: Step } {
  const over =
    (part: "follow" | "confirm"): Step =>
    async (ctx) => {
      // Between a release's adoption and its stack step nothing new is admitted: the events wait for the new verifier.
      const s = part === "follow" && facts.build === null ? null : await shared.open();
      if (s === null) return "ok";
      const sweep: FollowSweep = {
        ledger: s.ledger,
        hands: s.hands,
        plans: s.plans,
        entries: () => act.entriesNow(s),
        revertCtx: (c) => shared.revertCtx(s, c),
      };
      // A pause, signed or the verifier's own, admits no firing: its events are judged once Defend is resumed.
      const paused = s.ledger.state.paused !== null || facts.authority?.enablement.paused === true;
      if (part === "follow") await f.follow(sweep, ctx, followFacts(facts, paused), paused);
      else await f.confirm(sweep, ctx, followFacts(facts));
      return s.ledger.stopped ? "failed" : "ok";
    };
  return { act_requests: over("follow"), confirmations: over("confirm") };
}

/**
 * What step 9 reads from the fold this sweep served: the standing orders in force, Defend's scope and protected
 * ids, and the judge facts the verifier itself can vouch for. Null only while no fold was served: no queue is then read,
 * and its age pages. Defend unconfigured, not enabled or being removed, or the identity class off: no order is in
 * force. A pause, signed or the verifier's own, moves them to `halted`: no new firing. With `firing` false the orders
 * are read for a firing made before the pause, which recovery may finish and hold (reconcile.ts `startsBarred`).
 */
export function nightScope(
  facts: coreSteps.SweepFacts,
  nowMs: number,
  inventory?: StandingInventory | null,
  firing = true,
): night.NightScope | null {
  const a = facts.authority;
  const state = facts.served;
  if (a === null || state === null) return null;
  const cfg = defendConfig(state);
  // A signed removal pauses Defend with no pause alarm (authority.ts `defendOf`).
  const removing = a.enablement.paused && !a.alarms.includes("DEFEND_PAUSED");
  // ordersInForce has none while the fold carries no Defend configuration.
  const judging = a.enablement.state === "enabled" && !removing && a.action_classes.includes("identity");
  const t = Math.floor(nowMs / 1000) * 1000;
  const live = (judging ? ordersInForce(state, { early: t, late: t }) : []).map((o) => ({
    order: o.order,
    order_hash: o.body_sha256,
    effective_at: o.effective_at,
    reviewed_at: orderReviewedAt(o),
  }));
  const halted = firing && (a.enablement.paused || (facts.ledger?.paused ?? null) !== null);
  const jewels = cfg?.settings.crown_jewel_accounts;
  const raised = cfg?.settings.raise_class;
  const verified =
    inventory && inventory.expires >= nowMs && cfg && inventory.scope === inventoryScope(state, cfg.scope.accounts)
      ? inventory
      : null;
  // The license's `firing` operation (verifier/license.ts): a new containment by a standing order needs `defend` now.
  // The orders still drain and judge, and each fire is held `unlicensed` and paged (principle 8: the watch goes on).
  // A fold that is not healthy, or a tampered prefix, never reaches here: step 9 drains only behind the sweep's
  // effect gate (steps.ts `effectsAllowed`), so its messages wait, untouched.
  return {
    install: verified?.install ?? null,
    fire_hold: standingFireHold(a.license, t),
    defend_accounts: cfg?.scope.accounts ?? [],
    history_scope_since: cfg === null ? null : historyScopeSince(state, cfg, nowMs),
    protected_ids: protectedPins(a),
    // Night watch and managed orders both: step 9 judges each by its own subtype's evaluator.
    orders: halted ? [] : live,
    halted: halted ? live : [],
    judge: {
      crown_jewel_accounts: Array.isArray(jewels) ? jewels.filter((x): x is string => typeof x === "string") : [],
      ...(verified?.judge ?? UNREAD_INVENTORY),
      judge_class:
        Array.isArray(raised) && raised.some((x) => (FIRING_ACTIONS as readonly string[]).includes(String(x)))
          ? "critical"
          : "standard",
      plan_marks: [],
    },
  };
}

/** Step 9's ports over the verifier's own clients and the act steps' one ledger; null when that ledger is not open. */
async function nightPorts(d: {
  readonly inventory: () => Promise<StandingInventory | null>;
  readonly env: VerifierEnv;
  readonly aws: awsIo.VerifierAws;
  readonly facts: coreSteps.SweepFacts;
  readonly shared: act.ActShared;
  readonly now: () => number;
  readonly log: ObsLine;
  readonly ctx: SweepContext;
  /** The orders function's: its one queue, the pause between rewitness tries, and a fresh fold before each judgement. */
  readonly queues?: readonly intakeIo.IntakeQueue[];
  readonly sleep?: (ms: number) => Promise<void>;
  readonly refresh?: () => Promise<boolean>;
}): Promise<night.NightStepPorts | null> {
  const scope = nightScope(d.facts, d.now());
  // No order in force: the ledger is not opened, but both queues still drain, each event deleted unjudged. The rules
  // route whether or not an order exists, and an event left to the queue's one-hour retention would page orders-stalled.
  const judging = scope !== null && scope.orders.length > 0;
  const idle = !judging && !scope?.halted?.length;
  const s = idle ? null : await d.shared.open();
  if (!idle && s === null) return null;
  const store = awsIo.corePorts(d.env, d.aws, d.now).store;
  const inventory = judging ? await d.inventory() : null;
  const batch = discardBatch(d.now());
  const slotsHeld = [...(d.facts.listing ?? [])].filter((k) => k.startsWith(SLOTS_PREFIX)).length;
  const partition = awsIo.partitionOf(d.env);
  const pager = intakeIo.snsPager(d.aws.sns, d.env.WD_PAGER_TOPIC);
  // One act after another: the ledger is one chain, so its appends never race.
  const executeFiring = async (sweep: act.ActSweep, entries: readonly DefendEntry[]): Promise<void> => {
    const ctx = {
      ledger: sweep.ledger,
      hands: sweep.hands,
      now: d.now,
      mayStartEffect: d.ctx.mayStartEffect,
      allowFiring: sweep.allowFiring,
      startsBarred: sweep.startsBarred,
    };
    for (const e of entries) {
      if (actBodyOf(e) === null) continue;
      const report = await reconcile(
        ctx,
        act.entriesNow(sweep).filter((x) => x.act_hash === e.act_hash),
      );
      // A stopped ledger contained nothing: keep the message (the caller retries on a fresh tip), never log a firing.
      if (report.stopped) throw new RangeError("the ledger stopped before the firing was contained");
    }
  };
  const named = (id: string): DefendEntry[] =>
    s === null ? [] : act.entriesNow(s).filter((e) => (e.event as { event_id?: unknown } | undefined)?.event_id === id);
  return {
    queues:
      scope === null
        ? []
        : (d.queues ??
          [d.env.WD_ORDER_QUEUE, d.env.WD_ORDER_WIDE_QUEUE].map((q) =>
            intakeIo.sqsIntakeQueue(d.aws.sqs, intakeIo.queueUrlOf(q)),
          )),
    ...(d.sleep === undefined ? {} : { sleep: d.sleep }),
    ...(d.refresh === undefined ? {} : { refresh: d.refresh }),
    scope: () => nightScope(d.facts, d.now(), inventory),
    intake: boundedIntakeStore(d.aws.s3, d.env.WD_STATE_BUCKET, store.root),
    ...(partition === "aws"
      ? {
          callerHistory: awsIo.callerHistoryReader(d.env, d.aws, d.now, d.sleep),
          history: boundedIntakeStore(d.aws.historyS3, d.env.WD_STATE_BUCKET, store.root, HISTORY_MAX_BYTES),
        }
      : {}),
    lane: intakeIo.s3LaneReader(d.aws.s3, d.env.WD_STATE_BUCKET, store.root),
    iam: awsIo.iamLastUse(d.env, d.aws, d.now),
    slots: storeSlots(store, batch, slotsHeld),
    append: (draft) => (s === null ? Promise.reject(new RangeError("no ledger")) : s.ledger.append(draft)),
    ledgerStopped: () => s?.ledger.stopped ?? false,
    entriesFor: (id) => Promise.resolve(named(id)),
    drafts: night.storeDraftManifests(store),
    // ((2)): each fired target is an act on its `standing_fired` entry, executed by the act engine over the same ledger
    // and hands, behind the sweep's effect gate; recovery (step 4) continues whatever this leaves.
    act:
      s === null
        ? null
        : {
            scope: { instance_id: d.facts.served?.install?.instance_id ?? "", hub_account_id: d.env.WD_HUB_ACCOUNT },
            owner: awsIo.keyOwnerRead(d.env, d.aws, d.now),
            live: () => [...s.ledger.state.active.values()].map((a) => a.target_sha256),
            orders: () =>
              night.liveOrderActs(act.entriesNow(s), new Set([...s.ledger.state.active.values()].map((a) => a.act12))),
          },
    fired: s === null ? null : (f) => executeFiring(s, f.entries),
    recover: s === null ? null : (e) => executeFiring(s, [e]),
    alarm: async (code, count) => {
      // The count seals this drain for immediate paging. Without it the pager checks the indexed events
      // after the drain's timeout, when no further discard can join the batch.
      if (code !== "DEFEND_PAUSED") return alertNight(pager, code, d.log);
      const kept = await store.putOnce(`${batch}${count}.json`, "{}").catch(() => false);
      if (!kept) d.log.warn("defend.night.alarm", { outcome: "failed", code });
    },
    defend_role_arns: (scope?.defend_accounts ?? []).map((a) => `arn:${partition}:iam::${a}:role/${awsIo.ACT_ROLE}`),
    all_firings_per_hour: d.facts.authority?.limits.all_firings_per_hour ?? 0,
    limits: d.facts.authority?.limits ?? DEFAULT_LIMITS,
    now: d.now,
    // Thirty seconds into the sweep, half the effect window: the act steps after step 9 keep the rest.
    discard: () => d.ctx.elapsed() < 30_000,
  };
}

/** How far into its wake the orders function reads the named order queue; the effect cutoff (60 s) comes after. */
export const ORDERS_POLL_MS = 50_000;
/** Within one batch, the orders function folds the authority ledger again at most this often (a cancel's reach). */
export const REFOLD_EVERY_MS = 2_000;
/** A message it takes stays hidden for its whole timeout, so the sweep never judges one it may still be judging. */
export const ORDERS_HIDDEN_S = 120;
/** How often a batch kept by a lost undo-ledger race is judged again in the same wake, each time on a fresh tip. */
export const RACE_RETRIES = 8;

const raceBackoffMs = (attempt: number): number => Math.min(25 * 2 ** attempt, 400) + Math.floor(Math.random() * 25);
const raced = (r: night.NightReport | undefined): boolean =>
  (r?.append_failed.lost_race ?? 0) + (r?.append_failed.stopped ?? 0) > 0;

/** The listing refreshed before any ledger (re)open in this wake (steps-acts.ts `refreshLedgerListing`). */
function refreshListing(d: {
  readonly env: VerifierEnv;
  readonly aws: awsIo.VerifierAws;
  readonly facts: coreSteps.SweepFacts;
  readonly now: () => number;
}): Promise<void> {
  return act.refreshLedgerListing(awsIo.corePorts(d.env, d.aws, d.now).store, d.facts);
}

/**
 * Step 9 of the orders function (U7): the named order queue only, long polled (8 s a call, inside the client's 10 s
 * deadline, counted rather than timed) until ORDERS_POLL_MS into the wake, while an order is in force; with none it
 * reads nothing and the sweep deletes those events. Each batch is judged in a round of its own, on a ledger opened after
 * the batch arrived, so the sweep's appends while this wake waited never leave it writing on a stale tip.
 */
function ordersStep(
  d: Omit<Parameters<typeof nightPorts>[0], "ctx" | "shared" | "queues" | "refresh"> & {
    readonly shared: () => act.ActShared;
    /** The wake's fold step, run again before each judgement. */
    readonly refold: Step;
  },
): Step {
  const url = intakeIo.queueUrlOf(d.env.WD_ORDER_QUEUE);
  const take = async (wait: number, max = 10): Promise<intakeIo.IntakeMessage[]> => {
    const o = { maxNumberOfMessages: Math.max(1, Math.min(10, max)), waitTimeSeconds: wait };
    const got = await d.aws.sqs.receiveMessage(url, { ...o, visibilityTimeout: ORDERS_HIDDEN_S });
    return got.map((m) => ({ receiptHandle: m.receiptHandle, body: m.body }));
  };
  return async (ctx) => {
    let out: StepOutcome = "ok";
    const left = () => ORDERS_POLL_MS - ctx.elapsed();
    for (let empty = Math.ceil(ORDERS_POLL_MS / 8_000); empty > 0 && left() > 0 && ctx.mayStartEffect(); ) {
      if ((nightScope(d.facts, d.now())?.orders.length ?? 0) === 0) break;
      let batch: intakeIo.IntakeMessage[] | null = await take(Math.max(0, Math.min(8, Math.floor(left() / 1_000))));
      if (batch.length === 0) {
        empty--;
        continue;
      }
      // The poll may have waited eight seconds, so each batch starts on a fold of its own; a failed one is tried again.
      let folded = -Infinity;
      const refresh = async (): Promise<boolean> => {
        const at = d.now();
        if (at - folded < REFOLD_EVERY_MS) return true;
        const ok = (await d.refold(ctx).catch(() => "failed")) === "ok";
        if (ok) folded = at;
        return ok;
      };
      // Each batch is judged on the listing as it now stands, so caps count what concurrent wakes already wrote.
      await refreshListing(d);
      let pending: intakeIo.IntakeMessage[] | null = batch;
      batch = null;
      let batchOut: StepOutcome = "ok";
      for (let attempt = 0; pending !== null && pending.length > 0; attempt++) {
        const received: intakeIo.IntakeMessage[] = [];
        const deleted = new Set<string>();
        let held: intakeIo.IntakeMessage[] | null = pending;
        pending = null;
        const realDelete = intakeIo.sqsIntakeQueue(d.aws.sqs, url).delete;
        const queue: intakeIo.IntakeQueue = {
          receive: async (max) => {
            const got = held ?? (await take(0, max));
            held = null;
            received.push(...got);
            return got;
          },
          delete: (handles) => {
            for (const h of handles) deleted.add(h);
            return realDelete(handles);
          },
        };
        let report: night.NightReport | undefined;
        const ports = (c: SweepContext) => nightPorts({ ...d, shared: d.shared(), ctx: c, queues: [queue], refresh });
        const r = await night.nightWatchStep(ports, (x) => {
          report = x;
          logNight(d.log, x);
        })(ctx);
        batchOut = r;
        const undeleted = received.filter((m) => !deleted.has(m.receiptHandle));
        // A lost ledger race keeps its messages for this wake, not for the queue's timeout: judged again above on a
        // fresh ledger and a refreshed listing, after a jittered pause, while this wake still has time to act.
        if (undeleted.length === 0 || !raced(report) || attempt + 1 >= RACE_RETRIES) break;
        if (left() <= 0 || !ctx.mayStartEffect()) break;
        await refreshListing(d);
        await d.sleep?.(raceBackoffMs(attempt));
        pending = undeleted;
      }
      if (batchOut !== "ok") out = batchOut;
    }
    return out;
  };
}

type RetainedMessage = intakeIo.IntakeMessage & {
  readonly del: (handles: readonly string[]) => Promise<number>;
};

/**
 * Step 9 of the one-minute sweep: the same drain as the orders function, over both order queues. A batch kept by a
 * lost undo-ledger race is judged again in this sweep: the shared ledger is reopened on the stored tip, the listing
 * refreshed, and the undeleted messages presented again, bounded by the sweep's effect gate and RACE_RETRIES.
 */
function sweepStandingStep(
  d: Omit<Parameters<typeof nightPorts>[0], "ctx" | "queues" | "refresh" | "sleep"> & {
    readonly sleep: (ms: number) => Promise<void>;
  },
): Step {
  return async (ctx) => {
    let retained: RetainedMessage[] | null = null;
    let out: StepOutcome = "ok";
    for (let attempt = 0; attempt < RACE_RETRIES; attempt++) {
      const received: RetainedMessage[] = [];
      const deleted = new Set<string>();
      const track = (q: intakeIo.IntakeQueue): intakeIo.IntakeQueue => ({
        receive: async (max) => {
          const got = await q.receive(max);
          for (const m of got) received.push({ ...m, del: q.delete });
          return got;
        },
        delete: (handles) => {
          for (const h of handles) deleted.add(h);
          return q.delete(handles);
        },
      });
      let held: RetainedMessage[] | null = retained;
      retained = null;
      const queues: intakeIo.IntakeQueue[] =
        held === null
          ? [d.env.WD_ORDER_QUEUE, d.env.WD_ORDER_WIDE_QUEUE].map((q) =>
              track(intakeIo.sqsIntakeQueue(d.aws.sqs, intakeIo.queueUrlOf(q))),
            )
          : [
              {
                receive: () => {
                  const got = held ?? [];
                  held = null;
                  received.push(...got);
                  return Promise.resolve(got.map((m) => ({ receiptHandle: m.receiptHandle, body: m.body })));
                },
                delete: async (handles) => {
                  const byDel = new Map<RetainedMessage["del"], string[]>();
                  for (const h of handles) {
                    deleted.add(h);
                    const src = received.find((m) => m.receiptHandle === h);
                    if (src !== undefined) byDel.set(src.del, [...(byDel.get(src.del) ?? []), h]);
                  }
                  let n = 0;
                  for (const [del, hs] of byDel) n += await del(hs);
                  return n;
                },
              },
            ];
      let report: night.NightReport | undefined;
      const { sleep: _retrySleep, ...portsD } = d;
      out = await night.nightWatchStep(
        (c) => nightPorts({ ...portsD, ctx: c, queues }),
        (x) => {
          report = x;
          logNight(d.log, x);
        },
      )(ctx);
      const undeleted = received.filter((m) => !deleted.has(m.receiptHandle));
      if (undeleted.length === 0 || !raced(report) || attempt + 1 >= RACE_RETRIES) break;
      if (!ctx.mayStartEffect()) break;
      // The listing before the reopen builds: the next round counts live from the reopened tip's exact entries.
      await refreshListing(d);
      await d.shared.reopen().catch(() => null);
      await d.sleep(raceBackoffMs(attempt));
      retained = undeleted;
    }
    return out;
  };
}

/** The closed alarms a drain raised beside its pages: one fixed ALERT per code per sweep, never a name. */
const ALARM_WORDS: Readonly<Record<Exclude<OrderAlarm, "DEFEND_PAUSED">, string | null>> = {
  // A held firing is paged from the act mail cursor.
  DEFEND_ORDER_HELD: null,
  DEFEND_IDENTITY_SPOOFED: "A call claimed to be Defend's own and was not. Night watch judged it as anyone's.",
  DEFEND_WITNESS_CAPPED: "Night watch reached its evidence limit before it could verify a fan-out.",
};

async function alertNight(pager: PagerTopic, code: keyof typeof ALARM_WORDS, log: ObsLine): Promise<void> {
  const words = ALARM_WORDS[code];
  if (words === null) return;
  const sent = await publishMail(pager, { subject: `Warden ALERT ${code}`, text: `ALERT\n${words}\n${code}` });
  if (sent !== "ok") log.warn("defend.night.alarm", { outcome: "failed", code });
}

/** Step 9's one line per sweep: counts and closed codes only. */
function logNight(log: ObsLine, r: night.NightReport): void {
  if (r.received > 0) log[r.failed > 0 || r.alarms.length > 0 ? "warn" : "info"]("defend.standing.drained", { ...r });
}

function wiring(): VerifierWiring {
  return {
    env: processEnv,
    aws: awsIo.verifierAws,
    now: Date.now,
    log: obsLine({ component: "verifier" }),
    memo,
    foldMemo,
    actMemo,
  };
}

/** The Lambda entry. Both arguments are ignored on purpose: a wake carries no instruction. */
export async function handler(_event?: unknown, _context?: unknown): Promise<void> {
  await verifierWake({ ...wiring(), holdMemo, planActMemo });
}

/**
 * The fourth function's entry (wardensec-defend-orders, Handler index.orders), woken by the order rule beside its queue:
 * a standing order's firing is judged and acted on within seconds of its event reaching the hub, not at the next
 * sweep. Same zip, role and closed graph; it runs only `ordersStep` behind baked, fold and tamper, and the payload is
 * never read.
 */
export async function orders(_event?: unknown, _context?: unknown): Promise<void> {
  await verifierWake({ ...wiring(), orders: true });
}

// The verifier intake's warm state: the lane objects already read, and its own last clean fold.
const intakeMemo = { lane: new LaneIds() };
const intakeFoldMemo = coreSteps.newFoldMemo();
const historySessions: awsIo.HistorySessions = new Map();

/**
 * The intake's ports over the verifier's own clients: the intake queue, the intake's own prefix and the lane under the
 * state bucket, the pager topic, and Defend's scope from a fold of its own. The scope is the signed configuration's
 * accounts only while that fold is healthy; otherwise null, and the intake files nothing as in scope.
 */
export function intakePorts(
  env: VerifierEnv,
  aws: awsIo.VerifierAws,
  now: () => number,
  log: ObsLine,
  fm: coreSteps.FoldMemo,
) {
  const core = awsIo.corePorts(env, aws, now);
  let held: ReturnType<typeof coreSteps.foldAuthority> | undefined;
  const fold = () => (held ??= coreSteps.foldAuthority({ env, ports: core, memo: fm, now, log }, false));
  return {
    fold,
    root: core.store.root,
    queue: intakeIo.sqsIntakeQueue(aws.sqs, intakeIo.queueUrlOf(env.WD_INTAKE_QUEUE)),
    store: boundedIntakeStore(aws.s3, env.WD_STATE_BUCKET, core.store.root),
    lane: intakeIo.s3LaneReader(aws.s3, env.WD_STATE_BUCKET, core.store.root),
    pager: intakeIo.snsPager(aws.sns, env.WD_PAGER_TOPIC),
    async scope() {
      const r = await fold();
      if (!r.ok || r.view.health !== "healthy" || r.config === null) return null;
      return { accounts: new Set(r.config.scope.accounts) };
    },
  };
}

/**
 * The second function's entry (wardensec-defend-intake, Handler index.intake). Same zip, same closed graph, same
 * role. A client that cannot be built leaves the run without ports: it reads nothing, deletes nothing, and the queue's
 * age pages (wardensec-defend-intake-backlog).
 */
export async function intake(_event?: unknown, _context?: unknown): Promise<void> {
  await intakeRun(
    processEnv,
    (env) => awsIo.verifierAws(env, processEnv()),
    Date.now,
    obsLine({ component: "verifier" }),
  );
}

/**
 * One intake run, then the creator digests night watch's baselines read (night-baseline.ts), folded from the index
 * objects the intake wrote. A fold that fails says so and is retried by the next run.
 */
export async function intakeRun(
  env: () => Environment,
  aws: (env: VerifierEnv) => awsIo.VerifierAws,
  now: () => number,
  log: ObsLine,
  remaining = 60_000,
): Promise<void> {
  // The deployed intake has a fixed 60 s timeout. Leave 20 s outside the history budget.
  const deadline = now() + Math.min(40_000, Math.max(0, remaining - 20_000));
  const used: { env?: VerifierEnv; clients?: awsIo.VerifierAws; ports?: ReturnType<typeof intakePorts> } = {};
  const result = await intakeIo.intakeWake({
    env,
    ports: (e): intakeIo.IntakePorts | null => {
      try {
        used.env = e;
        used.clients = aws(e);
        used.ports = intakePorts(e, used.clients, now, log, intakeFoldMemo);
        return used.ports;
      } catch {
        return null;
      }
    },
    memo: intakeMemo,
    log,
    now,
  });
  const { ports, clients, env: e } = used;
  if (ports === undefined || clients === undefined || e === undefined) return;
  const outcome = await foldCreators(ports.store, now());
  if (outcome !== "ok") log.warn("defend.intake.creators", { outcome });
  const fold = await ports.fold().catch(() => null);
  if (
    !fold?.ok ||
    fold.config === null ||
    fold.served === null ||
    fold.view.enablement.state !== "enabled" ||
    fold.view.health !== "healthy" ||
    awsIo.partitionOf(e) !== "aws" ||
    !result?.drained ||
    result.outcome !== "ok" ||
    deadline - now() < HISTORY_VISIT_MS
  )
    return;
  await sweepCreatorHistory({
    accounts: fold.config.scope.accounts,
    scopeSince: historyScopeSince(fold.served, fold.config, now()),
    store: boundedIntakeStore(clients.historyS3, e.WD_STATE_BUCKET, ports.root, HISTORY_MAX_BYTES),
    read: awsIo.creationHistoryReader(e, clients, now, historySessions),
    deadline,
    now,
    sleep: awsIo.timerSleep,
  });
}

/** Both entries observe through the same scoped sessions. Only the act sweep adds the mail and undo ports. */
function planningPorts(
  env: VerifierEnv,
  aws: awsIo.VerifierAws,
  core: awsIo.CorePorts,
  now: () => number,
  log: ObsLine,
  facts: Pick<coreSteps.SweepFacts, "served">,
): PlanStepPorts {
  const partition = awsIo.partitionOf(env);
  return {
    store: core.store,
    assume: async (input) => (await aws.sts.assumeRole(input)).credentials,
    iam: aws.iamReadAs,
    ec2: aws.ec2As,
    waf: aws.wafAs,
    roleConsumers: awsIo.followReads(env, aws, now).roleConsumers,
    organization: () => {
      const pin = facts.served?.install_records.params.find((row) => row.stack === "hub" && row.name === "OrgId");
      const id = pin?.shown;
      return id && /^o-[a-z0-9]{10,32}$/.test(id) && createHash("sha256").update(id).digest("hex") === pin.value_sha256
        ? id
        : null;
    },
    // The sweep loads the signed install record after wiring the ports. Resolve its pin at read time.
    nodeGroupHash: () =>
      facts.served?.install_records.params.find((row) => row.stack === "cluster" && row.name === "NodeGroupName")
        ?.value_sha256,
    kube: aws.kubeAs,
    entry: aws.entryAs,
    bucket: aws.bucketAs,
    asg: aws.asgAs,
    ecs: aws.ecsAs,
    listener: aws.listenerAs,
    inputs: boundedIntakeStore(aws.s3, env.WD_STATE_BUCKET, core.store.root),
    instance: env.WD_INSTALL_ID,
    hub_account_id: env.WD_HUB_ACCOUNT,
    partition,
    iam_region: awsIo.iamRegionOf(partition),
    own_addresses: [env.WD_DEFEND_EIP],
    now,
    log,
    ...(env.WD_HOSTING === undefined ? {} : { hosting: env.WD_HOSTING }),
  };
}

/** The plan schedule has no action steps. Check the same pinned fold and version history before planning. */
export async function plan(_event?: unknown, _context?: unknown): Promise<void> {
  const { now, log, env: environment, aws: clients } = wiring();
  const deadline = now() + PLAN_WAKE_BUDGET_MS;
  const raw = environment();
  const read = readEnv(raw);
  if (!read.ok || !coreSteps.bakedIntact()) return;
  try {
    const { env } = read;
    const aws = clients(env, raw);
    const ports = awsIo.corePorts(env, aws, now);
    const first = { env, ports, memo: foldMemo, now, log };
    const facts = coreSteps.newFacts();
    // The schedule checks plan versions at the case and key being read. The act sweep still audits all plans.
    const prefixes = coreSteps.TAMPER_PREFIXES.filter((p) => p !== "defend/plans/");
    if (
      (await coreSteps.foldStep(first, facts)()) !== "ok" ||
      facts.authority?.enablement.state !== "enabled" ||
      facts.authority.enablement.paused ||
      (await coreSteps.tamperStep(first, facts, prefixes)()) !== "ok"
    )
      return;
    await planWake(
      scheduledPlans(planningPorts(env, aws, ports, now, log, facts), facts, () => now() < deadline),
      now,
    );
  } catch {
    log.warn("defend.plan.answered", { outcome: "unread" });
  }
}
