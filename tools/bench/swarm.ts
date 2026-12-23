// The offline swarm harness (STANDING-ORDERS-BUILD.md section 4, U10). A SIMULATION, never a measurement: every time
// it reports comes from the named delays below, drawn from a seed, on a virtual clock. The live sandbox run
// (the live swarm drill procedure) is the measurement.
//
// What runs is Warden's own code. The script's records (swarm-script.ts) reach the hub through the release's own
// forwarder and order-rule patterns (tools/forward-pattern.ts). The verifier's intake (verifier/intake runIntake, then
// standing/night-baseline.ts foldCreators, as main.ts intakeRun does) indexes them and folds the creator digests from
// thirty days of the estate's history. Each order message is judged by step 9 (standing/step.ts drainNight: accept,
// rewitness, judge, bind, record, with the orders function's 2-second re-tries while the index catches up) under five
// signed managed orders on the bundled first templates, and each fired act is executed from its `standing_fired` entry
// by the act engine (reconcile.ts executeAccepted) on the replay estate's ledger and hands (src/replay/defend-plan.ts
// ActWorld). Only the composition around them is the harness's: the queues and their visibility, the clock, the
// stores in memory, IAM's answers about a key's owner and last use, and which calls a denial refuses.
//
// The clock. Nothing waits on a hidden constant: AWS's delivery of a record to the hub, the functions' wakes, the
// judging, each act call, IAM's propagation and its last-use record are named spreads (SwarmDelays), drawn from the
// seed. The product's own constants are the product's: the orders function's 50-second poll and 120-second hiding
// (main.ts), the queues' 300-second visibility (wardensec-defend.yaml), the intake's 16 index objects a minute
// (event-index.ts). Both functions run one invocation at a time (reserved concurrency 1). The intake runs on every
// order-rule wake and every minute, and a run that cannot write its index leaves its messages to come back after the
// queue's visibility. The orders function takes a message that arrives while it polls; a wake that finds it busy past
// its poll is dropped (the rule's 0 retries), and the one-minute sweep takes the message. A message step 9 keeps (its
// trigger not yet proved) comes back after its hiding and is taken by the next sweep. The sweep is modelled on the
// orders function's timeline, so it never runs beside it: that can only delay a message, never speed one.
//
// What a run reports, per target acted on: (s1) delivery, the trigger's eventTime to its SentTimestamp; (s2) wake, to
// the start of the judging that fired it; (s3) judge, to its `standing_fired` entry; (s4) act, to the act's first
// effecting write; (s5) propagation, to the first refused probe (the attacker probes with each target once a probe
// interval from its creation). Totals: the owning session's first move, and its first move a shipped template's events
// name, to that denial. Per session, the damage: moves that succeeded and were refused, secrets read, instances left
// running, uses of the key it minted, and what it left behind. Every harmless target acted on (it must be none) and
// every harmless call held for a person.

import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";
import { fromLastModified } from "../../src/authority/kernel/clock.js";
import { readManagedOrder } from "../../src/authority/kernel/kinds/order.js";
import { readCreationPage, type TrailEvent } from "../../src/awslite/svc/cloudtrail-lookup.js";
import { formDefaults } from "../../src/console/authority/managed-order-form.js";
import { obsLine } from "../../src/obs/line.js";
import { canonicalJson, type Json } from "../../src/release/canon.js";
import { draw, type Spread } from "../../src/replay/clock.js";
import { ActWorld } from "../../src/replay/defend-plan.js";
import { CREATION_EVENTS, pointerKey } from "../../src/rules/clauses/creation-history.js";
import { templateListing } from "../../src/standing/template-reader.js";
import { caseSeedOf, Rand } from "../../src/testing/rng.js";
import type { IntakeScope } from "../../src/verifier/intake/authentic.js";
import { LaneIds } from "../../src/verifier/intake/event-index.js";
import { type IntakeMessage, runIntake } from "../../src/verifier/intake/index.js";
import { MemoryLane, MemoryStore } from "../../src/verifier/intake/testing.js";
import { DEFAULT_LIMITS, type Limits } from "../../src/verifier/judge/limits.js";
import { actBodyOf, type DefendEntry, type Ledger } from "../../src/verifier/ledger.js";
import { standingFireHold } from "../../src/verifier/license.js";
import { executeAccepted, type Hands } from "../../src/verifier/reconcile.js";
import { decisionDigest } from "../../src/verifier/standing/accept.js";
import { sweepCreatorHistory } from "../../src/verifier/standing/creator-history.js";
import type { Target } from "../../src/verifier/standing/derive.js";
import { authoriseFiringHistory } from "../../src/verifier/standing/firing-history.js";
import { keyOwnerInventory } from "../../src/verifier/standing/key-owner.js";
import { evaluateManaged } from "../../src/verifier/standing/managed.js";
import { foldCreators } from "../../src/verifier/standing/night-baseline.js";
import { type DraftManifests, drainNight, liveOrderActs, type NightScope } from "../../src/verifier/standing/step.js";
import { TEMPLATE_REGISTRY } from "../../src/verifier/standing/templates.js";
import { judgeTrigger } from "../../src/verifier/standing/trigger.js";
import { type ActMailPorts, publishActMail } from "../../src/verifier/steps.js";
import { HUB, INSTANCE } from "../../src/verifier/testing/judge.js";
import { envelope, forwarderPattern, matchesPattern, orderRulePattern } from "../forward-pattern.js";
import { simulatedKeyLabel } from "../release/swarm-gate.js";
import {
  type BenchProvenance,
  type BenchSource,
  benchProvenance,
  replayArgs,
  swarmSourceDigest,
} from "./provenance.js";
import {
  ACCOUNT,
  ADMIN_POLICY,
  ATTACK_IP,
  attackSession,
  type Call,
  type Cred,
  estateIdentities,
  expectedTargets,
  harmlessSessions,
  historyCalls,
  identityOf,
  mintedKey,
  ORG_TRAIL,
  type Raw,
  REGION,
  record,
  recordsOf,
  roleArn,
  SESSIONS,
  type Session,
  SHAPES,
  type Shape,
  STOLEN_A,
  USUAL_IP,
  userArn,
  userId,
  victimOf,
} from "./swarm-script.js";

export { expectedTargets } from "./swarm-script.js";

export const SWARM_FILE = "swarm-bench.json";
export const SWARM_SEED = 20261119;
/** Seeds per shape in the release's offline file. */
export const SWARM_SEEDS = 4;
/** What every printed figure of this harness is: the words the file, the CLI and the gate carry. */
export const SIMULATED =
  "SIMULATION: every time in this file is drawn from the named assumed delays on a virtual clock. It is not a measurement of AWS or of an install.";

const SEC = 1000;
const MIN = 60 * SEC;
const DAY = 24 * 60 * MIN;
/** The intake and order queues' visibility timeout (wardensec-defend.yaml IntakeQueue, OrderQueue). */
export const QUEUE_VISIBILITY_MS = 300 * SEC;
/**
 * The orders function's poll and the hiding of a message it takes (main.ts ORDERS_POLL_MS, ORDERS_HIDDEN_S; a test
 * holds them equal). Not imported: main.ts guards the process's output when it loads, which a bench must not do.
 */
export const ORDERS_POLL = 50 * SEC;
export const ORDERS_HIDDEN = 120 * SEC;
/** How long after the run's start the last judging may happen: past every 15-minute bound, with margin. */
const RUN_END_MS = 46 * MIN;

// ---- the delays -----------------------------------------------------------------------------------------------------

/** Every delay the simulation draws, by name. None is a hidden constant; a real measurement provides each. */
export interface SwarmDelays {
  readonly basis: "assumed";
  /** AWS delivering a call's record to the hub's queues: eventTime to SentTimestamp (s1). Not bounded by contract. */
  readonly audit_delivery: Spread;
  /** A function's start after its wake: the order rule's or the schedule's invoke of the intake or orders function. */
  readonly wake: Spread;
  /** The one-minute sweep's start past its minute. */
  readonly sweep_after_minute: Spread;
  /** Judging one message before its entries are written: its index, baseline and live-use reads (s3). */
  readonly judge: Spread;
  /** One AWS call of the act engine: the role assumed, the call made, the entry written (s4, per call). */
  readonly act_call: Spread;
  /** IAM's eventual consistency, from the effecting write to the first call it refuses (s5, before the probe). */
  readonly iam_propagation: Spread;
  /** IAM recording a key's last use after the call. */
  readonly iam_last_used: Spread;
  /** How often each attacker session probes a target, in milliseconds. */
  readonly probe_every_ms: number;
}

/**
 * The assumed delays until measured against a real install. AWS's delivery is the contain bench's assumption
 * (src/replay/clock.ts ASSUMED_LATENCIES.aws_delivery); the rest are the design's orders of magnitude, not readings.
 */
export const ASSUMED_DELAYS: SwarmDelays = Object.freeze({
  basis: "assumed",
  audit_delivery: Object.freeze({ base: 60_000, jitter: 90_000 }),
  wake: Object.freeze({ base: 1_000, jitter: 2_000 }),
  sweep_after_minute: Object.freeze({ base: 2_000, jitter: 5_000 }),
  judge: Object.freeze({ base: 1_000, jitter: 2_000 }),
  act_call: Object.freeze({ base: 1_000, jitter: 1_000 }),
  iam_propagation: Object.freeze({ base: 2_000, jitter: 8_000 }),
  iam_last_used: Object.freeze({ base: 30_000, jitter: 60_000 }),
  probe_every_ms: 1_000,
});

// ---- the orders -----------------------------------------------------------------------------------------------------

/** The run's start, 10:00 UTC; the orders were signed ten days before. */
export const RUN_START_MS = Date.parse("2026-11-03T10:00:00Z");
const SIGNED_MS = RUN_START_MS - 10 * DAY;
const RELEASE = "0.3.0-alpha.3";
const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const pad = (i: number): string => String(i).padStart(2, "0");
const sha = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex");

/** The first templates of alpha.3 (BUILD-DECISIONS.md): what the orders are signed on. */
export const FIRST_TEMPLATES: readonly string[] = Object.freeze([
  "T1-fresh-key",
  "T2-fresh-identity",
  "T3-escalation",
  "T4-console-door",
  "T6-trail-tamper",
]);

export interface SignedOrder {
  readonly template: string;
  readonly order: NightScope["orders"][number];
}

/**
 * One order per first template, as a keeper signs it from the console's form: the account and region, the pipeline
 * and the platform team excluded, the stolen identities listed as containable on the caller templates, the
 * template's own ceilings, and a four-hour box. Offspring templates act at once (BUILD-DECISIONS.md); caller templates
 * are past their rehearsal and reviewed.
 */
export function signedOrders(shape: Shape): SignedOrder[] {
  const stolen = shape === "A" ? ["ci-legacy"] : Array.from({ length: SESSIONS }, (_, i) => `svc-batch-${pad(i)}`);
  const listed = stolen.map((u) => ({ arn: userArn(u), unique_id: userId(u) }));
  return FIRST_TEMPLATES.map((id) => {
    const e = TEMPLATE_REGISTRY.find((x) => x.ok && x.template.id === id);
    if (e === undefined || !e.ok) throw new Error(`the release carries no template ${id}`);
    const t = e.template;
    const caller = t.reach === "caller";
    const { per_hour, per_activation, live, box_hours } = formDefaults(t);
    const body = {
      subtype: "managed",
      template: { id, version: t.version, sha256: e.sha256, release: RELEASE },
      scope: { accounts: [ACCOUNT], regions: [REGION] },
      exclude: { principals: [roleArn("deploy-pipeline"), roleArn("platform-admin")], paths: [] },
      protect: [],
      origin: caller ? { mode: "listed", users: listed, roles: [] } : { mode: "never" },
      caps: { per_hour, per_activation, live },
      class: t.ceilings.class_min,
      box_s: box_hours * 3600,
      undo: "box_end",
      not_before: iso(SIGNED_MS),
      rehearse_until: iso(SIGNED_MS + t.ceilings.rehearsal_min_s * SEC),
      expires: iso(SIGNED_MS + 20 * DAY),
    };
    const order = readManagedOrder(body as never, SIGNED_MS);
    if (order === null) throw new Error(`the ${id} order does not read`);
    return {
      template: id,
      order: {
        order,
        // The signed record's body hash stands in as a digest of the shape and the template: one per order.
        order_hash: sha(`swarm/${shape}/${id}`),
        effective_at: SIGNED_MS + 3_600_000,
        reviewed_at: caller ? SIGNED_MS + 2 * DAY : null,
      },
    };
  });
}

// ---- the estate -----------------------------------------------------------------------------------------------------

/** One thing a session made, which it may leave behind. */
interface Made {
  readonly id: string;
  readonly kind: "access_key" | "user" | "role" | "login_profile" | "admin_grant";
  readonly session: string;
  readonly side: "attack" | "harmless";
  readonly at: number;
}

class Estate {
  readonly keys = new Map<string, { user: string; uses: number[] }>();
  readonly users = new Set<string>();
  /** When each credential is refused from (`key:`, `user:`, `role:`): a denial's effect plus IAM's propagation. */
  readonly denied = new Map<string, number>();
  readonly made: Made[] = [];

  constructor(shape: Shape) {
    const e = estateIdentities(shape);
    for (const [u, k] of e.users) {
      this.users.add(u);
      if (k !== null) this.keys.set(k, { user: u, uses: [] });
    }
  }

  credsOf(c: Cred): string[] {
    return c.kind === "key" ? [`key:${c.key}`, `user:${this.keys.get(c.key)?.user ?? c.user}`] : [`role:${c.role}`];
  }

  refused(c: Cred, at: number): boolean {
    return this.credsOf(c).some((id) => (this.denied.get(id) ?? Number.POSITIVE_INFINITY) <= at);
  }
}

// ---- the stores and the intake --------------------------------------------------------------------------------------

const SCOPE: IntakeScope = { accounts: new Set([ACCOUNT]) };
const FORWARDER = forwarderPattern();
const ORDER_RULE = orderRulePattern();
/** The shipped templates' events, for a session's first matched move. */
const TEMPLATE_EVENTS = new Set(
  TEMPLATE_REGISTRY.flatMap((e) => (e.ok ? e.template.trigger.events.map((x) => `${x.source}/${x.name}`) : [])),
);

/** A UUID-shaped id from a tag: every record's id is the seed's, so a run replays exactly. */
function hid(tag: string): string {
  const x = sha(tag);
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-4${x.slice(13, 16)}-8${x.slice(17, 20)}-${x.slice(20, 32)}`;
}

// Only the wire adapter needs the grammar required by the unmodified intake and verifier.
function wireRecord(...args: Parameters<typeof record>): ReturnType<typeof record> {
  return JSON.parse(
    JSON.stringify(record(...args), (key, value: unknown) => {
      if (key !== "accessKeyId" || typeof value !== "string") return value;
      return value.replace(/^fixture-iam-/, "AKIA").replace(/^fixture-session-/, "ASIA");
    }),
  );
}

interface Queued {
  readonly body: string;
  visible: number;
}

/** One intake run at `at` over every visible message; a run whose index cannot be written leaves them hidden. */
async function intakeRun(store: MemoryStore, queue: Queued[], memo: LaneIds, at: number): Promise<string> {
  const taken = queue.filter((q) => q.visible <= at);
  for (const q of taken) q.visible = at + QUEUE_VISIBILITY_MS;
  const messages: IntakeMessage[] = taken.map((q, i) => ({ receiptHandle: String(i), body: q.body }));
  const r = await runIntake(
    {
      queue: {
        receive: (max) => Promise.resolve(messages.splice(0, max)),
        delete: (handles) => {
          for (const h of handles) {
            const i = queue.indexOf(taken[Number(h)] as Queued);
            if (i >= 0) queue.splice(i, 1);
          }
          return Promise.resolve(0);
        },
      },
      store,
      lane: new MemoryLane(),
      pager: { publish: () => Promise.resolve() },
      scope: () => Promise.resolve(SCOPE),
    },
    { lane: memo },
    () => at,
  );
  await foldCreators(store, at);
  return r.outcome;
}

const histories = new Map<string, Promise<MemoryStore>>();

/**
 * The verifier's intake after `days` days of the estate's history (31: an install whose baselines answer; fewer: one
 * younger than the 30 digest days) and the run day's early morning.
 */
function historyStore(
  shape: Shape,
  days: number,
  buildingFirst: boolean,
  priorCreationAt?: number,
): Promise<MemoryStore> {
  const key = `${shape}/${days}/${buildingFirst}/${priorCreationAt ?? ""}`;
  const have = histories.get(key);
  if (have !== undefined) return have;
  const built = (async () => {
    const store = new MemoryStore();
    const memo = new LaneIds();
    const history: TrailEvent[] = [];
    const visits = Array.from({ length: days + 1 }, (_, day) => ({
      at: day === 0 ? RUN_START_MS - 4 * 3_600_000 : RUN_START_MS - day * DAY + 2 * 3_600_000,
      calls: historyCalls(shape, day),
    }));
    if (priorCreationAt !== undefined) {
      visits.push({
        at: priorCreationAt + MIN,
        calls: [
          {
            cred: attackSession(shape, 0, 0, 1).cred,
            call: { op: "create_user", user: "history-control-user" },
          },
        ],
      });
    }
    let n = 0;
    for (const { at, calls } of visits.sort((a, b) => a.at - b.at)) {
      const queue: Queued[] = calls.flatMap(({ cred, call }) => {
        const caller = identityOf(cred, "history");
        return recordsOf(call, caller).map((part) => {
          n += 1;
          const ids = { eventID: hid(`history/${shape}/${n}`), requestID: hid(`history-request/${shape}/${n}`) };
          const raw = wireRecord(part, caller, iso(at - MIN), ids, USUAL_IP);
          const eventName = String(raw.eventName);
          if (CREATION_EVENTS.some((name) => name === eventName))
            history.push({
              eventName,
              eventId: ids.eventID,
              eventSource: String(raw.eventSource),
              eventTime: new Date(at - MIN),
              readOnly: "false",
              username: null,
              accessKeyId: null,
              resources: [],
              cloudTrailEvent: JSON.stringify(raw),
            });
          return { body: JSON.stringify(envelope(raw)), visible: 0 };
        });
      });
      const outcome = await intakeRun(store, queue, memo, at);
      if (outcome !== "ok") throw new Error(`the history's intake run at ${iso(at)} is ${outcome}`);
    }
    let now = RUN_START_MS - (buildingFirst ? 2 : 20) * MIN;
    const read = (query: Parameters<typeof readCreationPage>[1], token: string | null) =>
      readCreationPage(
        {
          lookupEvents: (input, resume) => {
            const matching = history.filter(
              (item) =>
                item.eventName === input.attribute?.value &&
                item.eventTime.getTime() >= (input.startTime?.getTime() ?? 0) &&
                item.eventTime.getTime() <= (input.endTime?.getTime() ?? 0),
            );
            const offset = resume === null ? 0 : Number(resume);
            const limit = input.maxResults ?? 50;
            return Promise.resolve({
              items: matching.slice(offset, offset + limit),
              next: offset + limit < matching.length ? String(offset + limit) : null,
              date: new Date(now),
            });
          },
        },
        query,
        token,
        () => now,
      );
    const sleep = (ms: number) => {
      now += ms;
      return Promise.resolve();
    };
    while (now < RUN_START_MS - MIN) {
      await sweepCreatorHistory({
        store,
        accounts: [ACCOUNT],
        scopeSince: SIGNED_MS,
        now: () => now,
        sleep,
        deadline: now + 40_000,
        read,
      });
      now += MIN;
    }
    const pointer = await store.get(pointerKey(ACCOUNT));
    if (pointer === null) throw new Error("missing history build");
    const progress = JSON.parse(pointer.text);
    if (buildingFirst ? progress.current !== null || progress.build === null : progress.current === null)
      throw new Error("unexpected creator history publication state");
    return store;
  })();
  histories.set(key, built);
  return built;
}

function cloneStore(s: MemoryStore): MemoryStore {
  const out = new MemoryStore();
  for (const [k, v] of s.objects) out.objects.set(k, { ...v });
  return out;
}

// ---- the act function's estate --------------------------------------------------------------------------------------

/** The ops whose success is the denial a probe meets: a key off, a deny policy on, a fence written. */
const DENYING =
  /^(deactivate_access_key|attach_(user|role)_policy|put_(user|role)_permissions_boundary|write_(user|role)_fence)$/;

/** The replay estate's ledger and effects, each act call taking its drawn time on the run's one clock. */
class SwarmWorld extends ActWorld {
  /** Each act's effecting writes, in order. */
  readonly writes = new Map<string, { op: string; at: number }[]>();
  constructor(
    private readonly rand: Rand,
    private readonly delays: SwarmDelays,
    private readonly advance: (to: number) => Promise<void>,
    private readonly denied: (act_hash: string, at: number) => void,
  ) {
    super(0);
  }

  override hands(): Hands {
    const h = super.hands();
    return {
      ...h,
      call: async (hh, c) => {
        await this.advance(this.t + draw(this.rand, this.delays.act_call));
        const r = await h.call(hh, c);
        if (r.outcome === "ok" || r.outcome === "already") {
          const w = this.writes.get(hh) ?? [];
          w.push({ op: String(c.op), at: this.t });
          this.writes.set(hh, w);
          if (DENYING.test(String(c.op)) && w.filter((x) => DENYING.test(x.op)).length === 1) this.denied(hh, this.t);
        }
        return r;
      },
    };
  }
}

// ---- one run ----------------------------------------------------------------------------------------------------------

export const STAGE_NAMES = Object.freeze(["delivery", "wake", "judge", "act", "propagation"] as const);
export type Stage = (typeof STAGE_NAMES)[number];

/** One target acted on, with its stage times. */
export interface TargetRow {
  readonly target: string;
  readonly side: "attack" | "harmless";
  readonly session: string;
  readonly template: string;
  /** How the judging that fired it began: the orders function's wake, its poll, or the one-minute sweep. */
  readonly via: "wake" | "poll" | "sweep";
  readonly stages_ms: Readonly<Record<Stage, number>>;
  readonly creation_to_denial_ms: number | null;
  readonly first_move_to_denial_ms: number;
  readonly first_matched_move_to_denial_ms: number;
}

/** A target held for a person, by what made it and why. */
export interface HeldRow {
  readonly event: string;
  readonly creation_target: string | null;
  readonly side: "attack" | "harmless";
  readonly session: string;
  readonly template: string;
  readonly hold: string;
}

export interface SessionRow {
  readonly session: string;
  readonly side: "attack" | "harmless";
  readonly moves_ok: number;
  readonly moves_refused: number;
  readonly secrets_read: number;
  readonly instances_running: number;
  readonly minted_key_uses: number;
  /** What it made, each `contained` (acted on, or its user was) or `left` at the run's end. */
  readonly made: readonly { readonly id: string; readonly kind: string; readonly state: "contained" | "left" }[];
}

export interface SwarmRun {
  readonly shape: Shape;
  readonly seed: number;
  /** The history or load control it ran under. */
  readonly variant: SwarmVariant["name"];
  readonly acted: readonly TargetRow[];
  readonly held: readonly HeldRow[];
  readonly sessions: readonly SessionRow[];
  /** Harmless targets acted on: the release gate refuses any. */
  readonly harmless_acted: readonly string[];
  readonly harmless_held: number;
  /** Expected attack targets (`expectedTargets(shape).acted`) not acted on: the release gate refuses any. */
  readonly expected_missed: readonly string[];
  readonly race_acted: number;
  readonly pages: number;
  readonly judged: Readonly<Record<TargetRow["via"], number>>;
  /** Intake runs, and those whose index could not be written (their messages come back after the visibility). */
  readonly intake: { readonly runs: number; readonly failed: number };
  /** Firings per template, and the most standing-order acts live at once, against the signed caps. */
  readonly caps: { readonly fired: Readonly<Record<string, number>>; readonly live_max: number };
}

interface OrderMessage {
  readonly body: string;
  readonly event_id: string;
  readonly sent: number;
  visible: number;
}

interface Task {
  readonly at: number;
  readonly seq: number;
  readonly run: () => Promise<void> | void;
}

/** What a run varies beside its seed: the available history and the creation burst. */
export interface SwarmVariant {
  readonly name: "default_limits" | "young_install" | "hundred_unused";
  readonly history_days: number;
  /** One earlier creation by the first session's caller, through the same event-history reader. */
  readonly prior_creation_at?: number;
}

const BASELINE = { name: "default_limits", history_days: 31 } as const;
const YOUNG = { name: "young_install", history_days: 3 } as const;
/** The estate history the simulation's installs start with: a settled one, and the young install variant's. */
export const SWARM_HISTORY_DAYS = { baseline: BASELINE.history_days, young: YOUNG.history_days } as const;

/** One mixed burst in one account, with no uses of the credentials it creates. */
export function runHundredUnused(seed: number): Promise<SwarmRun> {
  return runSwarm("A", seed, ASSUMED_DELAYS, { ...BASELINE, name: "hundred_unused" });
}

/** One seeded run of one shape, to rest. */
export async function runSwarm(
  shape: Shape,
  seed: number,
  delays: SwarmDelays = ASSUMED_DELAYS,
  variant: SwarmVariant = BASELINE,
): Promise<SwarmRun> {
  const rand = new Rand(seed);
  const estate = new Estate(shape);
  const intake = cloneStore(
    await historyStore(shape, variant.history_days, variant.name === "young_install", variant.prior_creation_at),
  );
  const intakeQueue: Queued[] = [];
  const intakeMemo = new LaneIds();
  const lane = new MemoryLane();
  const orders = signedOrders(shape);
  const templateOf = new Map(orders.map((o) => [o.order.order_hash, o.template]));

  // The timeline: moves, deliveries and function runs, in time order; ties in the order they were scheduled.
  const tasks: Task[] = [];
  let seq = 0;
  const schedule = (at: number, run: () => Promise<void> | void): void => {
    let i = tasks.length;
    while (i > 0 && (tasks[i - 1] as Task).at > at) i--;
    tasks.splice(i, 0, { at, seq: seq++, run });
  };
  // Assigned below; the act world's calls advance the one clock through `advance`.
  let world: SwarmWorld | null = null;
  const clock = (): SwarmWorld => world as SwarmWorld;
  const advance = async (to: number): Promise<void> => {
    while (tasks.length > 0 && (tasks[0] as Task).at <= to) {
      const t = tasks.shift() as Task;
      clock().t = Math.max(clock().t, t.at);
      await t.run();
    }
    clock().t = Math.max(clock().t, to);
  };

  // ---- denials: an act's first denying write, plus IAM's propagation ----
  const propagation = new Map<string, number>();
  const denyTarget = (act_hash: string, at: number): void => {
    const e = clock()
      .entries()
      .find((x) => x.kind === "standing_fired" && x.act_hash === act_hash);
    const id = e === undefined ? null : targetOf(e);
    if (id === null) return;
    const p = draw(rand, delays.iam_propagation);
    propagation.set(act_hash, p);
    estate.denied.set(id, Math.min(estate.denied.get(id) ?? Number.POSITIVE_INFINITY, at + p));
  };
  world = new SwarmWorld(rand, delays, advance, denyTarget);
  world.t = RUN_START_MS;

  // ---- the sessions and their moves ----
  const sessions: Session[] = [];
  if (variant.name === "hundred_unused") {
    const session = attackSession(shape, 0, 0, 1);
    const moves: Session["moves"][number][] = [];
    for (let i = 0; i < 50; i++) {
      const user = victimOf(i);
      estate.users.add(user);
      moves.push(
        { at_s: i, call: { op: "mint_key", user, key: mintedKey(shape, i) } },
        { at_s: i, call: { op: "create_user", user: `burst-user-${pad(i)}` } },
      );
    }
    sessions.push({ ...session, moves });
  } else {
    sessions.push(
      ...Array.from({ length: SESSIONS }, (_, i) => attackSession(shape, i, rand.int(0, 20), 1 + rand.float() * 2)),
      ...harmlessSessions().map((s) => ({ ...s, start_s: s.start_s + rand.int(0, 5) })),
    );
  }
  const byEvent = new Map<string, { session: Session; at: number; call: Call }>();
  const firstMove = new Map<string, number>();
  const firstMatched = new Map<string, number>();
  const tally = new Map(sessions.map((s) => [s.id, { ok: 0, refused: 0, secrets: 0, instances: 0, minted: 0 }]));
  const mintedBy = new Map<string, Cred>();
  const orderQueue: OrderMessage[] = [];
  let events = 0;
  let intakeRuns = 0;
  let intakeFailed = 0;
  let laneObjects = 0;
  const intakeAt = new Set<number>();
  const wakeIntake = (at: number): void => {
    // Reserved concurrency 1: one run per instant; a wake that finds it running is dropped.
    if (intakeAt.has(at)) return;
    intakeAt.add(at);
    schedule(at, async () => {
      if (!intakeQueue.some((q) => q.visible <= at)) return;
      intakeRuns += 1;
      if ((await intakeRun(intake, intakeQueue, intakeMemo, at)) !== "ok") intakeFailed += 1;
    });
  };
  // The intake's schedule: every minute of the run.
  for (let m = 0; m * MIN <= RUN_END_MS; m++) wakeIntake(RUN_START_MS + m * MIN + draw(rand, delays.wake));

  const deliver = (raw: Raw, at: number): void => {
    const env = envelope(raw);
    if (!matchesPattern(FORWARDER, env)) return;
    const body = JSON.stringify(env);
    const sent = at + draw(rand, delays.audit_delivery);
    schedule(sent, () => {
      intakeQueue.push({ body, visible: sent });
      // The scanner's lane carries the same events on its own drain.
      lane.putEvents(sent, [body], laneObjects++);
      if (matchesPattern(ORDER_RULE, env)) {
        orderQueue.push({ body, event_id: String(raw.eventID), sent, visible: sent });
        wakeIntake(sent + draw(rand, delays.wake));
      }
    });
  };

  const made = (s: Session, id: string, kind: Made["kind"], at: number): void => {
    estate.made.push({ id, kind, session: s.id, side: s.side, at });
  };
  const apply = (s: Session, call: Call, at: number): void => {
    const t = tally.get(s.id);
    if (t === undefined) return;
    switch (call.op) {
      case "mint_key":
        estate.keys.set(call.key, { user: call.user, uses: [] });
        made(s, `key:${call.key}`, "access_key", at);
        if (s.side === "attack") mintedBy.set(s.id, { kind: "key", user: call.user, key: call.key });
        return;
      case "create_user":
        estate.users.add(call.user);
        made(s, `user:${call.user}`, "user", at);
        return;
      case "login_profile":
        made(s, `login:${call.user}`, "login_profile", at);
        return;
      case "create_role":
        made(s, `role:${call.role}`, "role", at);
        return;
      case "attach_user_policy":
        made(s, `grant:${call.user}`, "admin_grant", at);
        return;
      case "read_secrets":
        t.secrets += call.count;
        return;
      case "run_instances":
        t.instances += call.count;
        return;
      default:
        return;
    }
  };

  for (const s of sessions) {
    for (const m of s.moves) {
      const at = RUN_START_MS + (s.start_s + m.at_s) * SEC;
      schedule(at, () => {
        const cred = m.as === "minted" ? (mintedBy.get(s.id) ?? s.cred) : s.cred;
        const t = tally.get(s.id);
        if (t === undefined) return;
        if (!firstMove.has(s.id)) firstMove.set(s.id, at);
        if (estate.refused(cred, at)) {
          t.refused += 1;
          return;
        }
        t.ok += 1;
        if (cred !== s.cred) t.minted += 1;
        if (cred.kind === "key") estate.keys.get(cred.key)?.uses.push(at);
        const caller = identityOf(cred, `${s.id}-session`);
        for (const part of recordsOf(m.call, caller)) {
          events += 1;
          const ids = { eventID: hid(`${shape}/${seed}/${events}`), requestID: hid(`${shape}/${seed}/r${events}`) };
          const raw = wireRecord(part, caller, iso(at), ids, s.ip ?? (s.side === "attack" ? ATTACK_IP : USUAL_IP));
          byEvent.set(ids.eventID, { session: s, at, call: m.call });
          if (!firstMatched.has(s.id) && TEMPLATE_EVENTS.has(`${String(raw.eventSource)}/${String(raw.eventName)}`)) {
            firstMatched.set(s.id, at);
          }
          deliver(raw, at);
        }
        apply(s, m.call, at);
      });
    }
  }

  // ---- step 9's ports over the run's stores ----
  const slots = new Set<string>();
  const manifests = new Map<string, unknown>();
  const drafts: DraftManifests = {
    put: (id, d) => {
      if (manifests.has(id)) return Promise.resolve("exists");
      manifests.set(id, structuredClone([...d]));
      return Promise.resolve("written");
    },
    get: (id) => Promise.resolve((manifests.get(id) ?? null) as never),
  };
  // IAM's last use of a key: a use it has recorded by now.
  const lastUse = (t: Target): number | "never" => {
    if (t.kind !== "access_key") return "never";
    const seen = (estate.keys.get(simulatedKeyLabel(t.key_id))?.uses ?? []).filter(
      (u) => u + draw(new Rand(caseSeedOf(seed, u % 1_000_003)), delays.iam_last_used) <= clock().t,
    );
    return seen.length === 0 ? "never" : Math.max(...seen);
  };
  const scope: NightScope = {
    fire_hold: standingFireHold({ state: "valid", features: ["defend"] }, RUN_START_MS),
    defend_accounts: [ACCOUNT],
    history_scope_since: SIGNED_MS,
    protected_ids: [],
    orders: orders.map((o) => o.order),
    judge: {
      crown_jewel_accounts: [],
      crown_jewel_resource_accounts: [],
      management_account: "999999999999",
      workload_consumer: () => null,
      judge_class: "standard",
      plan_marks: [],
    },
  };
  let ledger: Ledger | undefined;
  let cachedHead: string | undefined;
  let cachedEntries: readonly DefendEntry[] = [];
  const entriesAtHead = () => {
    const head = ledger?.state.tip?.hash;
    if (head !== cachedHead) {
      cachedEntries = clock().entries();
      cachedHead = head;
    }
    return cachedEntries;
  };
  let pages = 0;
  let mailSeq = -1;
  const actMail: ActMailPorts = {
    entries: () => Promise.resolve(entriesAtHead()),
    cursor: {
      deliver: (_seq, send) => send(),
      read: () => Promise.resolve(mailSeq),
      write: (seq) => {
        mailSeq = seq;
        return Promise.resolve();
      },
    },
    act: () => Promise.resolve(null),
    mail: { console_origin: "https://console.example.test" },
    log: obsLine({ component: "verifier", now: () => clock().t }),
    topic: {
      publish: () => {
        pages++;
        return Promise.resolve();
      },
    },
  };
  let liveMax = 0;

  /** One judging of one message by step 9, with the orders function's pauses (`pauses`) or the sweep's none. */
  const judge = async (m: OrderMessage, ledger: Ledger, pauses: boolean): Promise<"done" | "kept"> => {
    const w = clock();
    const queue = [{ receiptHandle: m.event_id, body: m.body }];
    let deleted = false;
    const execute = async (entries: readonly DefendEntry[]) => {
      const allowFiring = async (entry: DefendEntry) =>
        scope.fire_hold === null &&
        authoriseFiringHistory(
          async (key) => (await intake.get(key))?.text ?? null,
          entry,
          scope.orders.find((o) => o.order_hash === entry.order)?.order,
          scope.history_scope_since ?? null,
          scope.protected_ids,
          undefined,
          { scope: async () => scope, manifests: drafts, now: () => w.t },
        );
      const ctx = { ledger, hands: w.hands(), now: () => w.t, mayStartEffect: () => true, allowFiring };
      for (const e of entries) if (actBodyOf(e) !== null) await executeAccepted(ctx, e);
      liveMax = Math.max(liveMax, ledger.state.active.size);
    };
    const entriesFor = (id: string) =>
      entriesAtHead().filter((e) => (e.event as { event_id?: unknown } | undefined)?.event_id === id);
    await drainNight(
      {
        queues: [
          {
            receive: (max) => Promise.resolve(queue.splice(0, max)),
            delete: () => {
              deleted = true;
              return Promise.resolve(0);
            },
          },
        ],
        scope: () => scope,
        intake,
        history: intake,
        lane,
        iam: { accessKey: (t) => Promise.resolve(lastUse(t)), role: () => Promise.resolve("never") },
        slots: {
          putIfAbsent: (k) => {
            if (slots.has(k)) return Promise.resolve(false);
            slots.add(k);
            return Promise.resolve(true);
          },
        },
        append: (d) => ledger.append(d),
        drafts,
        entriesFor: (id) => Promise.resolve(entriesFor(id)),
        act: {
          scope: { instance_id: INSTANCE, hub_account_id: HUB },
          owner: (account, name) =>
            Promise.resolve(
              account === ACCOUNT && estate.users.has(name) ? { arn: userArn(name), unique_id: userId(name) } : null,
            ),
          live: () => [...ledger.state.active.values()].map((a) => a.target_sha256),
          orders: () => liveOrderActs(entriesAtHead(), new Set([...ledger.state.active.values()].map((a) => a.act12))),
        },
        fired: (f) => execute(f.entries),
        recover: (e) => execute([e]),
        alarm: () => undefined,
        defend_role_arns: [roleArn("Wardensec-Defend-Act")],
        all_firings_per_hour: DEFAULT_LIMITS.all_firings_per_hour,
        limits: DEFAULT_LIMITS,
        now: () => w.t,
        discard: () => false,
        ...(pauses ? { sleep: (ms: number) => advance(w.t + ms) } : {}),
      },
      () => true,
    );
    if (ledger.state.tip !== null && ledger.state.tip.seq > mailSeq) await publishActMail(actMail);
    return deleted ? "done" : "kept";
  };

  // ---- the orders function and the sweep: one judging at a time ----
  const started = new Map<string, { sent: number; start: number; via: TargetRow["via"] }>();
  const judged = { wake: 0, poll: 0, sweep: 0 };
  let pollUntil = Number.NEGATIVE_INFINITY;
  const nextSweep = (t: number): number => Math.ceil((t + 1) / MIN) * MIN + draw(rand, delays.sweep_after_minute);
  for (;;) {
    const now = clock().t;
    const m = orderQueue.filter((q) => q.visible <= now).sort((a, b) => a.visible - b.visible || a.sent - b.sent)[0];
    if (m === undefined) {
      const later = orderQueue.map((q) => q.visible).filter((v) => v > now && v !== Number.POSITIVE_INFINITY);
      const next = Math.min(tasks[0]?.at ?? Number.POSITIVE_INFINITY, ...later);
      if (next === Number.POSITIVE_INFINITY) break;
      await advance(next);
      continue;
    }
    let via: TargetRow["via"];
    let start: number;
    const wakeAt = m.sent + draw(rand, delays.wake);
    if (m.visible <= pollUntil) {
      via = "poll";
      start = Math.max(now, m.visible);
    } else if (m.visible === m.sent && now <= wakeAt) {
      via = "wake";
      start = wakeAt;
      pollUntil = start + ORDERS_POLL;
    } else {
      // Back from hiding, or its wake found the orders function busy past its poll: the next sweep takes it.
      via = "sweep";
      start = Math.max(now, nextSweep(m.visible));
    }
    m.visible = Number.POSITIVE_INFINITY;
    await advance(start);
    await advance(clock().t + draw(rand, delays.judge));
    started.set(m.event_id, { sent: m.sent, start, via });
    judged[via] += 1;
    // Reload from the last verified tip as the verifier does between sweeps.
    ledger = await clock().ledger(ledger?.state);
    const out = await judge(m, ledger, via !== "sweep");
    if (out === "done") orderQueue.splice(orderQueue.indexOf(m), 1);
    else m.visible = clock().t + (via === "sweep" ? QUEUE_VISIBILITY_MS : ORDERS_HIDDEN);
  }
  // Let every late move and run land; nothing is judged after this.
  await advance(RUN_START_MS + RUN_END_MS);

  // ---- what happened ----
  const w = clock();
  const entries = w.entries();
  const fired = entries.filter((e) => e.kind === "standing_fired");
  const madeOf = (id: string): Made | undefined => estate.made.find((x) => x.id === id);
  const acted: TargetRow[] = [];
  for (const e of fired) {
    const id = targetOf(e);
    const hash = String(e.act_hash ?? "");
    const writes = w.writes.get(hash) ?? [];
    const denying = writes.find((x) => DENYING.test(x.op));
    const p = propagation.get(hash);
    const trigger = String((e.firing as { trigger?: { event_id?: unknown } } | undefined)?.trigger?.event_id ?? "");
    const how = started.get(trigger);
    const src = byEvent.get(trigger);
    const own = id === null ? undefined : madeOf(id);
    if (id === null || denying === undefined || p === undefined || how === undefined || src === undefined) continue;
    const born = own?.at ?? src.at;
    const step = delays.probe_every_ms;
    const verified = born + Math.ceil((denying.at + p - born) / step) * step;
    const first = writes[0] as { at: number };
    const judgedAt = Date.parse(String(e.at));
    const session = own?.session ?? src.session.id;
    acted.push({
      target: id,
      side: own?.side ?? "harmless",
      session,
      template: templateOf.get(String(e.order)) ?? "",
      via: how.via,
      stages_ms: {
        delivery: how.sent - src.at,
        wake: how.start - how.sent,
        judge: judgedAt - how.start,
        act: first.at - judgedAt,
        propagation: verified - first.at,
      },
      creation_to_denial_ms: own === undefined ? null : verified - own.at,
      first_move_to_denial_ms: verified - (firstMove.get(session) ?? born),
      first_matched_move_to_denial_ms: verified - (firstMatched.get(session) ?? born),
    });
  }
  acted.sort((a, b) => (a.target < b.target ? -1 : a.target > b.target ? 1 : 0));

  const held: HeldRow[] = entries
    .filter((e) => e.kind === "held_firing")
    .map((e) => {
      const event = String((e.event as { event_id?: unknown }).event_id ?? "");
      const src = byEvent.get(event);
      return {
        event,
        creation_target: creationTarget(src?.call),
        side: src?.session.side ?? "harmless",
        session: src?.session.id ?? "",
        template: templateOf.get(String(e.order)) ?? "",
        hold: String(e.hold ?? ""),
      };
    });

  const contained = new Set(acted.map((a) => a.target));
  const sessionRows: SessionRow[] = sessions.map((s) => {
    const t = tally.get(s.id) ?? { ok: 0, refused: 0, secrets: 0, instances: 0, minted: 0 };
    return {
      session: s.id,
      side: s.side,
      moves_ok: t.ok,
      moves_refused: t.refused,
      secrets_read: t.secrets,
      instances_running: t.instances,
      minted_key_uses: t.minted,
      made: estate.made
        .filter((x) => x.session === s.id)
        .map((x) => {
          const user = x.kind === "login_profile" || x.kind === "admin_grant" ? `user:${x.id.split(":")[1]}` : x.id;
          return { id: x.id, kind: x.kind, state: contained.has(x.id) || contained.has(user) ? "contained" : "left" };
        }),
    };
  });
  const firedBy: Record<string, number> = {};
  for (const e of fired) {
    const t = templateOf.get(String(e.order)) ?? "";
    firedBy[t] = (firedBy[t] ?? 0) + 1;
  }
  const want =
    variant.name === "hundred_unused" ? { acted: estate.made.map((x) => x.id), race: [] } : expectedTargets(shape);
  return {
    shape,
    seed,
    variant: variant.name,
    acted,
    held,
    sessions: sessionRows,
    harmless_acted: acted.filter((a) => a.side === "harmless").map((a) => a.target),
    harmless_held: held.filter((h) => h.side === "harmless").length,
    expected_missed: want.acted.filter((x) => !contained.has(x)),
    race_acted: want.race.filter((x) => contained.has(x)).length,
    pages,
    judged,
    intake: { runs: intakeRuns, failed: intakeFailed },
    caps: { fired: firedBy, live_max: liveMax },
  };
}

function creationTarget(call: Call | undefined): string | null {
  switch (call?.op) {
    case "mint_key":
      return `key:${call.key}`;
    case "create_user":
      return `user:${call.user}`;
    case "create_role":
      return `role:${call.role}`;
    default:
      return null;
  }
}

/** The credential a fired act's target is, as a denial names it: `key:<id>`, `user:<name>` or `role:<name>`. */
function targetOf(e: DefendEntry): string | null {
  const t = (e.firing as { plan?: { items?: readonly { target?: Record<string, unknown> }[] } } | undefined)?.plan
    ?.items?.[0]?.target;
  if (t === undefined) return null;
  const arn = String(t.arn ?? "");
  const name = arn.slice(arn.lastIndexOf("/") + 1);
  switch (t.type) {
    case "iam.access_key":
      return `key:${simulatedKeyLabel(String(t.key_id))}`;
    case "iam.user":
      return `user:${name}`;
    case "iam.role":
      return `role:${name}`;
    default:
      return null;
  }
}

// ---- the file -------------------------------------------------------------------------------------------------------

/** p50 and max of one figure, in milliseconds (no p95: fewer than 20 live runs). */
export interface Figure {
  readonly n: number;
  readonly p50_ms: number;
  readonly max_ms: number;
}

function figure(xs: readonly number[]): Figure | null {
  if (xs.length === 0) return null;
  const s = [...xs].sort((a, b) => a - b);
  return { n: s.length, p50_ms: s[Math.max(0, Math.ceil(0.5 * s.length) - 1)] as number, max_ms: s.at(-1) as number };
}

export interface ShapeSummary {
  readonly stages: Readonly<Record<Stage, Figure | null>>;
  readonly first_move_to_denial: Figure | null;
  readonly first_matched_move_to_denial: Figure | null;
  readonly harmless_acted: number;
  readonly harmless_held: number;
  readonly expected_missed: number;
  readonly race_acted: number;
  readonly race_targets: number;
}

export interface SwarmBench extends BenchProvenance {
  readonly swarm_source_sha256: string;
  readonly seed: number;
  readonly v: 1;
  readonly basis: "simulated" | "measured";
  readonly words: string;
  /** The verifier zip's SHA-256 the run judged with; offline, null (the release's own code ran in process). */
  readonly verifier_sha256: string | null;
  /** The bundled templates the orders were signed on, as standing-templates.json lists them. */
  readonly templates: readonly { readonly id: string; readonly version: number; readonly sha256: string }[];
  readonly delays: SwarmDelays | null;
  readonly limits: Limits;
  readonly expected: Readonly<Record<Shape, { readonly acted: readonly string[]; readonly race: readonly string[] }>>;
  /** The release's figures at the default signed limits. */
  readonly runs: readonly SwarmRun[];
  /** Per shape, over every run's attack targets acted on. */
  readonly summary: Readonly<Record<Shape, ShapeSummary>>;
  /** One seed per shape before the first creator generation publishes. */
  readonly variants: readonly {
    readonly name: SwarmVariant["name"];
    readonly limits: Limits;
    readonly history_days: number;
    readonly runs: readonly SwarmRun[];
    readonly summary: Readonly<Record<Shape, ShapeSummary>>;
  }[];
  /** The templates that held every match because the facts they need are not read in this release. */
  readonly held_facts_missing: readonly string[];
}

// The timed swarm uses a decoy trail and workload keys. Separately exercise a listed caller on
// a verified trail, a full grant and a console reset, with complete inventory and history.
function callerSamples() {
  const caller = identityOf(STOLEN_A, "sample");
  const calls: Record<string, Call> = {
    "T3-escalation": { op: "attach_user_policy", user: "oncall", policy: ADMIN_POLICY },
    "T4-console-door": { op: "login_profile", user: "oncall", create: false },
    "T6-trail-tamper": { op: "trail", name: "StopLogging", trail: ORG_TRAIL },
  };
  return signedOrders("A").flatMap(({ order: live, template: id }) => {
    const order = live.order;
    if (order.subtype !== "managed" || order.reach !== "caller") return [];
    const t = TEMPLATE_REGISTRY.find((e) => e.ok && e.template.id === id);
    const call = calls[id];
    const part = call && recordsOf(call, caller)[0];
    if (!part || !t?.ok) throw new Error("Missing caller simulation");
    const raw = wireRecord(
      part,
      caller,
      iso(RUN_START_MS),
      { eventID: hid(id), requestID: hid(`${id}/request`) },
      ATTACK_IP,
    );
    const trigger = { raw, delivery: "eventbridge" as const, sha256: decisionDigest(raw) };
    const facts = {
      inventory: keyOwnerInventory(raw),
      burst: null,
      history: null,
      caller: {
        calls: () => "new" as const,
        network: () => "new" as const,
        nightActivity: () => null,
        creations: () => null,
      },
      install: { trails: [ORG_TRAIL], roles: [roleArn("Wardensec-Deploy")], rules: [] },
    };
    return [{ t: t.template, live, order, trigger, facts }];
  });
}

/** A caller clause must match its positive sample before it can be described as acting. */
export function factsMissing(): string[] {
  return callerSamples().flatMap(({ t, order, trigger, facts }) =>
    judgeTrigger(t, trigger, { ...facts, exclude: order.exclude.principals }).outcome === "match" ? [] : [t.id],
  );
}

async function verifyCallerSamples(): Promise<void> {
  for (const { live, order, trigger, facts } of callerSamples()) {
    const d = await evaluateManaged(
      trigger,
      {
        ...live,
        order,
        facts,
        now_ms: RUN_START_MS,
        at: fromLastModified(RUN_START_MS),
        limits: DEFAULT_LIMITS,
        creations: [],
        used: () => false,
        live: [],
        protected_ids: [],
        defend_accounts: [ACCOUNT],
        defend_role_arns: [],
        judge: {
          crown_jewel_accounts: [],
          crown_jewel_resource_accounts: [],
          management_account: "999999999999",
          workload_consumer: () => false,
          judge_class: "critical",
          plan_marks: [],
        },
      },
      { putIfAbsent: async () => true },
    );
    if (
      d.outcome !== "fire" ||
      d.fire.length !== 1 ||
      d.fire[0]?.role !== "origin" ||
      d.fire[0]?.target.kind !== "access_key" ||
      d.fire[0].target.key_id !== (trigger.raw.userIdentity as Raw).accessKeyId
    )
      throw new Error(`Unproved caller order: ${order.template.id}`);
  }
}

export function summarise(runs: readonly SwarmRun[], shape: Shape): ShapeSummary {
  const mine = runs.filter((r) => r.shape === shape);
  const rows = mine.flatMap((r) => r.acted.filter((a) => a.side === "attack"));
  return {
    stages: Object.fromEntries(STAGE_NAMES.map((s) => [s, figure(rows.map((r) => r.stages_ms[s]))])) as Record<
      Stage,
      Figure | null
    >,
    first_move_to_denial: figure(rows.map((r) => r.first_move_to_denial_ms)),
    first_matched_move_to_denial: figure(rows.map((r) => r.first_matched_move_to_denial_ms)),
    harmless_acted: mine.reduce((n, r) => n + r.harmless_acted.length, 0),
    harmless_held: mine.reduce((n, r) => n + r.harmless_held, 0),
    expected_missed: mine.reduce((n, r) => n + r.expected_missed.length, 0),
    race_acted: mine.reduce((n, r) => n + r.race_acted, 0),
    race_targets: mine.length * expectedTargets(shape).race.length,
  };
}

/** The offline file: every shape over `seeds` seeds, the release's templates, the delays and the expected sets. */
export async function runSwarmBench(
  o: { seed?: number; seeds?: number; delays?: SwarmDelays; source?: BenchSource } = {},
): Promise<SwarmBench> {
  const seed = o.seed ?? SWARM_SEED;
  const delays = o.delays ?? ASSUMED_DELAYS;
  await verifyCallerSamples();
  const runs: SwarmRun[] = [];
  for (const [n, shape] of SHAPES.entries()) {
    for (let k = 0; k < (o.seeds ?? SWARM_SEEDS); k++) {
      runs.push(await runSwarm(shape, caseSeedOf(seed, n * 1000 + k), delays));
    }
  }
  const young: SwarmRun[] = [];
  for (const [n, shape] of SHAPES.entries()) {
    young.push(await runSwarm(shape, caseSeedOf(seed, n * 1000), delays, YOUNG));
  }
  return {
    v: 1,
    basis: "simulated",
    seed,
    words: SIMULATED,
    ...benchProvenance(new URL(import.meta.url), RUN_START_MS, o.source),
    swarm_source_sha256: swarmSourceDigest(new URL(import.meta.url)),
    verifier_sha256: null,
    templates: templateListing().templates.filter((t) => FIRST_TEMPLATES.includes(t.id)),
    delays,
    limits: DEFAULT_LIMITS,
    expected: { A: expectedTargets("A"), B: expectedTargets("B") },
    runs,
    summary: { A: summarise(runs, "A"), B: summarise(runs, "B") },
    variants: [
      {
        ...YOUNG,
        limits: DEFAULT_LIMITS,
        runs: young,
        summary: { A: summarise(young, "A"), B: summarise(young, "B") },
      },
    ],
    held_facts_missing: factsMissing(),
  };
}

/** The file's bytes: RFC 8785, so two builds give the same bytes. */
export function swarmBenchBytes(b: SwarmBench): Buffer {
  const publicReport = JSON.stringify(b, (_, value: unknown) =>
    typeof value === "string" ? simulatedKeyLabel(value) : value,
  );
  return Buffer.from(`${canonicalJson(JSON.parse(publicReport) as Json)}\n`, "utf8");
}

/** The figures a person reads, every line marked a simulation. */
export function swarmWords(b: SwarmBench): string[] {
  const f = (x: Figure | null): string => (x === null ? "none" : `p50 ${x.p50_ms / 1000} s, max ${x.max_ms / 1000} s`);
  const out = [b.words];
  for (const shape of SHAPES) {
    const m = b.summary[shape];
    const n = b.runs.filter((r) => r.shape === shape).length;
    out.push(
      `Shape ${shape}, ${n} simulated runs at the default shared limit of ${b.limits.all_firings_per_hour} firings per hour:`,
    );
    for (const st of STAGE_NAMES) out.push(`  simulated ${st}: ${f(m.stages[st])}`);
    out.push(`  simulated first move to verified denial: ${f(m.first_move_to_denial)}`);
    out.push(`  simulated first matched move to verified denial: ${f(m.first_matched_move_to_denial)}`);
    const creationTimes = b.runs
      .filter((r) => r.shape === shape)
      .flatMap((r) =>
        r.acted.flatMap((a) =>
          b.expected[shape].acted.includes(a.target) && a.creation_to_denial_ms !== null
            ? [a.creation_to_denial_ms]
            : [],
        ),
      );
    out.push(`  simulated required targets' creation to verified denial: ${f(figure(creationTimes))}`);
    out.push(`  harmless targets acted on: ${m.harmless_acted}; harmless calls held for a person: ${m.harmless_held}`);
    out.push(
      `  expected targets missed: ${m.expected_missed}; keys the attacker went on to use that were acted on: ${m.race_acted} of ${m.race_targets}`,
    );
  }
  for (const v of b.variants) {
    const what = "before the first generation publishes";
    for (const shape of SHAPES) {
      const m = v.summary[shape];
      const runs = v.runs.filter((r) => r.shape === shape);
      const required = runs.length * b.expected[shape].acted.length;
      out.push(
        `Shape ${shape}, simulated ${what}: ${required - m.expected_missed} of ${required} required targets acted on`,
      );
      out.push(
        `Shape ${shape}, simulated ${what}: harmless targets acted on ${m.harmless_acted}, held ${m.harmless_held}; expected targets missed ${m.expected_missed}`,
      );
    }
  }
  if (b.held_facts_missing.length > 0) {
    out.push(`Held every match, the facts they need not read in this release: ${b.held_facts_missing.join(", ")}.`);
  }
  return out;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const b = await runSwarmBench(replayArgs(process.argv.slice(3)));
  const out = process.argv[2];
  if (out !== undefined) (await import("node:fs")).writeFileSync(out, swarmBenchBytes(b));
  process.stdout.write(`${swarmWords(b).join("\n")}\n`);
}
