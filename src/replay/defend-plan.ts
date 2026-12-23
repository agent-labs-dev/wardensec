// The Defend plan replay harness (7 Part B): a case told as what the swarm did, run through the product's own
// pieces on a fake estate.

import { canon, parseCanonical } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { s3Client } from "../awslite/s3.js";
import type { CaseForDefend } from "../defend/case-input.js";
import { Bucket } from "../testing/__fixtures__/awslite-bucket.js";
import type { IntakeScope } from "../verifier/intake/authentic.js";
import { indexHolds, LaneIds } from "../verifier/intake/event-index.js";
import { type IntakeMessage, runIntake } from "../verifier/intake/index.js";
import { MemoryLane, MemoryStore } from "../verifier/intake/testing.js";
import { DEFAULT_LIMITS, type Limits } from "../verifier/judge/limits.js";
import type { LiveItemView } from "../verifier/judge/plan-caps.js";
import { decidePlan, type PlanContext as JudgeContext, type PlanDecision } from "../verifier/judge/plan-judge.js";
import { actorTargetIds, type EventStanding } from "../verifier/judge/response-plan.js";
import { type DefendEntry, type EchoLogs, Ledger, type LedgerState, loadLedger } from "../verifier/ledger.js";
import { planHash } from "../verifier/plan/challenge.js";
import { executeTranche, type PlanContext, type PlanPorts, type TrancheReport } from "../verifier/plan/execute.js";
import type { ResponsePlan, Step } from "../verifier/plan/records.js";
import type { Hands } from "../verifier/reconcile.js";
import { DefendStore, type StoreS3 } from "../verifier/store.js";
import { HUB, keeper, passkey, roster, signAct, type TestKey } from "../verifier/testing/judge.js";

type Obj = { [k: string]: Json };

export const ACCOUNT = HUB;

import { PLAN_INSTALL_ID } from "../verifier/testing/response-plan.js";

export const BUILD = "e".repeat(64);
/** The plan's `created` (testing/response-plan.ts NOW) and the instant it is stored. */
export const CREATED_MS = Date.parse("2026-10-20T10:25:00Z");
export const STORED_MS = Date.parse("2026-10-20T10:26:00Z");
/** Judged a minute after it is stored. */
export const JUDGED_MS = STORED_MS + 60_000;
export const ALICE: TestKey = passkey("k_alice");
const CREDS = { accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "s".repeat(40), sessionToken: "t" };

/** A scenario of this harness: what it shows, and its run. */
export interface DefendPlanScenario<R> {
  readonly id: string;
  readonly name: string;
  readonly what: string;
  run(): Promise<R>;
}

// ---- the event index ----

/** The verifier's event index after the intake read these delivered bodies at `atMs`. */
export async function indexed(bodies: readonly string[], atMs: number, accounts: readonly string[] = [ACCOUNT]) {
  const store = new MemoryStore();
  const messages: IntakeMessage[] = bodies.map((body, i) => ({ receiptHandle: `h${i}`, body }));
  const deleted: string[] = [];
  const scope: IntakeScope = { accounts: new Set(accounts) };
  const result = await runIntake(
    {
      queue: {
        receive: (max) => Promise.resolve(messages.splice(0, max)),
        delete: (handles) => {
          deleted.push(...handles);
          return Promise.resolve(0);
        },
      },
      store,
      lane: new MemoryLane(),
      pager: { publish: () => Promise.resolve() },
      scope: () => Promise.resolve(scope),
    },
    { lane: new LaneIds() },
    () => atMs,
  );
  /** Each event id's standing as the index holds it: "indexed", or absent. */
  const standing = async (refs: readonly { account: string; event_id: string }[]) => {
    const out = new Map<string, EventStanding>();
    for (const r of refs) {
      if ((await indexHolds(store, r, atMs - 60_000, atMs + 60_000)) === "held") out.set(r.event_id, "indexed");
    }
    return out;
  };
  return { store, result, deleted, standing };
}

/** Every event the case's actors cite. */
export function citedEvents(c: CaseForDefend): { account: string; event_id: string }[] {
  return c.actors.flatMap((a) => a.because.events.map((e) => ({ account: e.account, event_id: e.event_id })));
}

// ---- signing and judging ----

/** The plan as this install's verifier holds it, its hash, and the stored request one keeper signed. */
export function signedPlan(built: ResponsePlan, keys: readonly TestKey[] = [ALICE]) {
  const plan = { ...built, instance_id: PLAN_INSTALL_ID, hub_account_id: HUB } as ResponsePlan;
  const c14n = canon(plan as unknown as Json);
  const stored = canon({ plan: plan as unknown as Json, sigs: keys.map((k) => signAct(k, c14n, { tag: "WDR1" })) });
  return { plan, hash: planHash(c14n), stored };
}

/** The judge's context for one stored plan: one keeper, Defend on, the events as the index holds them. */
export function judgeContext(
  stored: string,
  c: CaseForDefend,
  events: ReadonlyMap<string, EventStanding>,
  limits: Limits = DEFAULT_LIMITS,
): JudgeContext {
  return {
    stored,
    last_modified_ms: STORED_MS,
    now: { early: JUDGED_MS, late: JUDGED_MS + 2000 },
    env: { instance_id: PLAN_INSTALL_ID, hub_account_id: HUB, verifier_build: BUILD },
    license: () => ({ state: "valid", features: ["defend"] }) as never,
    enablement: { state: "enabled", classes: ["standard", "critical"], paused: false },
    replay: { verdict_exists: () => false, decided: () => false },
    fold: { state: "healthy", tampered: false },
    roster: roster([keeper("k_alice", [ALICE])]),
    events,
    actor_targets: actorTargetIds(c),
    limits,
    confirmations: [],
    cancelled: false,
  };
}

export function accepted(d: PlanDecision): Extract<PlanDecision, { outcome: "accepted" }> {
  if (d.outcome !== "accepted") throw new Error(`refused: ${d.why}`);
  return d;
}

export { decidePlan };

// ---- the fake estate and the act function ----

const INVERSE: Readonly<Record<string, string>> = {
  attach_role_policy: "detach_role_policy",
  tag_role: "untag_role",
  attach_user_policy: "detach_user_policy",
  tag_user: "untag_user",
  put_role_permissions_boundary: "restore_role_permissions_boundary",
  put_user_permissions_boundary: "restore_user_permissions_boundary",
  write_role_fence: "remove_role_fence",
  write_user_fence: "remove_user_fence",
  deactivate_access_key: "reactivate_access_key",
  attach_perimeter: "detach_perimeter",
  tag_instance: "untag_instance",
  isolate_enis: "restore_eni_groups",
  disable_metadata: "restore_metadata",
  block_address: "unblock_address",
};

/** The act function's world: a versioned bucket behind the real store and ledger, and hands over a map of effects. */
export class ActWorld {
  /** The act function's clock. */
  t = JUDGED_MS;
  readonly bucket = new Bucket("wd-state");
  readonly effects = new Map<string, boolean>();
  /** `item/op` → the AWS error code the call answers. */
  readonly errors = new Map<string, string>();
  calls = 0;
  #key = 0;

  constructor(
    /** One call's time, divided by the calls in flight: the act function's throughput. */
    readonly callMs = 0,
  ) {}

  store(): DefendStore {
    const s3 = s3Client({ region: "eu-west-1", credentials: () => CREDS, transport: this.bucket.transport });
    const wrapped: StoreS3 = {
      listObjectVersions: (...a) => s3.listObjectVersions(...a),
      listAllVersions: (...a) => s3.listAllVersions(...a),
      versionsOfKey: (...a) => s3.versionsOfKey(...a),
      getObject: (...a) => s3.getObject(...a),
      putObjectIfAbsent: (...a) => s3.putObjectIfAbsent(...a),
      putObjectIfMatch: (...a) => s3.putObjectIfMatch(...a),
    };
    return new DefendStore({ s3: wrapped, bucket: "wd-state", instance: "prod" });
  }

  async ledger(from?: LedgerState): Promise<Ledger> {
    const loaded = await loadLedger(this.store(), from);
    if (!loaded.ok) throw new Error(`ledger ${loaded.reason}`);
    const echo: EchoLogs = { putLogEvents: () => Promise.resolve({}) };
    return new Ledger({
      store: this.store(),
      loaded,
      echo,
      verifier_build: BUILD,
      authority_anchor: { head: "c".repeat(64), hash: "d".repeat(64), count: 7, seq: 6 },
      now: () => this.t,
    });
  }

  entries(): DefendEntry[] {
    return this.bucket.objects
      .filter((o) => o.key.startsWith("wardensec/prod/defend/ledger/") && o.kind === "version")
      .sort((a, b) => (a.key < b.key ? -1 : 1))
      .map((o) => {
        const p = parseCanonical(o.body.toString("utf8"));
        if (!p.ok) throw new Error("bad entry");
        return p.value as DefendEntry;
      });
  }

  hands(): Hands {
    const key = (c: { item: Json; step: Json }): string => `${String(c.item)}/${String(c.step)}`;
    return {
      prior: () => {
        const prior: Obj = { attached: 0 };
        return Promise.resolve(prior);
      },
      session: (h, _call, mode) => {
        this.#key++;
        return Promise.resolve({
          role_arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`,
          session_name: `wd-${mode === "act" ? "a" : "r"}-${h.slice(0, 32)}`,
          source_identity: `wd-defend-${h.slice(0, 32)}`,
          access_key_id: `ASIA${String(this.#key).padStart(16, "0")}`,
          mode,
          expires: "2026-10-20T12:00:00Z",
        });
      },
      call: async (_h, c) => {
        this.calls++;
        this.t += this.callMs;
        await new Promise((r) => setImmediate(r));
        const err = this.errors.get(`${String(c.item)}/${String(c.op)}`);
        if (err !== undefined) return { outcome: err, aws_request_id: "req-err" };
        const forward = (c.session as Obj).mode === "act";
        const k = key(c as { item: Json; step: Json });
        const was = this.effects.get(k) ?? false;
        this.effects.set(k, forward);
        return { outcome: was === forward ? "already" : "ok", aws_request_id: "req-1" };
      },
      readBack: (_h, calls) =>
        Promise.resolve(calls.every((c) => this.effects.get(key(c as { item: Json; step: Json })) === true)),
      observe: (_h, c) =>
        Promise.resolve(this.effects.get(key(c as { item: Json; step: Json })) === true ? "effect" : "none"),
      trail: (_h, c) =>
        Promise.resolve(this.effects.get(key(c as { item: Json; step: Json })) === true ? "seen" : "not_seen"),
      inverse: (_h, f) => ({
        item: f.item as number,
        step: f.step as number,
        op: INVERSE[String(f.op)] as string,
        account: String(f.account),
        region: String(f.region),
        resource_arn: String(f.resource_arn),
        params: {},
      }),
    };
  }

  context(ledger: Ledger, limits: Limits = DEFAULT_LIMITS, extra: Partial<PlanPorts> = {}): PlanContext {
    return {
      ledger,
      hands: this.hands(),
      now: () => this.t,
      mayStartEffect: () => true,
      ports: {
        identity: (_h, step) => Promise.resolve(step.binding.target_identity),
        protectedNow: () => Promise.resolve(null),
        classRose: () => Promise.resolve(null),
        sleep: (ms) => {
          this.t += ms;
          return Promise.resolve();
        },
        random: () => 0.5,
        stop: () => null,
        live: (): LiveItemView[] =>
          [...ledger.state.active.values()].map((a) => ({ account: ACCOUNT, targets: [a.target_sha256] })),
        limits,
        ...extra,
      },
    };
  }

  /** Every step's effects on: all of its forward calls applied and none undone. */
  stepOn(n: number): boolean {
    const mine = [...this.effects].filter(([k]) => k.startsWith(`${n}/`));
    return mine.length > 0 && mine.every(([, on]) => on);
  }

  /** Every reverting call of a step on; a call with no inverse (preparing the isolation group) is not an effect. */
  stepHeld(step: Step): boolean {
    const fx = (step.binding.forward as readonly Obj[]).filter((f) => Object.hasOwn(INVERSE, String(f.op)));
    return fx.length > 0 && fx.every((f) => this.effects.get(`${step.n}/${String(f.i)}`) === true);
  }

  stepOff(n: number): boolean {
    return [...this.effects].filter(([k]) => k.startsWith(`${n}/`)).every(([, on]) => !on);
  }

  /** Runs the tranche the judge accepted, to rest. */
  async execute(
    plan: ResponsePlan,
    hash: string,
    steps: readonly number[],
    applyMs: number,
    limits?: Limits,
    /** Ports that replace the world's own (the churn ports over the scenario's facts). */
    extra: Partial<PlanPorts> = {},
  ) {
    const ledger = await this.ledger();
    const ctx = this.context(ledger, limits, extra);
    const report = (await executeTranche(
      ctx,
      { plan, plan_hash: hash, tranche: "now", steps, apply_ms: applyMs },
      this.entries(),
    )) as TrancheReport;
    return { report, entries: this.entries() };
  }
}

/** The ledger's step outcome entries, last per step. */
export function stepOutcomes(entries: readonly DefendEntry[]): Map<number, Obj> {
  const out = new Map<number, Obj>();
  for (const e of entries) if (e.kind === "plan_step_outcome") out.set(Number((e.step as Obj).n), e.step as Obj);
  return out;
}
