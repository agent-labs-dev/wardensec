// A world for plan execution tests: a versioned bucket behind the real DefendStore and Ledger, hands whose effects are
// a map, and an optional crash point after which every store write and every call fails.

import { createHash } from "node:crypto";
import { canon, parseCanonical } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { s3Client } from "../../awslite/s3.js";
import { Bucket } from "../../testing/__fixtures__/awslite-bucket.js";
import { DEFAULT_LIMITS, type Limits } from "../judge/limits.js";
import type { LiveItemView } from "../judge/plan-caps.js";
import { type DefendEntry, type EchoLogs, Ledger, loadLedger } from "../ledger.js";
import { type PlanClassRoseWhy, type PlanProtectedWhy, type PlanStop, readTarget } from "../parse.js";
import { planHash } from "../plan/challenge.js";
import type { PlanContext, PlanPorts } from "../plan/execute.js";
import type { ResponsePlan, Step } from "../plan/records.js";
import type { Hands } from "../reconcile.js";
import type { RevertContext } from "../revert.js";
import { DefendStore, type StoreS3 } from "../store.js";

type Obj = { [k: string]: Json };
const ROOT = "wardensec/prod/";
const CREDS = { accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "s".repeat(40), sessionToken: "t" };
export const ACCOUNT = "444455556666";
export const T0 = Date.UTC(2026, 9, 21, 12, 0, 0);
const INVERSE: Readonly<Record<string, string>> = {
  attach_role_policy: "detach_role_policy",
  tag_role: "untag_role",
};

export class Crash extends Error {}

export interface StepSpec {
  readonly stage?: "contain" | "secure";
  readonly target?: string;
  readonly calls?: number;
  readonly class?: "standard" | "critical";
  /** The actor a contain step serves (default `a/x1`, every step paired). */
  readonly actor?: `a/${string}`;
  /** When an actor created the target (`facts.created.at`). */
  readonly created_at?: string;
  /** The step's time box, seconds (default an hour). */
  readonly box_s?: number;
}

/** A plan with one step per spec, each a role target with one or two bound calls. Only the fields execution reads. */
export function makePlan(specs: readonly StepSpec[], o: { expires_at?: string; drill?: boolean } = {}): ResponsePlan {
  const steps = specs.map((s, i): Step => {
    const n = i + 1;
    const name = s.target ?? `r${n}`;
    const arn = `arn:aws:iam::${ACCOUNT}:role/${name}`;
    const uniqueId = `AROA${sha(arn).slice(0, 17).toUpperCase()}`;
    const target = readTarget({
      cloud: "aws",
      type: "iam.role",
      account: ACCOUNT,
      region: "global",
      arn,
      unique_id: uniqueId,
    });
    const calls = [
      ["attach_role_policy", { PolicyArn: `arn:aws:iam::${ACCOUNT}:policy/wardensec-defend-denyall` }],
      ["tag_role", { Key: "wd-quarantine", Value: "yes" }],
    ] as const;
    const forward = calls
      .slice(0, s.calls ?? 2)
      .map(([op, params], k) => ({ i: k, op, account: ACCOUNT, region: "global", resource_arn: arn, params }));
    return {
      n,
      stage: s.stage ?? "contain",
      tranche: "now",
      entry: "lineage",
      evidence: "indexed",
      actor_ids: s.stage === "secure" ? [] : [s.actor ?? "a/x1"],
      act: "aws.iam.role.quarantine",
      target,
      facts: s.created_at === undefined ? {} : { created: { at: s.created_at, by: s.actor ?? "a/x1" } },
      binding: {
        target_identity: uniqueId,
        forward,
        inverse_rule: "detach_denyall",
        class_inputs_sha256: "e".repeat(64),
      },
      time_box_s: s.box_s ?? 3600,
      class: s.class ?? "standard",
      dry_run: { method: "live_reread", outcome: "would_succeed", at: "2026-10-21T11:59:00Z" },
      undo: { inverse_rule: "detach_denyall", preview: "" },
      caveats: [],
      effective: "complete",
      because: { statement_ids: [], events: [] },
    };
  });
  return {
    v: 1,
    ctx: "wardensec.defend.plan.v1",
    kind: "defend.plan",
    plan_id: "01JABCDEFGHJKMNPQRSTVWXYZ0",
    case_id: "c".repeat(64),
    case_sha256: "c".repeat(64),
    instance_id: "prod",
    hub_account_id: ACCOUNT,
    created: "2026-10-21T11:58:00Z",
    expires_at: o.expires_at ?? "2026-10-21T12:13:00Z",
    steps,
    follow: null,
    keeper_tasks: [],
    caps: {} as ResponsePlan["caps"],
    class: "standard",
    preview: [],
    drill: o.drill ?? false,
    nonce: "n".repeat(22),
    verifier_build: "b".repeat(64),
  } as ResponsePlan;
}

export const hashOf = (plan: ResponsePlan): string => planHash(canon(plan as unknown as Json));
const sha = (t: string): string => createHash("sha256").update(t, "utf8").digest("hex");

export class PlanWorld {
  /** The time that has really passed; the wall clock reads `t + skew`. */
  t = T0;
  /** How far the wall clock has been moved, milliseconds: negative once it was set back. */
  skew = 0;
  /** Whether the ports have a monotonic clock, which reads `t`. */
  monotonic = true;
  readonly bucket = new Bucket("wd-state");
  /** `item/step` → on. */
  readonly effects = new Map<string, boolean>();
  /** item → target name, for the one-per-target check. */
  readonly targetOf = new Map<number, string>();
  readonly inFlight = new Set<number>();
  maxInFlight = 0;
  sameTargetOverlap = 0;
  readonly callOrder: { item: number; op: string }[] = [];
  readonly undescribedCalls: string[] = [];
  /** item → op → error code it answers. */
  readonly errors = new Map<number, Map<string, string>>();
  /** item → identity the live read answers (null: gone); default the bound one. */
  readonly identities = new Map<number, string | null>();
  /** Item → the signed set that protects it now (protected_now). */
  readonly protections = new Map<number, PlanProtectedWhy>();
  /** Item → the class fact that rose after T0 (class_rose). */
  readonly rises = new Map<number, PlanClassRoseWhy>();
  /** Milliseconds slept by the retry policy, in order; each sleep advances `t`. */
  readonly sleeps: number[] = [];
  /** The jitter source; 1 is the full ceiling of each backoff. */
  random = (): number => 1;
  stopAfter: { started: number; reason: PlanStop } | null = null;
  limits: Limits = DEFAULT_LIMITS;
  crashAt = Number.POSITIVE_INFINITY;
  /** At the crash point, whether the write or call lands before its answer is lost. */
  crashLands = false;
  ops = 0;
  #key = 0;

  constructor(plan?: ResponsePlan) {
    if (plan !== undefined) {
      for (const s of plan.steps) this.targetOf.set(s.n, s.binding.target_identity);
    }
  }

  #op(): "go" | "at" {
    this.ops++;
    if (this.ops > this.crashAt) throw new Crash("crashed");
    return this.ops === this.crashAt ? "at" : "go";
  }

  store(): DefendStore {
    const s3 = s3Client({ region: "eu-west-1", credentials: () => CREDS, transport: this.bucket.transport });
    const put =
      <A extends unknown[], R>(f: (...a: A) => Promise<R>) =>
      async (...a: A): Promise<R> => {
        if (this.#op() === "go") return f(...a);
        if (this.crashLands) await f(...a);
        throw new Crash("answer lost");
      };
    const wrapped: StoreS3 = {
      listObjectVersions: (...a) => s3.listObjectVersions(...a),
      listAllVersions: (...a) => s3.listAllVersions(...a),
      versionsOfKey: (...a) => s3.versionsOfKey(...a),
      getObject: (...a) => s3.getObject(...a),
      putObjectIfAbsent: put((...a: Parameters<StoreS3["putObjectIfAbsent"]>) => s3.putObjectIfAbsent(...a)),
      putObjectIfMatch: put((...a: Parameters<StoreS3["putObjectIfMatch"]>) => s3.putObjectIfMatch(...a)),
    };
    return new DefendStore({ s3: wrapped, bucket: "wd-state", instance: "prod" });
  }

  async ledger(): Promise<Ledger> {
    const loaded = await loadLedger(this.store());
    if (!loaded.ok) throw new Error(`ledger ${loaded.reason}`);
    const echo: EchoLogs = { putLogEvents: () => Promise.resolve({}) };
    return new Ledger({
      store: this.store(),
      loaded,
      echo,
      verifier_build: "b".repeat(64),
      authority_anchor: { head: "c".repeat(64), hash: "d".repeat(64), count: 7, seq: 6 },
      now: () => this.t + this.skew,
    });
  }

  entries(): DefendEntry[] {
    return this.bucket.objects
      .filter((o) => o.key.startsWith(`${ROOT}defend/ledger/`) && o.kind === "version")
      .sort((a, b) => (a.key < b.key ? -1 : 1))
      .map((o) => {
        const p = parseCanonical(o.body.toString("utf8"));
        if (!p.ok) throw new Error("bad entry");
        return p.value as DefendEntry;
      });
  }

  #intentStored(akid: string): boolean {
    return this.entries().some(
      (e) =>
        (e.kind === "intent" || e.kind === "revert_intent") &&
        (e.call as Obj).session !== undefined &&
        ((e.call as Obj).session as Obj).access_key_id === akid,
    );
  }

  hands(): Hands {
    const key = (c: { item: Json; step: Json }): string => `${String(c.item)}/${String(c.step)}`;
    return {
      prior: () => Promise.resolve({ attached: 0 }),
      session: (h, _call, mode) => {
        if (this.#op() === "at") return Promise.reject(new Crash("no session"));
        this.#key++;
        return Promise.resolve({
          role_arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`,
          session_name: `wd-${mode === "act" ? "a" : "r"}-${h.slice(0, 32)}`,
          source_identity: `wd-defend-${h.slice(0, 32)}`,
          access_key_id: `ASIA${String(this.#key).padStart(16, "0")}`,
          mode,
          expires: "2026-10-21T13:00:00Z",
        });
      },
      call: async (_h, c) => {
        const item = c.item as number;
        const akid = String((c.session as Obj).access_key_id);
        if (!this.#intentStored(akid)) this.undescribedCalls.push(akid);
        const at = this.#op();
        if (at === "at" && !this.crashLands) throw new Crash("timeout");
        this.callOrder.push({ item, op: String(c.op) });
        const target = this.targetOf.get(item);
        for (const other of this.inFlight)
          if (other !== item && this.targetOf.get(other) === target) this.sameTargetOverlap++;
        this.inFlight.add(item);
        this.maxInFlight = Math.max(this.maxInFlight, this.inFlight.size);
        await new Promise((r) => setImmediate(r));
        this.inFlight.delete(item);
        const err = this.errors.get(item)?.get(String(c.op));
        if (err !== undefined) return { outcome: err, aws_request_id: "req-err" };
        const forward = Object.hasOwn(INVERSE, String(c.op));
        const k = key(c as { item: Json; step: Json });
        const was = this.effects.get(k) ?? false;
        this.effects.set(k, forward);
        if (at === "at") throw new Crash("answer lost");
        return { outcome: was === forward ? "already" : "ok", aws_request_id: "req-1" };
      },
      readBack: async (_h, calls) =>
        calls.every((c) => this.effects.get(key(c as { item: Json; step: Json })) === true),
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

  ports(ledger: Ledger): PlanPorts {
    return {
      identity: (_h, step) => {
        if (this.identities.has(step.n)) return Promise.resolve(this.identities.get(step.n) as string | null);
        return Promise.resolve(step.binding.target_identity);
      },
      protectedNow: (_h, step) => Promise.resolve(this.protections.get(step.n) ?? null),
      classRose: (_h, step) => Promise.resolve(this.rises.get(step.n) ?? null),
      sleep: (ms) => {
        this.sleeps.push(ms);
        this.t += ms;
        return Promise.resolve();
      },
      random: () => this.random(),
      ...(this.monotonic ? { monotonic: () => this.t } : {}),
      stop: () => {
        const s = this.stopAfter;
        if (s === null) return null;
        const started = this.entries().filter((e) => e.kind === "plan_cursor").length;
        return started >= s.started ? s.reason : null;
      },
      live: (): LiveItemView[] =>
        [...ledger.state.active.values()].map((a) => ({ account: ACCOUNT, targets: [a.target_sha256] })),
      limits: this.limits,
    };
  }

  context(ledger: Ledger, gate: () => boolean = () => true): PlanContext & RevertContext {
    return {
      ledger,
      hands: this.hands(),
      now: () => this.t + this.skew,
      mayStartEffect: gate,
      ports: this.ports(ledger),
      renewalPending: () => Promise.resolve(false),
      foreignWrites: () => Promise.resolve("none"),
    };
  }

  /** Each step's effects: "on" (all applied), "off" (none) or "mixed". */
  stepEffect(n: number, calls: number): "on" | "off" | "mixed" {
    const on = Array.from({ length: calls }, (_, k) => this.effects.get(`${n}/${k}`) === true);
    return on.every(Boolean) ? "on" : on.some(Boolean) ? "mixed" : "off";
  }
}

export const targetSha = (plan: ResponsePlan, n: number): string =>
  sha(canon(plan.steps[n - 1]?.target as unknown as Json));
