import { createHash } from "node:crypto";
import { AGENT_MODEL_ALLOW, AGENT_MODEL_SERVING } from "../../authority/kernel/policykeys/intel.js";
import { actionWords, keeperTaskWords, planWords } from "../../defend/plan-words.js";
import { preferredRoute } from "../../model/bedrock-serving.js";
import { DASH_ACCT_A } from "../../render/__fixtures__/dashboard.js";
import { INSTANCE } from "../../state/__fixtures__/fakes.js";
import { fencePolicyArn } from "../../verifier/actions/fence.js";
import { actionOf } from "../../verifier/actions/table.js";
import type { DefendTarget } from "../../verifier/parse.js";
import { planHashOf, planSeal } from "../../verifier/plan/challenge.js";
import {
  type ActorId,
  type KeeperTask,
  type KeeperTaskCode,
  type PlanActionId,
  type PlanBody,
  type PlanCaveat,
  planCaps,
  type ResponsePlan,
  readResponsePlan,
  type Step,
} from "../../verifier/plan/records.js";

// DEMO ONLY (tools/console-local.ts). Real response plans for the demo scenarios: every body is built the way the
// builder builds one (contain every actor, then secure the path), its preview is planWords of the body, and the result
// is read by own strict reader before a page sees it, so the screens draw exactly what a keeper would sign. Nothing
// here reaches AWS; the bindings name the ops the action table names, and the fixture accounts are the reserved
// documentation ids.

export const HUB = "111122223333";
/** The hub's home region, where the agents call from. */
const HOME_REGION = "us-east-1";
/**
 * The id each role calls from the hub's region: the release's preferred model for the role, routed the way the run
 * routes it (an in-region id, or the region's inference profile), as Settings shows it (one source).
 */
const routed = (role: keyof typeof AGENT_MODEL_ALLOW): string => {
  const base = AGENT_MODEL_ALLOW[role][0] ?? "";
  const r = preferredRoute(AGENT_MODEL_SERVING, base, HOME_REGION, false);
  return r.ok ? r.route.invoke : base;
};
export const DEMO_MODELS: Readonly<Record<"lead" | "triage" | "hunt" | "refuter", string>> = {
  lead: routed("lead"),
  triage: routed("triage"),
  hunt: routed("hunt"),
  refuter: routed("refuter"),
};

/** The attack's account: a watched account of the demo estate, with its alias (prod-acct) on every board row. */
export const PROD = DASH_ACCT_A;
/** The attack account's alias, the one name every page gives it. */
export const PROD_ALIAS = "prod-acct";
export const REGION = "us-east-1";
const VERIFIER_BUILD = createHash("sha256").update("wardensec demo verifier build").digest("hex");

export const sha = (s: string): string => createHash("sha256").update(s).digest("hex");

/** An EC2 instance id as AWS writes one, seeded by the demo thing it names. */
export const demoInstanceId = (key: string): string => `i-0${sha(`demo-instance:${key}`).slice(0, 16)}`;

/** A UTC instant at whole seconds, the shape the plan records read. */
export function iso(ms: number): string {
  return new Date(Math.floor(ms / 1000) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/** A ULID whose time part is `ms` and whose random part is derived from `seed`, so a replay names the same plan. */
export function demoUlid(ms: number, seed: string): string {
  let t = Math.floor(ms);
  let time = "";
  for (let i = 0; i < 10; i++) {
    time = CROCKFORD[t % 32] + time;
    t = Math.floor(t / 32);
  }
  const h = createHash("sha256").update(seed).digest();
  let rand = "";
  for (let i = 0; i < 16; i++) rand += CROCKFORD[(h[i] ?? 0) % 32];
  return time + rand;
}

/** A deterministic UUID (CloudTrail event ids) from a seed. */
export function demoUuid(seed: string): string {
  const h = sha(seed);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

/** An IAM unique id: the prefix and 17 upper-case characters from the name. */
export function uniqueId(prefix: "AIDA" | "AROA", name: string): string {
  return prefix + sha(name).slice(0, 17).toUpperCase();
}

export const userArn = (name: string, account = PROD) => `arn:aws:iam::${account}:user/${name}`;
export const roleArn = (name: string, account = PROD) => `arn:aws:iam::${account}:role/${name}`;

export function userTarget(name: string): DefendTarget {
  return {
    cloud: "aws",
    account: PROD,
    region: "global",
    type: "iam.user",
    arn: userArn(name),
    unique_id: uniqueId("AIDA", name),
  } as DefendTarget;
}
export function roleTarget(name: string): DefendTarget {
  return {
    cloud: "aws",
    account: PROD,
    region: "global",
    type: "iam.role",
    arn: roleArn(name),
    unique_id: uniqueId("AROA", name),
  } as DefendTarget;
}
export function keyTarget(user: string, keyId: string): DefendTarget {
  return {
    cloud: "aws",
    account: PROD,
    region: "global",
    type: "iam.access_key",
    arn: userArn(user),
    unique_id: uniqueId("AIDA", user),
    key_id: keyId,
  } as DefendTarget;
}
export function instanceTarget(instanceId: string): DefendTarget {
  return {
    cloud: "aws",
    account: PROD,
    region: REGION,
    type: "ec2.instance",
    arn: `arn:aws:ec2:${REGION}:${PROD}:instance/${instanceId}`,
    instance_id: instanceId,
  } as DefendTarget;
}
export function bucketTarget(bucket: string): DefendTarget {
  return {
    cloud: "aws",
    account: PROD,
    region: "global",
    type: "s3.bucket",
    arn: `arn:aws:s3:::${bucket}`,
    bucket,
  } as DefendTarget;
}

// The ops and inverse rules of the six plan-only acts, which the catalogue's table does not carry.
const PLAN_ONLY: Readonly<Record<string, { ops: string[]; inverse: string; box_s: number }>> = {
  "aws.iam.role.fence": { ops: ["tag_role", "write_role_fence"], inverse: "remove_fence", box_s: 4 * 3600 },
  "aws.iam.user.fence": { ops: ["tag_user", "write_user_fence"], inverse: "remove_fence", box_s: 4 * 3600 },
  "aws.iam.role.perimeter": {
    ops: ["attach_role_policy", "tag_role"],
    inverse: "detach_perimeter",
    box_s: 24 * 3600,
  },
};

export interface StepSpec {
  readonly act: PlanActionId;
  readonly target: DefendTarget;
  readonly actors: readonly ActorId[];
  readonly stage: "contain" | "secure";
  /** The event that proves why this step exists. */
  readonly event: { readonly event_id: string; readonly region?: string };
  readonly statement: string;
  readonly created?: { readonly at: string; readonly by: ActorId };
  readonly lookAlikeOf?: string;
  readonly caveats?: readonly PlanCaveat[];
}

function stepOf(spec: StepSpec, n: number, createdMs: number): Step {
  const row = actionOf(spec.act);
  const only = PLAN_ONLY[spec.act];
  const ops = row !== null ? [...row.apply.steps] : (only?.ops ?? []);
  const inverse = row !== null ? row.apply.inverse_rule : (only?.inverse ?? "");
  const box = row !== null ? row.boxes.default_s : (only?.box_s ?? 3600);
  const t = spec.target as DefendTarget & { region: string; unique_id?: string; instance_id?: string; arn: string };
  const facts: Record<string, unknown> = {};
  if (spec.created !== undefined) facts.created = { ...spec.created };
  if (spec.lookAlikeOf !== undefined) facts.look_alike_of = spec.lookAlikeOf;
  const step = {
    n,
    stage: spec.stage,
    tranche: "now",
    entry: spec.stage === "secure" ? "secure" : "lineage",
    evidence: "confirmed",
    actor_ids: [...spec.actors],
    act: spec.act,
    target: spec.target,
    facts,
    binding: {
      target_identity: String(t.unique_id ?? t.instance_id ?? t.arn.slice(t.arn.lastIndexOf(":") + 1)),
      forward: ops.map((op, i) => ({
        i,
        op,
        account: PROD,
        region: t.region,
        resource_arn: t.arn,
        params: /^write_(role|user)_fence$/.test(op) ? { PolicyArn: fencePolicyArn(t.arn, "abcdefgh") } : {},
      })),
      inverse_rule: inverse,
      class_inputs_sha256: sha(`class:${spec.act}:${t.arn}`),
    },
    time_box_s: box,
    class: "standard",
    dry_run: {
      method: spec.act === "aws.ec2.instance.isolate" ? "aws_dryrun" : "live_reread",
      outcome: "would_succeed",
      at: iso(createdMs - 20_000),
    },
    // The act's fixed undo words, which planWords() renders and the judge compares.
    undo: { inverse_rule: inverse, preview: actionWords(spec.act).undo },
    caveats: [...(spec.caveats ?? [])],
    effective: "complete",
    because: {
      statement_ids: [spec.statement],
      events: [{ account: PROD, region: spec.event.region ?? REGION, event_id: spec.event.event_id }],
    },
  };
  return step as unknown as Step;
}

export interface PlanSpec {
  readonly caseId: string;
  readonly caseSha256: string;
  readonly createdMs: number;
  readonly steps: readonly StepSpec[];
  readonly keeperTasks: readonly { code: KeeperTaskCode; target?: DefendTarget }[];
  readonly follow: ResponsePlan["follow"] | null;
  readonly seed: string;
}

/** The most nonces a recorded plan tries for check words that are all different. */
const NONCE_TRIES = 64;

/** True when no word of the plan's check words is said twice. */
export function distinctCheckWords(sha256: string): boolean {
  const words = planSeal(sha256).words;
  return new Set(words).size === words.length;
}

/**
 * Builds the plan body, fills its words from planWords(), and reads it back strictly. Throws on a fixture bug. A
 * recorded plan is one a visitor reads aloud, so its nonce is the first of the seed's that gives check words with no
 * word twice; the words themselves come from the plan hash exactly as the signer computes them.
 */
export function buildPlan(spec: PlanSpec): { plan: ResponsePlan; sha256: string } {
  for (let k = 0; k < NONCE_TRIES; k++) {
    const built = buildPlanWith(spec, k === 0 ? `nonce:${spec.seed}` : `nonce:${spec.seed}#${k}`);
    if (distinctCheckWords(built.sha256)) return built;
  }
  throw new Error(`demo plan ${spec.seed} has no nonce with distinct check words`);
}

function buildPlanWith(spec: PlanSpec, nonceSeed: string): { plan: ResponsePlan; sha256: string } {
  const steps = spec.steps.map((s, i) => stepOf(s, i + 1, spec.createdMs));
  const tasks: KeeperTask[] = spec.keeperTasks.map((t) => {
    const base = t.target === undefined ? { code: t.code } : { code: t.code, target: t.target };
    return { ...base, words: keeperTaskWords(base) } as KeeperTask;
  });
  const body: PlanBody = {
    v: 1,
    ctx: "wardensec.defend.plan.v1",
    kind: "defend.plan",
    plan_id: demoUlid(spec.createdMs, spec.seed),
    case_id: spec.caseId,
    case_sha256: spec.caseSha256,
    // The harness's own install, so /defend/plans/:id reads these bytes as the verifier's.
    instance_id: INSTANCE,
    hub_account_id: HUB,
    created: iso(spec.createdMs),
    expires_at: iso(spec.createdMs + 15 * 60_000),
    steps,
    follow: spec.follow,
    keeper_tasks: tasks,
    caps: planCaps(steps, spec.follow),
    class: "standard",
    drill: false,
    nonce: Buffer.from(sha(nonceSeed).slice(0, 32), "hex").toString("base64url"),
    verifier_build: VERIFIER_BUILD,
  };
  const plan = { ...body, preview: planWords(body) } as ResponsePlan;
  const read = readResponsePlan(structuredClone(plan));
  if (!read.ok) throw new Error(`demo plan refused at ${read.path}`);
  const hash = planHashOf(read.value);
  if (hash === null) throw new Error("demo plan has no canonical form");
  return { plan: read.value, sha256: hash };
}
