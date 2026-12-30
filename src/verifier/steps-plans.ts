import { familySwitchedOff } from "./actions/family.js";
import { canonicalCidr, canonicalHost, fencePolicyArn } from "./actions/fence.js";
import { addressGuard, blockSetFor, blockSetsOn } from "./actions/ipset.js";
import { ECS_ISOLATE, LISTENER_POLICY_ACTION } from "./actions/table.js";
import { outsideOf, shareKey, UNSHARE_TAG } from "./actions/unshare.js";
import { isolationCaveats } from "./hands/asg.js";
import { Answer } from "./hands/common.js";
import { assertIsolatable, ISOLATION_KEY, MAX_ENIS } from "./hands/ec2.js";
import { readTaskNetwork } from "./hands/ecs.js";
import { checkListenerPolicy } from "./hands/listener-policy.js";
// Sweep step 11, plan_requests: the verifier builds response plans.
//
// - **What it answers.** The case page's asks (`console/defend/case-plans/<hour>/<id>.json`) and the scanner's
//   `case_plan` proposals (`proposals/defend/<hour>/<id>.json`) of the current and the two previous UTC hours,
//   oldest first, at most PLANS_PER_SWEEP per sweep; the rest wait for the next sweep. An ask is answered once: under
//   its own id, `defend/plans/<id>.json` (part 1 when the case needs parts) or `defend/plans/refused/<id>.json`
//   (a closed reason). Both are write-once, so a second sweep or a racing writer never answers twice. Part 1 is
//   written last, after every later part: it is the answer's commit, so an answer cut short is built again.
// - **Retries end.** An ask whose build failed is marked (`defend/slots/plan-tries/<id>/<n>.json`) and waits behind
//   asks not yet tried. After MAX_PLAN_TRIES failed sweeps, or once the ask is in the last hour the sweep lists, a
//   failure is answered with the closed refusal `unread`, so no ask is left preparing for ever.
// - **Budget.** No ask and no live read begins with less than PLAN_RESERVE_MS of the sweep left; one ask resolves at
//   most RESOLVES_PER_ASK principals and observes at most OBSERVES_PER_ASK acts, and the sweep assumes at most
//   ASSUMES_PER_SWEEP sessions. A principal past an ask's cap is not pinned, so it is not planned.
// - **The case.** The scanner hands Defend each open case version as `proposals/cases/<case_sha256>.json` (no
//   authority). The ask names the version; the object is read with the case input's own strict reader.
// - **Targets resolve live.** The case names a role or user by the ARN text the run checked against AWS's own
//   hash; here each is read again under an observe session bound to this plan and that target, and pinned to the
//   unique id IAM returns. A principal deleted and recreated under the same name has another id: it is not pinned, so
//   it is not planned. A target outside the signed Defend scope is never read.
// - **Observations.** Every act the actor table asks of a pinned principal is observed under its own session: the
//   identity, the prior state the act would record, the managed-policy quota and the role's longest session. What is
//   not read is not claimed: no blast count is invented and the effect is recorded as possibly partial.
// - **Nothing here acts.** The step starts no effect and carries no authority; a keeper signs the plan, and the plan
//   judge decides it. The plan record is held to its own reader before it is written, so nothing off its shape lands.
// - **The first-plan pointer.** `defend/plans/current/<case>.json` is written once, to the case's first plan: the bucket
//   keeps every plan object write-once. Subsequent answers append a pointer ordered by creation time and id.

import { createHash, randomBytes } from "node:crypto";
import { canon, parseCanonical } from "../authority/kernel/canon.js";
import { formatUtcSeconds } from "../authority/kernel/clock.js";
import { type Json, parseStrict } from "../authority/kernel/strictjson.js";
import type { CaseForDefend, CaseResourceAsk, DefendActor, ExactTarget } from "../defend/case-input.js";
import {
  accessKeyReference,
  CASE_RESOURCE_ASK_KIND,
  parseCaseForDefend,
  readCaseResourceAsk,
} from "../defend/case-input.js";
import { planWordsMismatch } from "../defend/plan-words.js";
import { ACTION_WORDS } from "../defend/words.js";
import { parseUnknown } from "../json/parse.js";
import type { ObsLine } from "../obs/line.js";
import { DEFEND_ACTIONS, type DefendAction, type RefusalCode } from "./actions/table.js";
import { protectedPins } from "./authority.js";
import { observeBucket } from "./hands/bucket.js";
import { protectedTarget, scoped } from "./hands/containment.js";
import { observeEntry } from "./hands/entry.js";
import { observeKube } from "./hands/kube.js";
import type { AssumeInput, HandClients, SessionKeys } from "./hands/transport.js";
import { ECS_NO_CLUSTER, installHosting } from "./inputs.js";
import { type AuthenticEvent, authenticEvent, bodySha256, repairEvent } from "./intake/authentic.js";
import { bodiesKeyOf, type IndexEntry, type IntakeStore, readBodies, readIndex, refOf } from "./intake/event-index.js";
import * as actorActs from "./judge/actor-acts.js";
import type { SignedClassFacts } from "./judge/class.js";
import { creationActors, readCreatedResource } from "./judge/created-resource.js";
import { bindsContainment, identityOf, misfit } from "./judge/plan.js";
import { planParts } from "./judge/plan-parts.js";
import { identityPins, identityProtected } from "./judge/protect.js";
import * as response from "./judge/response-plan.js";
import { exposureOf, madeBy, type SecureEdge, secureEdge, stillExposed } from "./judge/secure-edges.js";
import { type DefendTarget, MAX_DATA_ITEMS, readPlanRequest, readTarget, recordFields } from "./parse.js";
import { signedPlanKey } from "./plan/at-rest.js";
import { planHash } from "./plan/challenge.js";
import * as rebuild from "./plan/rebuild-wake.js";
import { type PlanActionId, parsePlan, type ResponsePlan } from "./plan/records.js";
import { readTerminalNotice, terminalNoticeKey } from "./plan/terminal.js";
import * as refs from "./plan-refs.js";
import type { VerifierAws } from "./ports.js";
import { DENY_ALL, planObservePolicy } from "./session-policy.js";
import { readSignature } from "./signed-request.js";
import type { SweepFacts } from "./steps.js";
import { type DefendStore, hours } from "./store.js";
import { STEP_RESERVE_MS, type Step, SWEEP_TIMEOUT_MS, type SweepContext } from "./sweep.js";
import { observeTagsFor } from "./tags.js";

type Obj = { readonly [key: string]: Json };

/** Plans built in one sweep at most; a sixth ask waits for the next sweep. */
export const PLANS_PER_SWEEP = 5;
/** Ask and proposal objects read in one sweep at most, answered or junk ones included. */
export const ASK_READS_PER_SWEEP = 100;
/** Acts one ask observes live at most (each act on each principal is one observe session). */
export const OBSERVES_PER_ASK = 40;
/** Principals one ask resolves live at most. */
export const RESOLVES_PER_ASK = 40;
/** Observe sessions one sweep assumes at most, over every ask. */
export const ASSUMES_PER_SWEEP = 100;
/** No ask and no live read begins with less than this left of the sweep. */
export const PLAN_RESERVE_MS = STEP_RESERVE_MS + 15_000;
/** Failed sweeps after which an ask is refused `unread`. */
export const MAX_PLAN_TRIES = 3;
export const PLAN_TRIES_PREFIX = "defend/slots/plan-tries/";
/** How far back the verifier's own event index is read for a plan's cited events. */
export const INDEX_WINDOW_MS = 6 * 3_600_000;
export const CASE_PLANS_PREFIX = "console/defend/case-plans/";
/** The console's requests to undo or renew what Defend holds (plan-refs.ts), and its one-action asks. */
export const PLAN_REQUESTS_PREFIX = "console/defend/plans/";
export const PROPOSALS_PREFIX = "proposals/defend/";
export const CASES_PREFIX = "proposals/cases/";
export const REFUSED_PREFIX = "defend/plans/refused/";
/** Why an ask got no plan. Closed. */
export const PLAN_ASK_REFUSALS = Object.freeze([
  "no_case",
  "case_closed",
  "no_steps",
  "over_caps",
  "unread",
  "perimeter_unread",
  "creation_missing",
  "creation_foreign",
  "creation_unread",
  "creation_changed",
  "isolate_pod_yourself",
  ...Object.values(refs.POD_REFUSALS),
] as const);
export type PlanAskRefusal = (typeof PLAN_ASK_REFUSALS)[number];

const { ulid: ULID, sha256: HEX64, actorId: ACTOR, vpc: VPC_ID } = recordFields.P;
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const QUOTA = 10;

interface Page<T> {
  readonly items: readonly T[];
  readonly next: string | null;
}
export type PlanIam = ReturnType<VerifierAws["iamReadAs"]>;

export interface PlanStepPorts extends Pick<HandClients, "kube" | "entry" | "bucket"> {
  readonly nodeGroupHash?: () => string | undefined;
  readonly store: DefendStore;
  /** One STS assume of the act role; the session's keys. */
  readonly assume: (input: AssumeInput) => Promise<SessionKeys>;
  readonly iam: (keys: SessionKeys) => PlanIam;
  readonly waf?: VerifierAws["wafAs"];
  readonly organization?: () => string | null;
  readonly roleConsumers?: import("./follow/step.js").FollowReads["roleConsumers"];
  readonly ec2?: VerifierAws["ec2As"];
  readonly asg?: VerifierAws["asgAs"];
  readonly ecs?: VerifierAws["ecsAs"];
  readonly listener?: VerifierAws["listenerAs"];
  /**
   * The state bucket as the intake reads it (absolute keys): the verifier's own event index (intake/event-index.ts),
   * and the scanner's proposals and case objects, which carry no authority and so no tamper rule.
   */
  readonly inputs: IntakeStore;
  readonly instance: string;
  readonly hub_account_id: string;
  readonly partition: string;
  readonly iam_region: string;
  /** The estate's own addresses the guards keep out of every block and fence (the enclave's EIP). */
  readonly own_addresses: readonly string[];
  readonly now: () => number;
  readonly log: ObsLine;
  /** Random bytes for nonces; injected so a test can fix them. */
  readonly random?: (n: number) => Uint8Array;
  /** The act steps' ledger for this sweep (steps-acts.ts `shared.open`); absent, undo and renew requests wait. */
  readonly refs?: () => Promise<refs.RefLedger | null>;
  readonly hosting?: "ecs" | "eks";
  readonly mailRefusal?: (message: string) => Promise<void>;
}

/** One ask, from either source: the plan id it is answered under and what it names. */
export interface PlanAsk {
  readonly id: string;
  readonly case_id: string;
  readonly case_sha256: string;
  readonly linked: readonly string[];
  readonly remainder_of: string | null;
  readonly resource?: CaseResourceAsk;
}

const ISOLATE = "aws.ec2.instance.isolate";
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

const idOf = (key: string): string | null => {
  const m = /\/([0-9A-HJKMNP-TV-Z]{26})\.json$/.exec(key);
  return m?.[1] ?? null;
};

/** A stored ask or proposal, read strictly; null for anything else. Only `instance` asks are answered. */
export function readAsk(key: string, text: string, instance: string): PlanAsk | null {
  const id = idOf(key);
  if (id === null) return null;
  if (key.startsWith(CASE_PLANS_PREFIX)) {
    const p = parseCanonical(text);
    const o = p.ok ? p.value : null;
    if (!isObj(o) || o.v !== 1 || o.instance_id !== instance) return null;
    if (o.kind === CASE_RESOURCE_ASK_KIND) {
      if (!Array.isArray(o.linked) || o.linked.length !== 0 || o.remainder_of !== null) return null;
      const resource = readCaseResourceAsk(o.resource);
      const base = askOf(id, o.case_id, o.case_sha256, [], null);
      return resource === null || base === null ? null : { ...base, resource };
    }
    if (o.kind !== "defend.case_plan_request") return null;
    const linked = o.linked;
    if (!Array.isArray(linked) || !linked.every((x) => typeof x === "string" && ACTOR.test(x))) return null;
    const rem = o.remainder_of;
    if (rem !== null && !(typeof rem === "string" && ULID.test(rem))) return null;
    return askOf(id, o.case_id, o.case_sha256, linked as string[], rem);
  }
  let o: unknown;
  try {
    o = parseUnknown(text);
  } catch {
    return null;
  }
  if (!isObj(o) || o.kind !== "case_plan" || o.instance_id !== instance || !isObj(o.request)) return null;
  return askOf(id, o.request.case_id, o.request.case_sha256, [], null);
}

/** A stored undo, renew or one-action request, read with the request's own reader; null for anything else. */
export function readRefAsk(key: string, text: string, instance: string): refs.RefAsk | null {
  const id = idOf(key);
  if (id === null || !key.startsWith(PLAN_REQUESTS_PREFIX)) return null;
  const p = parseCanonical(text);
  if (!p.ok || !isObj(p.value) || p.value.instance_id !== instance) return null;
  try {
    readPlanRequest(p.value);
  } catch {
    return null;
  }
  const o = p.value;
  return {
    kind: "ref",
    id,
    intent: o.intent as refs.RefAsk["intent"],
    act_ref: typeof o.act_ref === "string" ? o.act_ref : null,
    request_sha256: createHash("sha256").update(text, "utf8").digest("hex"),
    items: o.items as Json[],
    evidence: o.evidence as Json,
  };
}

function askOf(id: string, case_id: Json | undefined, sha: Json | undefined, linked: string[], rem: string | null) {
  if (typeof case_id !== "string" || !HEX64.test(case_id) || typeof sha !== "string" || !HEX64.test(sha)) return null;
  return { id, case_id, case_sha256: sha, linked, remainder_of: rem };
}

/** Part k's plan id: part 1 is the ask's own; a later part keeps its instant and takes its randomness from the ask. */
export function partId(ask_id: string, k: number): string {
  if (k === 1) return ask_id;
  const h = createHash("sha256").update(`${ask_id}\n${k}`).digest();
  return ask_id.slice(0, 10) + Array.from(h.subarray(0, 16), (b) => CROCKFORD[b & 31]).join("");
}

const nameOf = (arn: string): string => arn.slice(arn.lastIndexOf("/") + 1);
/** Containment actions with their own live observer. */
const containment = (id: string) =>
  [
    "k8s.pod.isolate",
    "k8s.node.cordon",
    "k8s.cronjob.suspend",
    "aws.eks.access_entry.suspend",
    "aws.s3.bucket.block_public",
  ].includes(id);
const KEY_ACT = "aws.iam.access_key.deactivate";
const WAF_ACT = "aws.wafv2.ipset.block";
const OBSERVED_ACTS = /^aws\.iam\.(role|user)\.(quarantine|fence)$/;
const EC2_ISOLATE_ACTION = "aws.ec2.instance.isolate";
const ENI_ID = /^eni-[0-9a-f]{8,17}$/;
const SG_ID = /^sg-[0-9a-f]{8,17}$/;

/** The act a principal's resolution reads under: its quarantine, whose reads include GetRole or GetUser. */
const RESOLVE_ACT: Readonly<Record<string, string>> = {
  "iam.role": "aws.iam.role.quarantine",
  "iam.user": "aws.iam.user.quarantine",
  "iam.access_key": KEY_ACT,
};

async function all<T>(read: (token: string | null) => Promise<Page<T>>): Promise<T[]> {
  const out: T[] = [];
  let token: string | null = null;
  for (let i = 0; i < 5; i++) {
    const p: Page<T> = await read(token);
    out.push(...p.items);
    token = p.next;
    if (token === null) return out;
  }
  throw new RangeError("too many pages");
}

/** A build stopped for want of sweep time: the ask waits for the next sweep, not counted as a try. */
class OutOfTime extends RangeError {}

// Optional evidence can remove only its own proposal. A spent sweep must still defer the ask.
function unreadItem(e: unknown): null {
  if (e instanceof OutOfTime) throw e;
  return null;
}

/** The closed code of a hand's answer that a pod's isolation is unproven. Any other error stays one. */
function podRefusal(e: unknown): refs.PodRefusal {
  if (e instanceof Answer && Object.hasOwn(refs.POD_REFUSALS, e.outcome))
    return refs.POD_REFUSALS[e.outcome as keyof typeof refs.POD_REFUSALS];
  throw e;
}

/** The ULID's instant, in milliseconds. */
function ulidMs(id: string): number {
  let ms = 0;
  for (const c of id.slice(0, 10)) ms = ms * 32 + CROCKFORD.indexOf(c);
  return ms;
}

/** The step's ports for one sweep: sessions are kept for the sweep, the event index read at most once. */
export function sweepReads(
  p: PlanStepPorts,
  config: NonNullable<SweepFacts["config"]>,
  timeLeft: () => boolean,
  authority: SweepFacts["authority"],
) {
  const { clusters } = config.scope;
  const inScope = new Set(config.scope.accounts);
  const estate = { accounts: new Set([...inScope, p.hub_account_id]), organization_id: p.organization?.() ?? null };
  const addresses = addressFacts(p, config.settings);
  const sessions = new Map<string, Promise<SessionKeys>>();
  let assumed = 0;
  const resolved = new Map<string, number>();
  const observed = new Map<string, number>();
  const counted = (m: Map<string, number>, plan_id: string, cap: number): boolean => {
    const n = m.get(plan_id) ?? 0;
    if (n >= cap) return false;
    m.set(plan_id, n + 1);
    return true;
  };
  const session = (plan_id: string, action: DefendAction, t: DefendTarget): Promise<SessionKeys> => {
    const k = [plan_id, action.id, t.account, t.region, t.arn ?? t.cluster_arn].join(" ");
    let s = sessions.get(k);
    if (s === undefined) {
      if (!timeLeft()) return Promise.reject(new OutOfTime("no scheduled check time left"));
      if (assumed >= ASSUMES_PER_SWEEP)
        return Promise.reject(new OutOfTime("the scheduled check's sessions are spent"));
      assumed += 1;
      const tags = observeTagsFor(
        { instance: p.instance, iam_region: p.iam_region },
        { plan_id, action: action.id, target: t },
      );
      const policy = planObservePolicy(action, t, p.instance);
      if (!tags.ok || !policy.ok) return Promise.reject(new RangeError("not bound"));
      const f = tags.session;
      s = p.assume({
        roleArn:
          t.cloud === "k8s"
            ? `arn:${p.partition}:iam::${String(t.cluster_arn).split(":")[4]}:role/Wardensec-Defend-K8s`
            : `arn:${p.partition}:iam::${String(t.account)}:role/Wardensec-Defend-Act`,
        roleSessionName: f.RoleSessionName,
        sourceIdentity: f.SourceIdentity,
        durationSeconds: f.DurationSeconds,
        policy: JSON.stringify(policy.policy),
        tags: f.Tags.map((x) => ({ key: x.Key, value: x.Value })),
      });
      sessions.set(k, s);
    }
    return s;
  };
  const actionOf = (id: string): DefendAction | undefined => DEFEND_ACTIONS.find((a) => a.id === id);

  /** The principal's live id, read under `act`'s session; null when the ARN does not name what the case saw. */
  async function liveOf(plan_id: string, act: string, t: DefendTarget) {
    const a = actionOf(act);
    if (a === undefined || t.cloud !== "aws" || !inScope.has(String(t.account))) return null;
    if (!timeLeft()) throw new OutOfTime("no scheduled check time left");
    const iam = p.iam(await session(plan_id, a, t));
    const name = nameOf(String(t.arn));
    const gone = (e: unknown) => {
      if ((e as { code?: unknown } | null)?.code === "NoSuchEntity") return null;
      throw e;
    };
    const live =
      t.type === "iam.role"
        ? await iam.getRole(name).then(
            (r) => ({
              id: r.roleId,
              arn: r.arn,
              max: r.maxSessionDuration,
              b: r.permissionsBoundaryArn,
              trust: r.assumeRolePolicyDocument,
            }),
            gone,
          )
        : await iam
            .getUser(name)
            .then((u) => ({ id: u.userId, arn: u.arn, max: null, b: u.permissionsBoundaryArn, trust: null }), gone);
    if (live === null || live.arn !== t.arn || (t.unique_id !== undefined && t.unique_id !== live.id)) return null;
    return { iam, name, ...live };
  }

  const roles = new Map<string, actorActs.RoleInventory>();
  const users = new Map<string, actorActs.UserInventory>();
  const instances = new Map<string, actorActs.InstanceInventory>();
  const observedAdmins = new Map<string, Set<string>>();
  const inventory = { roles, users, instances };
  function resetInventory() {
    for (const rows of [roles, users, instances, observedAdmins]) rows.clear();
  }
  async function resolve(plan_id: string, t: DefendTarget, classify = false): Promise<DefendTarget | null> {
    const act = RESOLVE_ACT[String(t.type)];
    if (act === undefined) return t;
    if (!counted(resolved, plan_id, RESOLVES_PER_ASK)) return null;
    const live = await liveOf(plan_id, act, t);
    if (!live) return null;
    let pinned = { ...t, unique_id: live.id } as DefendTarget;
    if (t.type === "iam.access_key" && t.key_ref !== undefined) {
      const keys = await all((token) => live.iam.listAccessKeys(live.name, token));
      const matches = keys.filter((k) => accessKeyReference(pinned, k.accessKeyId) === t.key_ref);
      const key = matches[0];
      if (matches.length !== 1 || !key || key.userName !== live.name || key.status !== "Active") return null;
      const { key_ref: _, ...owner } = pinned;
      pinned = readTarget({ ...owner, key_id: key.accessKeyId });
    }
    if (classify && t.type === "iam.role") roles.delete(live.id);
    if (classify && t.type === "iam.role" && live.trust && p.roleConsumers) {
      if (assumed + 2 > ASSUMES_PER_SWEEP || !timeLeft()) throw new OutOfTime();
      assumed += 2;
      const usage = await p.roleConsumers(pinned);
      if (usage && usage.trust === live.trust) {
        const consumers: actorActs.RoleInventory["consumers"][number][] = [];
        const trust = live.trust;
        if (/lambda\.amazonaws\.com/.test(trust)) consumers.push("lambda");
        if (/ecs-tasks\.amazonaws\.com/.test(trust)) consumers.push("ecs_task");
        if (/pods\.eks\.amazonaws\.com/.test(trust)) consumers.push("pod_identity");
        if (/oidc\.eks\./.test(trust)) consumers.push("irsa");
        if (usage.profiles.length) consumers.push("instance_profile");
        // An unrecognized service trust cannot prove the absence of consumers.
        if (!usage.count || consumers.length)
          roles.set(live.id, {
            consumers,
            trust,
            profiles: usage.profiles,
            refresh_h: Math.ceil((live.max ?? 43200) / 3600),
            outside_use: null,
          });
      }
    }
    if (classify && (t.type === "iam.user" || t.type === "iam.access_key")) {
      const user =
        t.type === "iam.user" ? live : await liveOf(plan_id, "aws.iam.user.quarantine", actorActs.userOfKey(pinned));
      if (!user) return null;
      const login = (await user.iam.getLoginProfile(user.name)).state === "present";
      const keys = await all((k) => user.iam.listAccessKeys(user.name, k));
      if (keys.some((k) => k.userName !== user.name) || new Set(keys.map((k) => k.accessKeyId)).size !== keys.length)
        return null;
      if (t.type === "iam.access_key" && !keys.some((k) => k.accessKeyId === pinned.key_id && k.status === "Active"))
        return null;
      let used = 0;
      const keyAction = actionOf(KEY_ACT);
      if (!keyAction) return null;
      for (const key of keys) {
        if (!timeLeft()) throw new OutOfTime();
        const target: DefendTarget = { ...pinned, type: "iam.access_key", key_id: key.accessKeyId };
        const reader = p.iam(await session(plan_id, keyAction, target));
        const activity = await reader.getAccessKeyLastUsed(key.accessKeyId);
        if (activity.userName !== user.name) return null;
        if (activity.lastUsedDate && activity.lastUsedDate.getTime() >= p.now() - 86400000) used++;
      }
      // API-only and active programmatic credentials cannot rule out workload use.
      users.set(user.id, {
        console_signin: login,
        keys_used_24h: used,
        workload_consumer: !login || keys.some((k) => k.status === "Active"),
      });
    }
    return pinned;
  }

  async function observeEc2(
    plan_id: string,
    t: DefendTarget,
    expectedVpc?: string,
  ): Promise<response.StepObservation | null> {
    const action = actionOf(EC2_ISOLATE_ACTION);
    if (
      action === undefined ||
      t.cloud !== "aws" ||
      t.type !== "ec2.instance" ||
      !inScope.has(String(t.account)) ||
      p.ec2 === undefined ||
      p.asg === undefined
    )
      return null;
    if (!timeLeft()) throw new OutOfTime("no scheduled check time left");
    const keys = await session(plan_id, action, t);
    const region = String(t.region);
    const ec2 = p.ec2(keys, region);
    const asg = p.asg(keys, region);
    const id = String(t.instance_id);
    const host = await ec2.describeInstances([id], null).then(
      (r) => r.items.find((i) => i.instanceId === id),
      (e: unknown) => {
        if (/\.NotFound$/.test(String((e as { code?: unknown } | null)?.code))) return undefined;
        throw e;
      },
    );
    const http = host?.metadataOptions?.httpEndpoint;
    if (
      host === undefined ||
      host.ownerId !== t.account ||
      host.state !== "running" ||
      host.vpcId === null ||
      !VPC_ID.test(host.vpcId) ||
      (expectedVpc !== undefined && host.vpcId !== expectedVpc) ||
      (http !== "enabled" && http !== "disabled")
    )
      return null;
    assertIsolatable(host.tags, p.instance, p.nodeGroupHash?.(), config.settings.wardensec_node_groups);
    const vpc = host.vpcId;
    const expected = host.networkInterfaces.map((n) => n.networkInterfaceId).sort();
    if (
      expected.length === 0 ||
      expected.length > MAX_ENIS ||
      new Set(expected).size !== expected.length ||
      !expected.every((x) => ENI_ID.test(x))
    )
      return null;
    const live = (
      await all((k) =>
        ec2.describeNetworkInterfaces({ filters: [{ name: "attachment.instance-id", values: [id] }] }, k),
      )
    ).sort((a, b) => (a.networkInterfaceId < b.networkInterfaceId ? -1 : 1));
    if (
      live.length !== expected.length ||
      !live.every(
        (e, i) =>
          e.networkInterfaceId === expected[i] &&
          e.ownerId === t.account &&
          !e.requesterManaged &&
          e.interfaceType !== "trunk" &&
          e.interfaceType !== "branch" &&
          e.attachment?.instanceId === id &&
          e.vpcId === vpc &&
          host.networkInterfaces
            .find((n) => n.networkInterfaceId === e.networkInterfaceId)
            ?.groups?.map((g) => g.groupId)
            .sort()
            .join() ===
            e.groups
              .map((g) => g.groupId)
              .sort()
              .join() &&
          e.groups.length >= 1 &&
          e.groups.length <= 16 &&
          e.groups.every((g) => SG_ID.test(g.groupId)),
      )
    )
      return null;
    const ids = [...new Set(live.flatMap((e) => e.groups.map((g) => g.groupId)))];
    const groups = await all((k) => ec2.describeSecurityGroups({ ids }, k));
    if (
      groups.length !== ids.length ||
      !ids.every((id) => groups.some((g) => g.groupId === id && g.vpcId === vpc && g.ownerId === t.account))
    )
      return null;
    const isoGroups = (
      await all((k) =>
        ec2.describeSecurityGroups(
          {
            filters: [
              { name: "vpc-id", values: [vpc] },
              { name: `tag:${ISOLATION_KEY}`, values: [vpc] },
            ],
          },
          k,
        ),
      )
    ).filter((g) => g.vpcId === vpc && g.tags.some((tag) => tag.key === ISOLATION_KEY && tag.value === vpc));
    if (isoGroups.length > 1) return null;
    const existingIso = isoGroups[0];
    if (existingIso !== undefined) {
      if (existingIso.ownerId !== t.account) return null;
      const rules = await all((k) => ec2.describeSecurityGroupRules(existingIso.groupId, k));
      if (rules.length > 0) return null;
    }
    const member = (await all((k) => asg.describeAutoScalingInstances([id], k))).find((x) => x.instanceId === id);
    let asg_arn: string | null = null;
    let asgFacts: { min: number; desired: number } | null = null;
    if (member !== undefined) {
      const g = (await all((k) => asg.describeAutoScalingGroups([member.groupName], k))).find(
        (x) => x.groupName === member.groupName,
      );
      if (
        typeof g?.groupArn !== "string" ||
        !g.groupArn.startsWith(`arn:${p.partition}:autoscaling:${region}:${String(t.account)}:autoScalingGroup:`) ||
        !g.groupArn.endsWith(`:autoScalingGroupName/${member.groupName}`)
      )
        return null;
      asg_arn = g.groupArn;
      asgFacts = { min: g.minSize, desired: g.desiredCapacity };
    }
    const reclaim = isolationCaveats({ asg: asgFacts, node_group: null, instance_tags: host.tags });
    instances.set(id, {
      cluster_node: reclaim.cluster_node,
      tags: host.tags,
      asg: member?.groupName ?? null,
      node_may_be_reclaimed: reclaim.node_may_be_reclaimed || !!member,
    });
    const at = formatUtcSeconds(Math.floor(p.now() / 1000) * 1000);
    return {
      observed: {
        identity: id,
        vpc_id: vpc,
        eni_ids: expected,
        asg_arn,
        prior: {
          enis: expected,
          groups: Object.fromEntries(live.map((e) => [e.networkInterfaceId, e.groups.map((g) => g.groupId).sort()])),
          http_endpoint: http,
          asg: member?.groupName ?? null,
        },
        blast: { enis: live.length },
        caveats: [
          "existing_connections_persist",
          "link_local_unfiltered",
          "workload_sessions_fail",
          ...reclaim.caveats,
        ],
        partial: true,
      },
      dry_run: { method: "live_reread", outcome: "would_succeed", at },
    };
  }

  // The signed switch provisions named sets. Only ACL references supply their assigned ids.
  const wafRefs = new Map<string, Map<string, string[]>>();
  async function sets(plan_id: string, account: string, region: string, scope: "REGIONAL" | "CLOUDFRONT") {
    const key = [plan_id, account, region, scope].join("/");
    const ready = wafRefs.get(key);
    if (ready) return ready;
    const refs = new Map<string, string[]>();
    const action = actionOf(WAF_ACT);
    if (
      !addresses.block_sets ||
      !action ||
      !p.waf ||
      !inScope.has(account) ||
      (scope === "CLOUDFRONT" && region !== "us-east-1")
    )
      return refs;
    const prefix = ["arn", p.partition, "wafv2", region, account, scope === "REGIONAL" ? "regional" : "global"].join(
      ":",
    );
    const keys = await session(plan_id, action, { cloud: "aws", account, region, arn: `${prefix}/webacl/list` });
    const waf = p.waf(keys, region);
    const acls = await all((token) => waf.listWebACLs(scope, token));
    if (acls.length > OBSERVES_PER_ASK) throw new RangeError("too many web ACLs");
    for (const acl of acls) {
      if (!timeLeft()) throw new OutOfTime();
      if (acl.arn !== `${prefix}/webacl/${acl.name}/${acl.id}`) throw new RangeError("foreign web ACL");
      for (const arn of await waf.webAclIpSetArns(scope, acl.name, acl.id)) {
        if (arn.startsWith(`${prefix}/ipset/wardensec-block-v`)) refs.set(arn, [...(refs.get(arn) ?? []), acl.arn]);
      }
    }
    wafRefs.set(key, refs);
    return refs;
  }

  /** What one act on one pinned target would record and bind, read live; null when it is not a read this release makes. */
  async function observe(
    plan_id: string,
    act: PlanActionId,
    t: DefendTarget,
    expectedVpc?: string,
  ): Promise<response.StepObservation | null> {
    if (containment(act) || act === KEY_ACT || act === WAF_ACT || act.endsWith(".unshare")) {
      const a = actionOf(act);
      if (
        !a ||
        a.target !== (t.cloud === "k8s" ? t.kind : t.type) ||
        !scoped(t, inScope, clusters) ||
        protectedTarget(t) ||
        !actorActs.offeredOn(act, installHosting(p.hosting).hosting) ||
        (t.cloud === "k8s" && !p.kube) ||
        !counted(observed, plan_id, OBSERVES_PER_ASK)
      )
        return null;
      if (!timeLeft()) throw new OutOfTime("no scheduled check time left");
      const keys = await session(plan_id, a, t);
      let prior: Obj | null;
      if (act === KEY_ACT) {
        const iam = p.iam(keys);
        const name = nameOf(String(t.arn));
        const matches = (await all((k) => iam.listAccessKeys(name, k))).filter((k) => k.accessKeyId === t.key_id);
        const key = matches[0];
        if (
          matches.length !== 1 ||
          !key ||
          key.userName !== name ||
          key.status !== "Active" ||
          !(await liveOf(plan_id, act, t))
        )
          return null;
        prior = { status: key.status };
      } else if (act === WAF_ACT && p.waf) {
        if (!addresses.block_sets || addressGuard(String(t.address), addresses.guards)) return null;
        const scope = String(t.arn).includes(":global/") ? "CLOUDFRONT" : "REGIONAL";
        const ref = (await sets(plan_id, String(t.account), String(t.region), scope)).get(String(t.arn));
        if (!ref) return null;
        const name = blockSetFor(String(t.address));
        const set = await p.waf(keys, String(t.region)).getIPSet(scope, name, String(t.ipset_id));
        if (
          set.arn !== t.arn ||
          set.id !== t.ipset_id ||
          set.name !== name ||
          set.ipVersion !== (name.endsWith("v6") ? "IPV6" : "IPV4") ||
          !set.lockToken ||
          set.addresses.some((address) => canonicalCidr(address) === t.address) ||
          // The ledger must also be able to record the list with this address present for undo.
          set.addresses.length >= MAX_DATA_ITEMS
        )
          return null;
        prior = { addresses: set.addresses.map(canonicalCidr).sort(), referenced_by: ref };
      } else if (act.endsWith(".unshare") && p.ec2) {
        const ec2 = p.ec2(keys, String(t.region));
        const id = identityOf(t);
        const shares =
          t.type === "ec2.snapshot" ? await ec2.describeSnapshotSharing(id) : await ec2.describeImageSharing(id);
        const outside = outsideOf(shares, estate);
        if (
          !outside.length ||
          shares.length > MAX_DATA_ITEMS ||
          (await ec2.describeResourceTags(id)).some((tag) => tag.key === UNSHARE_TAG)
        )
          return null;
        prior = {
          outside_accounts: outside.flatMap((s) => ("group" in s ? [] : ["userId" in s ? s.userId : shareKey(s)])),
          public: outside.some((s) => "group" in s),
        };
      } else if (t.cloud === "k8s" && p.kube) {
        const arn = String(t.cluster_arn);
        prior = await observeKube(p.kube(keys, String(arn.split(":")[3]), arn), t, p.nodeGroupHash?.());
      } else if (t.type === "eks.access_entry" && p.entry) {
        // The entry names its principal by ARN only, and the signed list may hold that principal's unique id alone.
        const type = String(t.principal_arn).includes(":user/") ? "iam.user" : "iam.role";
        const account = String(t.principal_arn).split(":")[4] ?? "";
        const owner = {
          cloud: "aws",
          account,
          region: "global",
          type,
          arn: t.principal_arn,
        } as unknown as DefendTarget;
        const live = await liveOf(plan_id, RESOLVE_ACT[type] ?? "", owner);
        // A principal in an account Defend does not act in cannot be read. Its ARN is still checked.
        if (live === null && inScope.has(account)) return null;
        if (identityProtected(t, new Set(protectedPins(authority)), live?.id)) throw new Answer("ProtectedTarget");
        prior = await observeEntry(p.entry(keys, String(t.region), t), t);
      } else if (t.type === "s3.bucket" && p.bucket) prior = await observeBucket(p.bucket(keys, p.iam_region, t), t);
      else return null;
      if (!prior) return null;
      const already = Object.values(prior).every((v) => v === true);
      return {
        observed: { identity: identityOf(t), prior, blast: {}, caveats: a.caveats, partial: true },
        dry_run: {
          method: "live_reread",
          outcome: already ? "already" : "would_succeed",
          at: formatUtcSeconds(Math.floor(p.now() / 1000) * 1000),
        },
      };
    }
    if (act === ECS_ISOLATE) {
      const action = actionOf(act);
      if (!action || !p.ecs || !inScope.has(String(t.account)) || !counted(observed, plan_id, OBSERVES_PER_ASK))
        return null;
      if (!timeLeft()) throw new OutOfTime("no scheduled check time left");
      const reader = p.ecs(await session(plan_id, action, t), String(t.region));
      const result = await readTaskNetwork(reader, t).catch((e: unknown) => {
        if (e instanceof Answer) return null;
        throw e;
      });
      if (!result || result.isolated) return null;
      return {
        observed: {
          identity: String(t.arn),
          prior: result.network,
          blast: { enis: 1 },
          caveats: action.caveats,
          partial: true,
        },
        dry_run: {
          method: "live_reread",
          outcome: "would_succeed",
          at: formatUtcSeconds(Math.floor(p.now() / 1000) * 1000),
        },
      };
    }
    if (act === EC2_ISOLATE_ACTION) {
      if (!counted(observed, plan_id, OBSERVES_PER_ASK)) return null;
      return observeEc2(plan_id, t, expectedVpc);
    }
    if (!OBSERVED_ACTS.test(act)) return null;
    if (!counted(observed, plan_id, OBSERVES_PER_ASK)) return null;
    const live = await liveOf(plan_id, act, t);
    if (live === null) return null;
    const role = t.type === "iam.role";
    const prior: Record<string, Json> = {};
    let quota = false;
    let already = false;
    const attached = (
      await all((k) =>
        role ? live.iam.listAttachedRolePolicies(live.name, k) : live.iam.listAttachedUserPolicies(live.name, k),
      )
    )
      .map((x) => x.policyArn)
      .sort();
    if (attached.includes(`arn:${p.partition}:iam::aws:policy/AdministratorAccess`)) {
      const account = String(t.account);
      observedAdmins.set(account, new Set([...(observedAdmins.get(account) ?? []), live.id]));
    }
    prior.attached = attached;
    if (act.endsWith(".fence")) {
      if (role && live.max !== null) prior.max_session_s = live.max;
      already = attached.includes(fencePolicyArn(String(t.arn), p.instance));
    } else if (act.endsWith(".quarantine")) {
      prior.boundary = live.b;
      quota = attached.length >= QUOTA;
      already = attached.includes(DENY_ALL(String(t.account), p.partition));
    }
    const at = formatUtcSeconds(Math.floor(p.now() / 1000) * 1000);
    return {
      observed: {
        identity: live.id,
        ...(quota ? { managed_policy_quota_full: true } : {}),
        prior,
        blast: {},
        caveats: [],
        // Kubernetes access was not read: the plan never claims the effect is complete.
        partial: true,
      },
      dry_run: { method: "live_reread", outcome: already ? "already" : "would_succeed", at },
      ...(act === "aws.iam.role.fence" && live.max !== null ? { time_box_s: live.max + 300 } : {}),
    };
  }

  // Scan rows are hints. Verify the identity and direct grant of every candidate with the same scoped
  // observe reader. A missing row, indirect grant, boundary or partial scan cannot establish a last path.
  async function adminCensus(planId: string, candidates: CaseForDefend["admin_candidates"]) {
    const admins = new Map<string, string[]>();
    for (const [account, targets] of observedAdmins) {
      const rows = candidates?.filter((t) => t.account === account) ?? [];
      if (!rows.length || ![...targets].every((id) => rows.some((t) => t.unique_id === id))) continue;
      const confirmed: string[] = [];
      for (const t of rows) {
        if (!timeLeft() || assumed >= ASSUMES_PER_SWEEP || !counted(observed, planId, OBSERVES_PER_ASK)) break;
        const role = t.type === "iam.role";
        try {
          const live = await liveOf(planId, role ? "aws.iam.role.quarantine" : "aws.iam.user.quarantine", t);
          if (!live || live.b !== null) break;
          const policies = await all((k) =>
            role ? live.iam.listAttachedRolePolicies(live.name, k) : live.iam.listAttachedUserPolicies(live.name, k),
          );
          if (!policies.some((x) => x.policyArn === `arn:${p.partition}:iam::aws:policy/AdministratorAccess`)) break;
          confirmed.push(live.id);
        } catch (e) {
          unreadItem(e);
          break;
        }
      }
      if (confirmed.length === rows.length) admins.set(account, confirmed);
    }
    return admins;
  }

  const locations = new Map<string, string>();
  let index: ReturnType<typeof readIndex> | undefined;
  const indexNow = () => (index ??= readIndex(p.inputs, p.now() - INDEX_WINDOW_MS, p.now(), { locations }));

  /** Fetch only companions of matching index rows. Missing, capped or unbound evidence proves nothing. */
  async function verifiedEvents(rows: readonly IndexEntry[], files: ReadonlyMap<string, string> = locations) {
    const keys = new Set<string>();
    const wanted = new Map<string, IndexEntry>();
    for (const r of rows) {
      const key = bodiesKeyOf(files.get(refOf(r)) ?? "");
      if (!key) return null;
      keys.add(key);
      wanted.set(r.sha256, r);
    }
    if (!keys.size || keys.size > 8 || wanted.size > 512) return null;
    if (!timeLeft()) throw new OutOfTime();
    const now = p.now();
    const kept = await readBodies(p.inputs, now - INDEX_WINDOW_MS, now, (b) => wanted.has(bodySha256(b)), keys);
    if (!kept.complete) return null;
    const out = new Map<string, AuthenticEvent>();
    for (const body of kept.bodies) {
      const a = authenticEvent(body, { accounts: inScope });
      if (!a.ok) continue;
      const e = a.event;
      const r = wanted.get(e.sha256);
      const at = Date.parse(e.event_time);
      if (
        r &&
        refOf(r) === refOf(e) &&
        r.region === e.region &&
        r.event_name === e.event_name &&
        r.event_time === e.event_time &&
        at > now - INDEX_WINDOW_MS &&
        at <= now
      )
        out.set(refOf(e), e);
    }
    return out.size === rows.length ? [...out.values()] : null;
  }

  async function mutations(account: string, name: string, since: number) {
    const now = p.now();
    if (since < now - INDEX_WINDOW_MS || since > now || !timeLeft()) return null;
    // A rise can use only the period since review. Bound even a heavily backlogged minute.
    const files = new Map<string, string>();
    const index = await readIndex(p.inputs, since, now, {
      locations: files,
      maxObjects: 32,
      maxEntries: 512,
      keep: (r) => r.account === account && r.event_name === name && Date.parse(r.event_time) >= since,
    });
    return index.complete ? verifiedEvents([...index.entries.values()], files) : null;
  }
  let events: Promise<ReadonlyMap<string, response.EventStanding>> | null = null;
  const indexed = (): Promise<ReadonlyMap<string, response.EventStanding>> => {
    events ??= indexNow().then(
      (r) => new Map(r.complete ? [...r.entries.values()].map((e) => [e.event_id, "indexed" as const]) : []),
      () => new Map(),
    );
    return events;
  };
  async function observeListener(plan_id: string, t: DefendTarget): Promise<refs.SeenItem> {
    const action = actionOf(LISTENER_POLICY_ACTION);
    if (action === undefined || p.listener === undefined || !counted(observed, plan_id, 1)) {
      return { ok: false, why: "unobservable" };
    }
    const reader = p.listener(await session(plan_id, action, t), String(t.region));
    const result = await checkListenerPolicy(reader, t);
    if (!result.ok) return result;
    return {
      ok: true,
      target: t,
      observed: {
        identity: String(t.arn),
        prior: { SslPolicy: result.policy },
        blast: {},
        caveats: ["listener_policy_client_impact"],
        partial: true,
      },
    };
  }
  async function creation(ref: CaseForDefend["actors"][number]["because"]["events"][number]) {
    if (!inScope.has(ref.account)) return { ok: false, why: "creation_foreign" } as const;
    const index = await indexNow();
    if (!index.complete) return { ok: false, why: "creation_unread" } as const;
    const entry = index.entries.get(refOf(ref));
    if (entry === undefined) return { ok: false, why: "creation_missing" } as const;
    if (entry.region !== ref.region) return { ok: false, why: "creation_foreign" } as const;
    const at = Date.parse(entry.event_time);
    if (!(at > p.now() - INDEX_WINDOW_MS && at <= p.now())) return { ok: false, why: "creation_missing" } as const;
    if (!timeLeft()) throw new OutOfTime("no scheduled check time left");
    const kept = await readBodies(p.inputs, at, p.now(), (body) => body.includes(ref.event_id));
    if (!kept.complete) return { ok: false, why: "creation_unread" } as const;
    for (const body of kept.bodies) {
      const event = authenticEvent(body, { accounts: inScope });
      if (
        event.ok &&
        refOf(event.event) === refOf(ref) &&
        event.event.region === ref.region &&
        event.event.sha256 === entry.sha256
      )
        return event;
    }
    return { ok: false, why: "creation_missing" } as const;
  }
  async function repairs(
    planId: string,
    actors: readonly DefendActor[],
    entries: CaseForDefend["access_entries"],
    available: ReadonlySet<PlanActionId>,
    ids: ReadonlySet<string>,
    observations: Map<string, response.StepObservation>,
  ) {
    const edges: SecureEdge[] = [];
    const byActor = new Map<string, actorActs.BlockSetRef>();
    const setsSeen = new Set<string>();
    const retained = new Map<string, Promise<AuthenticEvent | null>>();
    const result = { edges, block_sets: { byActor, setsSeen } };
    const index = await indexNow();
    if (!index.complete) return result;
    async function addRepair(repair: SecureEdge, exposure: NonNullable<ReturnType<typeof exposureOf>>) {
      const step = secureEdge(repair, available).steps[0];
      if (!step || identityProtected(step.target, ids)) return;
      const k = response.observationKey(step.act, step.target);
      const live =
        observations.get(k) ??
        (await observe(planId, step.act, step.target).catch((e: unknown) => {
          if (e instanceof Answer && e.outcome === "ProtectedTarget") return null;
          throw e;
        }));
      if (!live || !stillExposed(exposure, live.observed.prior)) return;
      observations.set(k, live);
      edges.push(repair);
    }
    for (const a of actors) {
      if (a.entry !== "lineage" || !a.exact) continue;
      for (const ref of a.because.events) {
        if (observations.size >= OBSERVES_PER_ASK || !timeLeft()) break;
        const key = refOf(ref);
        const entry = index.entries.get(key);
        if (!entry || entry.region !== ref.region || (!addresses.block_sets && !repairEvent(entry.event_name)))
          continue;
        let body = retained.get(key);
        if (!body) {
          if (retained.size >= OBSERVES_PER_ASK) break;
          body = verifiedEvents([entry])
            .then((events) => events?.[0] ?? null)
            .catch(unreadItem);
          retained.set(key, body);
        }
        const e = await body;
        if (!e || e.detail.errorCode || e.detail.errorMessage) continue;
        const source = e.detail.sourceIPAddress;
        const host =
          typeof source === "string" ? canonicalHost(source + (source.includes(":") ? "/128" : "/32")) : null;
        const ipActor = a.exact.kind === "ip";
        if (ipActor ? a.exact.address !== host : !madeBy(e, a)) continue;
        const edge = (kind: SecureEdge["kind"], target: DefendTarget): SecureEdge => ({
          kind,
          target,
          by: a.actor_id,
          attacker_created: false,
          shared_role_test_passed: false,
          because: { statement_ids: a.because.statement_ids, events: [ref] },
        });
        const exposure = ipActor ? null : exposureOf(e, p.partition, estate, entries);
        if (exposure) await addRepair(edge(exposure.kind, exposure.target), exposure).catch(unreadItem);
        if (!host || !addresses.block_sets || !available.has(WAF_ACT) || addressGuard(host, addresses.guards)) continue;
        try {
          const { account, region } = e;
          const name = blockSetFor(host);
          const filter = (sets: Map<string, string[]>) =>
            [...sets.keys()].filter((arn) => arn.includes(`/ipset/${name}/`));
          let arns = filter(await sets(planId, account, region, "REGIONAL"));
          if (!arns.length && region === "us-east-1") arns = filter(await sets(planId, account, region, "CLOUDFRONT"));
          const arn = arns[0];
          if (!arn || arns.length !== 1) continue;
          const set = { account, region, arn, ipset_id: arn.slice(arn.lastIndexOf("/") + 1) };
          const target = readTarget({ ...set, cloud: "aws", type: "wafv2.ipset", address: host });
          const k = response.observationKey(WAF_ACT, target);
          const live = observations.get(k) ?? (await observe(planId, WAF_ACT, target));
          if (!live) continue;
          observations.set(k, live);
          setsSeen.add(arn);
          if (ipActor) byActor.set(a.actor_id, set);
          else edges.push(edge("block_source", target));
        } catch (e) {
          unreadItem(e);
        }
      }
    }
    return result;
  }
  return {
    resolve,
    observe,
    observeListener,
    indexed,
    creation,
    indexNow,
    inventory,
    adminCensus,
    addresses,
    mutations,
    resetInventory,
    repairs,
  };
}

/** The pinned targets of one exact target, or null when any of them did not resolve. */
async function pinExact(
  e: ExactTarget,
  pin: (t: DefendTarget) => Promise<DefendTarget | null>,
): Promise<ExactTarget | null> {
  const x = { ...e } as Record<string, unknown>;
  for (const k of ["target", "issuer", "role"]) {
    const t = x[k] as DefendTarget | null | undefined;
    if (t === undefined || t === null) continue;
    const pinned = await pin(t);
    if (pinned === null) return null;
    x[k] = pinned;
  }
  return x as unknown as ExactTarget;
}

const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

export function addressFacts(p: Pick<PlanStepPorts, "own_addresses">, settings: Obj) {
  const e = settings.estate_egress;
  const own = strings(isObj(e) ? e.own : e);
  return {
    guards: { own: [...p.own_addresses, ...own], keepers: strings(isObj(e) ? e.keepers : undefined) },
    block_sets: blockSetsOn(settings),
  };
}

export function signedFacts(settings: Obj): SignedClassFacts {
  return { crown_jewel_accounts: strings(settings.crown_jewel_accounts), raise_class: strings(settings.raise_class) };
}

/** Step 11 over the verifier's own transport. */
export function planSteps(p: PlanStepPorts, facts: SweepFacts) {
  const random = p.random ?? ((n: number) => new Uint8Array(randomBytes(n)));

  const tries = new Map<string, number>();
  const triesOf = (id: string): number => tries.get(id) ?? 0;

  async function pending(): Promise<(PlanAsk | refs.RefAsk)[]> {
    const answered = new Set<string>();
    const own = facts.listing ?? new Set((await p.store.scan(["defend/plans/", PLAN_TRIES_PREFIX])).keys);
    for (const k of own) {
      if (k.startsWith(PLAN_TRIES_PREFIX)) {
        const m = /^([0-9A-HJKMNP-TV-Z]{26})\/[1-9][0-9]?\.json$/.exec(k.slice(PLAN_TRIES_PREFIX.length));
        if (m?.[1] !== undefined) tries.set(m[1], triesOf(m[1]) + 1);
      } else if (k.startsWith("defend/plans/")) answered.add(idOf(k) ?? "");
    }
    const now = p.now();
    const asks = (await p.store.scan([...hours(CASE_PLANS_PREFIX, now), ...hours(PLAN_REQUESTS_PREFIX, now)])).keys;
    const proposals: string[] = [];
    for (const h of hours(PROPOSALS_PREFIX, now)) {
      for (const k of await p.inputs.list(h)) proposals.push(k);
    }
    const keys = [...asks, ...proposals]
      .filter((k) => idOf(k) !== null && !answered.has(idOf(k) as string))
      // Asks not yet tried first, oldest first: an ask that keeps failing never holds the line.
      .sort((a, b) => {
        const [x, y] = [idOf(a) as string, idOf(b) as string];
        return triesOf(x) - triesOf(y) || (x < y ? -1 : x > y ? 1 : 0);
      })
      .slice(0, ASK_READS_PER_SWEEP);
    const out: (PlanAsk | refs.RefAsk)[] = [];
    const instance = facts.served?.install?.instance_id ?? "";
    for (const key of keys) {
      const text = await readText(key);
      const ref = key.startsWith(PLAN_REQUESTS_PREFIX);
      const ask = text === null ? null : ref ? readRefAsk(key, text, instance) : readAsk(key, text, instance);
      if (ask !== null) out.push(ask);
    }
    return out;
  }

  /** One input's text: the console's under the tamper rule (DefendStore), the scanner's through the input reader. */
  async function readText(key: string): Promise<string | null> {
    if (key.startsWith(CASE_PLANS_PREFIX) || key.startsWith(PLAN_REQUESTS_PREFIX) || key.startsWith("defend/")) {
      const r = await p.store.read(key);
      return r.state === "present" ? r.text : null;
    }
    return (await p.inputs.get(key))?.text ?? null;
  }

  async function refuse(
    ask: PlanAsk | refs.RefAsk,
    why: PlanAskRefusal | RefusalCode,
    field?: refs.RefusalField,
    action?: { action_id: DefendAction["id"]; action_name: string; reason: string },
    target?: DefendTarget,
    // A refused isolation pages even where the record names no target.
    isolation = target?.type === "ec2.instance",
  ): Promise<undefined> {
    const about = "kind" in ask ? { request_sha256: ask.request_sha256 } : { case_id: ask.case_id };
    const named = field === undefined ? {} : { field };
    const protection =
      target &&
      (identityPins(target)
        .map((pin) => facts.authority?.recovery_ids?.get(pin))
        .find(Boolean) ??
        (identityProtected(target, new Set()) ? "reserved" : "customer"));
    const result = await p.store.putOnce(
      `${REFUSED_PREFIX}${ask.id}.json`,
      canon({
        v: 1,
        plan_id: ask.id,
        ...about,
        why,
        ...named,
        ...action,
        ...(target && protection ? { target, protection } : {}),
      }),
    );
    const told =
      action ??
      (why === "protected_target" && isolation
        ? { action_id: ISOLATE, action_name: ACTION_WORDS[ISOLATE].name, reason: "the host is protected" }
        : undefined);
    if (told !== undefined && result === "written")
      await p
        .mailRefusal?.(`${told.action_name} (${told.action_id}) was refused because ${told.reason}.`)
        .catch(() => undefined);
    p.log.info("defend.plan.answered", { outcome: why, field: field ?? null });
  }

  /** A failed build: refused `unread` when it was the ask's last chance, else marked as one more try. */
  async function failedOnce(ask: PlanAsk | refs.RefAsk, outOfTime: boolean): Promise<void> {
    const hour = 3_600_000;
    // The sweep lists the current hour and the two before it: an ask in the oldest of them is not listed next hour.
    const lastHour = Math.floor(ulidMs(ask.id) / hour) <= Math.floor(p.now() / hour) - 2;
    const n = triesOf(ask.id) + (outOfTime ? 0 : 1);
    if (lastHour || n >= MAX_PLAN_TRIES) return refuse(ask, "unread");
    if (!outOfTime)
      await p.store.putOnce(`${PLAN_TRIES_PREFIX}${ask.id}/${n}.json`, canon({ v: 1, plan_id: ask.id, n }));
  }

  /**
   * An undo or renew request: answered from the ledger as the act steps hold it this sweep. The record of what the
   * answer covers is written first and the answer last, so an answer never stands without its record.
   */
  async function answerRefAsk(ask: refs.RefAsk, build: string, reads: ReturnType<typeof sweepReads>): Promise<void> {
    if (ask.intent === "apply" && ask.act_ref === null) {
      const action = refs.unavailableAction(ask, p.hosting);
      if (action !== undefined)
        return refuse(ask, "not_allowed", "action", {
          action_id: action.id,
          action_name: ACTION_WORDS[action.id].name,
          reason: action.id === actorActs.PERIMETER_ACTION ? actorActs.PERIMETER_WITHHELD : ECS_NO_CLUSTER,
        });
    }
    const auth = facts.authority;
    const led = p.refs === undefined || auth === null ? null : await p.refs();
    if (led === null || auth === null) throw new RangeError("the ledger is not readable now");
    const ctx = { now_ms: p.now(), build, roster: auth.roster, limits: auth.limits };
    // A new act's checks that read nothing come first, so a misfit is named as one and never costs a live read.
    const apply = ask.intent === "apply" && ask.act_ref === null;
    const early = apply ? refs.applyMisfit(ask) : null;
    if (early !== null && !early.ok) return refuse(ask, early.why, early.field);
    const protectedIds = new Set(protectedPins(auth));
    const seen = apply ? await seenOf(ask, reads) : [];
    const a = apply
      ? refs.answerApply(ask, seen, led, {
          ...ctx,
          install: p.instance,
          signed: signedFacts(facts.config?.settings ?? {}),
          addresses: reads.addresses,
          protected_ids: protectedIds,
        })
      : refs.answerRef(ask, led, ctx);
    if (!a.ok) {
      const held =
        a.why === "protected_target" ? seen.find((s) => s.ok && identityProtected(s.target, protectedIds)) : null;
      return refuse(ask, a.why, a.field, undefined, held?.ok ? held.target : undefined);
    }
    const ref = canon(a.ref);
    if ((await p.store.putOnce(refs.planRefKey(ask.id), ref)) !== "written") {
      const r = await p.store.read(refs.planRefKey(ask.id));
      if (r.state !== "present" || r.text !== ref) return refuse(ask, "unread");
    }
    await p.store.putOnce(`defend/plans/${ask.id}.json`, canon(a.plan));
    p.log.info("defend.plan.answered", { outcome: "built", parts: 1, current: "kept" });
  }

  /** A target in the signed Defend scope: one never read otherwise, and named as out of it rather than gone. */
  const inScope = (t: DefendTarget): boolean =>
    scoped(t, new Set(facts.config?.scope.accounts), facts.config?.scope.clusters ?? []);

  /** Each requested item's target pinned and observed live under its own act's session, or why it was not. */
  async function seenOf(ask: refs.RefAsk, reads: ReturnType<typeof sweepReads>): Promise<refs.SeenItem[]> {
    const out: refs.SeenItem[] = [];
    for (const raw of ask.items) {
      const x = raw as Obj;
      const act = String(x.action) as PlanActionId;
      const t = x.target as unknown as DefendTarget;
      if (act === LISTENER_POLICY_ACTION) {
        out.push(inScope(t) ? await reads.observeListener(ask.id, t) : { ok: false, why: "out_of_scope" });
        continue;
      }
      const observable = actorActs.offeredOn(act, installHosting(p.hosting).hosting);
      if (!observable || !inScope(t)) {
        out.push({ ok: false, why: observable ? "out_of_scope" : "unobservable" });
        continue;
      }
      if (act === WAF_ACT) {
        const why = reads.addresses.block_sets
          ? addressGuard(String(t.address), reads.addresses.guards)
          : "class_disabled";
        if (why) {
          out.push({ ok: false, why });
          continue;
        }
      }
      const pinned = await reads.resolve(ask.id, t);
      const o = pinned === null ? null : await reads.observe(ask.id, act, pinned).catch(podRefusal);
      if (typeof o === "string") {
        out.push({ ok: false, why: o });
        continue;
      }
      out.push(
        pinned === null || o === null ? { ok: false, why: "gone" } : { ok: true, target: pinned, observed: o.observed },
      );
    }
    return out;
  }

  async function answer(
    ask: PlanAsk,
    reads: ReturnType<typeof sweepReads>,
    build: string,
    refresh?: { seen: CaseForDefend; plan: ResponsePlan; current: () => Promise<boolean> },
  ): Promise<string | undefined> {
    const auth = facts.authority;
    if (auth === null) return;
    const parsed = refresh
      ? { ok: true, value: refresh.seen }
      : parseCaseForDefend((await readText(`${CASES_PREFIX}${ask.case_sha256}.json`)) ?? "");
    if (!parsed.ok || parsed.value.case_id !== ask.case_id) return refuse(ask, "no_case");
    const seen = parsed.value;
    if (seen.case_sha256 !== ask.case_sha256) return refuse(ask, "no_case");
    if (seen.status !== "active_attack" && seen.status !== "suspected") return refuse(ask, "case_closed");
    const protectedIds = new Set(protectedPins(auth));
    const resource = ask.resource;
    const selected = resource === undefined ? null : await resourceOf(seen, resource, reads);
    if (selected !== null && !selected.ok)
      return refuse(ask, selected.why, "field" in selected ? selected.field : undefined);
    if (selected !== null && identityProtected(selected.target, protectedIds))
      return refuse(ask, "protected_target", undefined, undefined, selected.target);
    // A keeper's ticked linked actors join the plan as keeper-added (their steps are always held).
    const ticked = new Set(ask.linked);
    reads.resetInventory();
    const actors: DefendActor[] = [];
    for (const a of selected === null ? seen.actors : [selected.actor]) {
      const exact = a.exact === null ? null : await pinExact(a.exact, (t) => reads.resolve(ask.id, t, true));
      if (selected !== null && exact === null) return refuse(ask, "creation_changed");
      actors.push({ ...a, exact, keeper_added: a.keeper_added || (a.entry === "linked" && ticked.has(a.actor_id)) });
    }
    const c: CaseForDefend = { ...seen, actors };
    const observations = new Map<string, response.StepObservation>();
    const { hosting } = installHosting(p.hosting);
    const available = new Set<PlanActionId>(
      (selected === null ? [...actorActs.OFFERED_ACTS] : [selected.act]).filter(
        (id) => actorActs.offeredOn(id, hosting) && !familySwitchedOff(auth.action_classes, [{ action: id }]),
      ),
    );
    // A read as the cluster role must pin this exact pod before it can displace the manual and node fallback.
    const podAct = "k8s.pod.isolate";
    let unproven: refs.PodRefusal | undefined;
    if (selected === null && available.has(podAct) && p.kube) {
      for (const a of actors) {
        if (a.exact?.kind !== "k8s.pod" || (a.entry === "linked" && !a.keeper_added)) continue;
        const target = a.exact.target;
        const key = response.observationKey(podAct, target);
        if (observations.has(key)) continue;
        const o = await reads.observe(ask.id, podAct, target).catch(podRefusal).catch(unreadItem);
        if (typeof o === "string") unproven ??= o;
        else if (o) observations.set(key, o);
      }
    }
    const { edges, block_sets } = await reads.repairs(
      ask.id,
      selected === null ? actors : [],
      c.access_entries,
      available,
      protectedIds,
      observations,
    );
    const base = {
      inventory: reads.inventory,
      available,
      podObserved: (t: DefendTarget) => observations.has(response.observationKey(podAct, t)),
      block_sets,
      addresses: reads.addresses.guards,
    };
    const rows = actorActs.actorTable(c, base);
    const asks = (code: string) => rows.some((row) => row.tasks.some((task) => task.code === code));
    const held = rows.flatMap((row) =>
      [...row.acts, ...row.tasks].flatMap(({ target }) =>
        target && identityProtected(target, protectedIds) ? [target] : [],
      ),
    );
    for (const target of held) if (typeof target.arn === "string") protectedIds.add(target.arn);
    const noPlan = (why: "no_steps" | "over_caps") => {
      if (refresh) return;
      if (why !== "no_steps") return refuse(ask, why);
      if (held[0] !== undefined) return refuse(ask, "protected_target", undefined, undefined, held[0]);
      // A refusal carries no task list, so its reason is what still tells a person to isolate the pod.
      if (asks("isolate_pod_yourself")) return refuse(ask, unproven ?? "isolate_pod_yourself");
      return refuse(ask, asks("perimeter_unread") ? "perimeter_unread" : why);
    };
    const actorById = new Map(actors.map((a) => [a.actor_id, a]));
    for (const row of rows) {
      const exact = actorById.get(row.actor_id)?.exact;
      const expectedVpc =
        exact?.kind === "ec2.instance" ? exact.vpc_id : exact?.kind === "k8s.pod" ? exact.node?.vpc_id : undefined;
      for (const { act, target } of row.acts) {
        if (act === podAct || observations.has(response.observationKey(act, target))) continue;
        if (observations.size >= OBSERVES_PER_ASK) break;
        const read = reads.observe(ask.id, act, target, expectedVpc);
        const o = await read.catch((e: unknown) => {
          if (e instanceof Answer && e.outcome === "ProtectedTarget") {
            held.push(target);
            protectedIds.add(identityOf(target));
            return null;
          }
          if (target.cloud === "k8s") return unreadItem(e);
          throw e;
        });
        if (o !== null)
          observations.set(
            response.observationKey(act, target),
            resource === undefined ? o : { ...o, time_box_s: resource.time_box_s },
          );
        else if (selected !== null) {
          const why = identityProtected(target, protectedIds) ? "protected_target" : "creation_changed";
          return refuse(ask, why, undefined, undefined, undefined, target.type === "ec2.instance");
        }
      }
    }
    // Secure steps name no actor id. Only an unchanged, unsigned case with one matching lineage citation
    // can carry the earlier target into a new observation. Never reuse the prior binding as a new plan.

    if (refresh && !ask.remainder_of && refresh.plan.case_sha256 === c.case_sha256) {
      for (const s of refresh.plan.steps) {
        if (s.stage !== "secure" || !available.has(s.act) || observations.has(response.observationKey(s.act, s.target)))
          continue;
        const kind =
          s.act === "aws.eks.access_entry.suspend"
            ? "grant_access_entry"
            : s.act === "aws.s3.bucket.block_public"
              ? "open_bucket"
              : null;
        if (!kind) continue;
        const row = DEFEND_ACTIONS.find((a) => a.id === s.act);
        const sources = actors.filter((a) => a.entry === "lineage" && canon(a.because) === canon(s.because));
        const source = sources[0];
        if (
          !source ||
          sources.length !== 1 ||
          !row ||
          !bindsContainment(row, s.target, s.binding) ||
          identityProtected(s.target, protectedIds)
        )
          return;
        const live = await reads.observe(ask.id, s.act, s.target).catch(unreadItem);
        if (!live) continue;
        observations.set(response.observationKey(s.act, s.target), { ...live, time_box_s: s.time_box_s });
        edges.push({
          by: source.actor_id,
          kind,
          target: s.target,
          because: source.because,
          attacker_created: false,
          shared_role_test_passed: false,
        });
      }
    }
    const nonce = (): string => Buffer.from(random(16)).toString("base64url");
    const input: Omit<response.ResponsePlanInput, "plan_id" | "nonce"> = {
      instance_id: facts.served?.install?.instance_id ?? "",
      hub_account_id: p.hub_account_id,
      verifier_build: build,
      drill: false,
      now: formatUtcSeconds(Math.floor(p.now() / 1000) * 1000),
      case: c,
      edges,
      ...base,
      observations,
      limits: auth.limits,
      signed: signedFacts(facts.config?.settings ?? {}),
      protected: { ids: protectedIds, instances: protectedIds, buckets: protectedIds, k8s_uids: protectedIds },
      admins: await reads.adminCensus(ask.id, c.admin_candidates),
      events: await reads.indexed(),
    };
    let plans: ResponsePlan[];
    if (selected !== null) {
      const o = response.buildResponsePlan({
        ...input,
        plan_id: ask.id,
        nonce: nonce(),
        follow: null,
        requestedResource: true,
      });
      if (!o.ok) return noPlan(o.why);
      if (o.plan.steps.length !== 1 || o.plan.steps[0]?.tranche !== "held") return refuse(ask, "not_allowed", "action");
      plans = [o.plan];
    } else if (ask.remainder_of !== null) {
      // The remainder: the steps the earlier plan did not hold, as one plan.
      const earlier = await readText(`defend/plans/${ask.remainder_of}.json`);
      const was = earlier === null ? null : parsePlan(earlier);
      if (!was?.ok || was.value.plan_id !== ask.remainder_of || was.value.case_id !== ask.case_id)
        return refresh ? undefined : refuse(ask, "unread");
      const exclude = new Set(was.value.steps.map((s) => response.observationKey(s.act, s.target)));
      const served = new Set(was.value.steps.flatMap((s) => s.actor_ids));
      if (refresh) {
        const before = parseCaseForDefend((await readText(`${CASES_PREFIX}${was.value.case_sha256}.json`)) ?? "");
        if (!before.ok || before.value.case_id !== ask.case_id || before.value.case_sha256 !== was.value.case_sha256)
          return;
        for (const a of before.value.actors) served.add(a.actor_id);
        // An unsigned console remainder can already serve actors present at the original signature.
        if (refresh.plan.plan_id !== ask.remainder_of)
          for (const step of refresh.plan.steps) for (const id of step.actor_ids) served.delete(id);
      }
      const only = new Set(actors.filter((a) => !refresh || !served.has(a.actor_id)).map((a) => a.actor_id));
      const o = response.buildResponsePlan({ ...input, plan_id: ask.id, nonce: nonce(), exclude, only, follow: null });
      if (!o.ok) return noPlan(o.why);
      plans = [o.plan];
    } else {
      const o = planParts({ ...input, ids: (k) => ({ plan_id: partId(ask.id, k), nonce: nonce() }) });
      if (!o.ok) return noPlan(o.why);
      plans = o.parts.map((x) => x.plan);
    }
    if (refresh && !(await refresh.current())) return;
    return writePlans(ask, plans, refresh !== undefined);
  }

  async function resourceOf(seen: CaseForDefend, resource: CaseResourceAsk, reads: ReturnType<typeof sweepReads>) {
    const creators = creationActors(seen, resource.event_id);
    const source = creators[0];
    if (source === undefined || creators.length !== 1) return { ok: false, why: "creation_missing" } as const;
    const record = await reads.creation(source.ref);
    if (!record.ok) return record;
    const found = readCreatedResource(record.event, source.actor, source.ref);
    if (!found.ok) return found;
    const action = DEFEND_ACTIONS.find((row) => row.id === found.act);
    if (action === undefined || !actorActs.OFFERED_ACTS.has(found.act))
      return { ok: false, why: "not_allowed", field: "action" } as const;
    const field = misfit(action, found.target, resource.time_box_s);
    return field === null ? found : ({ ok: false, why: "not_allowed", field } as const);
  }

  async function writePlans(
    ask: PlanAsk,
    plans: readonly ResponsePlan[],
    scheduled: boolean,
  ): Promise<string | undefined> {
    const texts = plans.map((plan) => {
      const text = canon(plan as unknown as Json);
      const back = parsePlan(text);
      if (!back.ok || canon(back.value as unknown as Json) !== text) throw new RangeError("a plan off its own shape");
      return { key: `defend/plans/${plan.plan_id}.json`, text };
    });
    // The later parts first and part 1 last: part 1 is the answer, so nothing counts as answered until all of it is.
    for (const { key, text } of texts.slice(1).reverse()) {
      if ((await p.store.putOnce(key, text)) === "written") continue;
      // A part an earlier, unfinished build wrote: these parts cannot stand beside it without binding a step twice.
      const r = await p.store.read(key);
      if (r.state !== "present" || r.text !== text) return scheduled ? undefined : refuse(ask, "unread");
    }
    const first = texts[0];
    const plan = plans[0];
    if (!first || !plan) throw new RangeError("no plan");
    if ((await p.store.putOnce(first.key, first.text)) !== "written") return;
    if (!ask.resource) {
      const bytes = rebuild.currentPlanBytes(ask.case_id, ask.id).toString("utf8");
      if (scheduled || (await p.store.putOnce(rebuild.currentPlanKey(ask.case_id), bytes)) === "exists") {
        if ((await p.store.putOnce(rebuild.nextPointer(plan, ask.remainder_of), bytes)) !== "written") return;
      }
    }
    p.log.info("defend.plan.answered", {
      outcome: "built",
      parts: plans.length,
      current: ask.resource ? "kept" : "moved",
    });
    return ask.id;
  }

  return {
    answer,
    async plan_requests(ctx: SweepContext): ReturnType<Step> {
      const cfg = facts.config;
      // Between a release's adoption and its stack step only an undo or a renewal is answered, under the build the live
      // act was taken with. Every other ask waits.
      const gap = facts.build === null && facts.authority?.fault === "kernel_not_adopted";
      const build = gap ? (await p.refs?.())?.entries.at(-1)?.verifier_build : facts.build;
      // No plan without the adopted release, a healthy fold, Defend on and untampered state: a plan names all four.
      if (typeof build !== "string" || cfg === null || facts.tampered) return "ok";
      if (!gap && facts.authority?.health !== "healthy") return "ok";
      const timeLeft = () => ctx.elapsed() < SWEEP_TIMEOUT_MS - PLAN_RESERVE_MS;
      const reads = sweepReads(p, cfg, timeLeft, facts.authority);
      let failed = 0;
      const live = (ask: PlanAsk | refs.RefAsk) => "kind" in ask && ask.intent !== "apply";
      for (const ask of (await pending()).filter((x) => !gap || live(x)).slice(0, PLANS_PER_SWEEP)) {
        if (!timeLeft()) break;
        // A read that failed leaves the ask for the next sweep, behind fresh ones; the others still answer.
        const run = "kind" in ask ? answerRefAsk(ask, build, reads) : answer(ask, reads, build);
        await run.catch(async (e: unknown) => {
          if (e instanceof Answer && e.outcome === "ProtectedTarget") {
            const isolation = "kind" in ask && ask.items.some((i) => isObj(i) && i.action === ISOLATE);
            return refuse(ask, "protected_target", undefined, undefined, undefined, isolation);
          }
          failed++;
          p.log.warn("defend.plan.answered", { outcome: "unread" });
          await failedOnce(ask, e instanceof OutOfTime).catch(() => undefined);
        });
      }
      return failed > 0 ? "failed" : "ok";
    },
  };
}

// Closed cases leave their immutable proposals behind. Only the latest full run's case index tells us which
// versions are still open. The verifier may read runs/ but has no grant on the scanner's cases/current.json.
export function scheduledPlans(p: PlanStepPorts, facts: SweepFacts, timeLeft: () => boolean): rebuild.PlanWakePorts {
  const { store, inputs, now } = p;
  const { config, build } = facts;
  if (!config || !build || !facts.listing) throw new RangeError("no planning authority");
  const reads = sweepReads(p, config, timeLeft, facts.authority);
  const { answer } = planSteps(p, facts);
  const pending = new Map<string, { seen: CaseForDefend; plan: ResponsePlan; signature: string; key: string }>();
  const views = new Map<string, string>();
  async function latest(caseId: string) {
    const scan = await store.scan([`defend/plans/current/${caseId}`]);
    return scan.tampered.length || !scan.keys.length ? null : rebuild.latestPointer(caseId, scan.keys);
  }
  const terminal: rebuild.TerminalPlan[] = [];
  const unread = () => p.log.warn("defend.plan.answered", { outcome: "unread" });
  const runKey = /^runs\/[0-9A-HJKMNP-TV-Z]{26}\.cases\.json$/;
  const latestRun = async () =>
    (await inputs.list("runs/"))
      .filter((k) => runKey.test(k))
      .sort()
      .at(-1);
  let run: string | undefined;

  async function load(id: string, case_id: string) {
    const stored = await store.read(`defend/plans/${id}.json`);
    if (stored.state !== "present") return null;
    const parsed = parsePlan(stored.text);
    if (!parsed.ok) return null;
    const plan = parsed.value;
    if (
      plan.plan_id !== id ||
      plan.case_id !== case_id ||
      plan.instance_id !== p.instance ||
      plan.hub_account_id !== p.hub_account_id ||
      plan.drill ||
      planWordsMismatch(plan) !== null ||
      Date.parse(plan.created) > now()
    )
      return null;
    return { plan, stored };
  }

  async function inspect(case_id: string, sha: string, status: string) {
    if (!timeLeft()) return null;
    const key = await latest(case_id);
    if (!key) return null;
    const pointer = await store.read(key, 4096);
    const id = pointer.state === "present" && rebuild.readCurrentPlan(case_id, Buffer.from(pointer.text));
    if (!id) return null;
    const own = await load(id, case_id);
    if (!own) return null;
    const { plan, stored } = own;
    if (key !== rebuild.currentPlanKey(case_id) && key !== rebuild.nextPointer(plan, rebuild.priorOf(key))) return null;
    const plan_hash = planHash(stored.text);
    const signature = signedPlanKey(plan, plan_hash);
    const signed = await store.read(signature);
    if (signed.state === "tampered") return null;
    const current = {
      changed: plan.case_sha256 !== sha,
      expires_at: plan.expires_at,
      signed: signed.state === "present",
    };
    if (!current.signed && Date.parse(plan.expires_at) > now()) return current;
    const got = parseCaseForDefend((await inputs.get(`${CASES_PREFIX}${sha}.json`))?.text ?? "");
    if (!got.ok || got.value.case_id !== case_id || got.value.case_sha256 !== sha || got.value.status !== status)
      return null;
    const seen = got.value;
    if (signed.state === "present") {
      const filing = parseCanonical(signed.text);
      if (!filing.ok) return null;
      const body = recordFields.obj(filing.value, "filing", ["plan", "sigs"]);
      if (canon(body.plan) !== stored.text || plan.case_sha256 === sha) return null;
      recordFields.list(body.sigs, "sigs", 1, 4, readSignature);
      const record = await store.read(terminalNoticeKey(plan_hash));
      const notice = record.state === "present" ? readTerminalNotice(Buffer.from(record.text), plan_hash) : null;
      if (notice?.plan_id !== id || notice.case_id !== case_id || notice.steps !== plan.steps.length) return null;
      terminal.push({ plan, plan_hash, case_actors: seen.actors.map((a) => a.actor_id), remainder_built: false });
    }
    pending.set(case_id, { seen, plan, signature, key });
    return current;
  }
  return {
    async openCases() {
      run = await latestRun();
      if (!run) return [];
      const data = parseStrict((await inputs.get(run))?.text ?? "");
      const { obj, str, oneOf, list, distinct } = recordFields;
      if (!data.ok) return [];
      const index = obj(data.value, "index", ["v", "run_id", "at", "cases"]);
      if (index.v !== 1 || index.run_id !== run.slice(5, 31) || !Number.isFinite(Date.parse(String(index.at))))
        return [];
      const open = list(index.cases, "cases", 0, 500, (row, path) => {
        if (!isObj(row)) throw new RangeError("invalid case");
        const case_id = str(row.case_id, path, HEX64);
        const sha = str(row.case_sha256, path, HEX64);
        const status = oneOf(row.status, path, ["active_attack", "suspected", "contained", "closed"]);
        const severity = ["critical", "high", "medium", "low", "info"];
        const rank = severity.indexOf(oneOf(row.severity, path, severity)) + (status === "suspected" ? 5 : 0);
        return { case_id, sha, status, rank };
      });
      distinct(
        open.map((r) => r.case_id),
        "cases",
      );
      const rows: rebuild.OpenCase[] = [];
      for (const { case_id, sha, status, rank } of open) {
        if (status !== "active_attack" && status !== "suspected") continue;
        const current = await inspect(case_id, sha, status).catch(() => {
          unread();
          return null;
        });
        rows.push({ case_id, rank, current });
      }
      return rows;
    },
    async viewed() {
      // Views only affect priority. A failed console listing cannot prevent rebuilding signed plans.
      const scan = await store.scan(hours(CASE_PLANS_PREFIX, now())).catch(() => null);
      if (!scan || scan.tampered.length) return [];
      for (const key of scan.keys.slice(-ASK_READS_PER_SWEEP).reverse()) {
        if (!timeLeft()) break;
        const r = await store.read(key);
        if (r.state !== "present" || r.lm === undefined || r.lm > now() || now() - r.lm > 60_000) continue;
        const ask = readAsk(key, r.text, p.instance);
        if (!ask || ask.resource || ask.linked.length || ask.remainder_of || views.has(ask.case_id)) continue;
        const item = pending.get(ask.case_id);
        if (item?.seen.case_sha256 === ask.case_sha256 && r.lm >= Date.parse(item.plan.expires_at))
          views.set(ask.case_id, ask.id);
      }
      return [...views.keys()];
    },
    async build(case_id, remainder_of) {
      const item = pending.get(case_id);
      if (!item || !timeLeft() || !(await reads.indexNow()).complete) return null;
      const { seen, plan, signature, key } = item;
      // A view has the same write-once answer slot as step 11, whichever of the two functions gets there first.
      const view = remainder_of === null ? views.get(case_id) : undefined;
      const id = view ?? partId(plan.plan_id, 0);
      const prior = remainder_of ?? rebuild.priorOf(key);
      const ask = { id, case_id, case_sha256: seen.case_sha256, remainder_of: prior, linked: [] };
      const current = async () =>
        (await latest(case_id)) === key &&
        (await store.read(signature)).state === (remainder_of === null ? "absent" : "present") &&
        run === (await latestRun()) &&
        timeLeft();
      if (view && (await store.read(`${REFUSED_PREFIX}${id}.json`)).state !== "absent") return null;
      if ((await store.read(`defend/plans/${id}.json`)).state !== "absent") {
        if (view) return null;
        const retry = (await load(id, case_id))?.plan;
        if (!retry || retry.case_sha256 !== seen.case_sha256 || retry.created <= plan.created || !(await current()))
          return null;
        const bytes = rebuild.currentPlanBytes(case_id, id).toString("utf8");
        return (await store.putOnce(rebuild.nextPointer(retry, prior), bytes)) === "written" ? id : null;
      }
      return (await answer(ask, reads, build, { seen, plan, current })) ?? null;
    },
    terminalPlans: async () => terminal,
  };
}
