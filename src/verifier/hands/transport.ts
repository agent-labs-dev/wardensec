// The hands over the verifier's own AWS transport (the single act).
//
// The hands (iam.ts and the others) take an `observe` reader and a writer per call; this file gives them both, from
// sessions it assumes itself, and adds what the hands leave to their caller: `session` (one STS assume of the act role
// per call, in exactly one mode, its tags and inline policy built by tags.ts and session-policy.ts from the signed
// body, never from anything else), `trail` (CloudTrail for the session's access key id) and the revert engine's
// `foreignWrites`.
//
// - **One session per call.** The access key id the intent records is the session's; its secret stays in this warm
//   process only, for the one call it was made for. A process that lost it (a cold start between intent and call)
//   leaves the intent open, and reconciliation re-issues the call under a new intent and a new session.
// - **Observe sessions are per item.** An `observe` session is bound to one item's target by its tags, so each item
//   of each act reads through its own reader, assumed on first use in a sweep.
// - **The act's body comes from the ledger.** Only an `accepted` entry carries the request, and only a night watch
//   `standing_fired` entry carries the body its signed order derived; a call for an act the ledger never
//   started has no session.
// - **The trail is read, never trusted.** A lookup under the act's `confirm` session: `seen` only when an event
//   carries the session's access key id; a write on the target by any principal whose session issuer is not a Defend
//   role is `some`; a lookup that fails is `unknown`, so the revert waits (principle 7). The event record is
//   attacker-influenced JSON: it is parsed and compared, never logged or formatted.
// - **Routing.** Each op runs through the hand routed.ts names (a fence op invokes the account's fence writer,
//   `wardensec-fence-writer:live`), over clients signed with the call's own session (writes) or the item's observe
//   session (reads), in the call's region. A call no hand makes throws, so its step fails.
// - **Plans.** A signed plan's step is an item of the plan: its body is the step restated as an item, bound
//   under the plan hash (tags.ts `plan_hash`), from the plan the caller loaded and hashed again (`plans`).

import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { parseUnknown } from "../../json/parse.js";
import * as fence from "../actions/fence.js";
import { heldDocumentMatches, heldPolicyOf } from "../actions/held-docs.js";
import { taskNetwork } from "../actions/table.js";
import type { ShareEstate } from "../actions/unshare.js";
import { identityOf } from "../judge/plan.js";
import { identityProtected } from "../judge/protect.js";
import { actBodyOf, type DefendEntry } from "../ledger.js";
import { type DefendTarget, FOLLOW_ITEM_BASE } from "../parse.js";
import type { ResponsePlan } from "../plan/records.js";
import type { CallDraft, CallMode, ForwardUntil, Hands, HostState } from "../reconcile.js";
import { packedSizeOk, revertProbe, sessionPolicyFor } from "../session-policy.js";
import { bindStep, type SessionFields, type StepInput, type TagContext, tagsFor } from "../tags.js";
import { type AsgApi, asgHand } from "./asg.js";
import { type BucketApi, bucketHand, bucketIdentity } from "./bucket.js";
import { Answer, type Hand, type Obj } from "./common.js";
import { object as isObj, protectedTarget, same } from "./containment.js";
import { assertIsolatable, type Ec2Api, ec2Hand, MAX_ENIS } from "./ec2.js";
import { type ShareApi, shareHand } from "./ec2-share.js";
import { attachedTask, type EcsIsolationApi, taskHand } from "./ecs.js";
import { type EntryApi, entryHand, entryIdentity } from "./entry.js";
import { type IamApi, iamHand } from "./iam.js";
import * as writerApi from "./iam-fence.js";
import { type PerimeterReader, perimeterHand } from "./iam-perimeter.js";
import { kubeHand, kubeIdentity } from "./kube.js";
import type { KubeApi } from "./kube-api.js";
import { type ListenerPolicyApi, listenerPolicyHand } from "./listener-policy.js";
import { handOf, ROUTED } from "./routed.js";
import { type WafSetApi, wafHand } from "./wafv2.js";

/** The two reads of a fixed policy's live document. */
export type PolicyReads = Pick<PerimeterReader, "getPolicy" | "getPolicyVersion">;

/**
 * The fixed policy a forward call puts on its principal, its live default version read through `reader` (the item's
 * observe session) and compared with the template's; null for a call that puts none. The perimeter's is compared for
 * the inventory's egress set.
 */
export async function heldDocumentOf(
  reader: PolicyReads,
  egress: (account: string) => Promise<readonly string[]>,
  call: Obj,
): Promise<"match" | "mismatch" | null> {
  const held = heldPolicyOf(call);
  if (held === null) return null;
  const v = await reader.getPolicy(held.arn);
  const live = await reader.getPolicyVersion(held.arn, v.defaultVersionId);
  const set = held.policy === "perimeter" ? await egress(String(call.account)) : [];
  return heldDocumentMatches(held.policy, live.document, set) ? "match" : "mismatch";
}

/** The credentials one assumed session holds. */
export interface SessionKeys {
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly sessionToken: string;
  readonly expiration: Date;
}

/** A forward deadline as it is now, given the wall clock's reading; undefined when the call has none. */
const endOf = (until: ForwardUntil | undefined, at?: number): number | undefined =>
  typeof until === "function" ? until(at) : until;

/** What one STS assume asks (src/awslite/svc/sts.ts `assumeRole`, by the fields this file fills). */
export interface AssumeInput {
  readonly roleArn: string;
  readonly roleSessionName: string;
  readonly sourceIdentity: string;
  readonly durationSeconds: number;
  readonly policy: string;
  readonly tags: readonly { readonly key: string; readonly value: string }[];
}

/** One CloudTrail event as the hands compare it. */
export interface TrailRecord {
  readonly eventId?: string;
  readonly eventName: string;
  readonly eventSource: string;
  readonly eventTime: Date;
  readonly readOnly: string | null;
  readonly accessKeyId: string | null;
  /** The raw event record: attacker-influenced, parsed only to compare. */
  readonly cloudTrailEvent: string;
}

/** A CloudTrail lookup in `region` under `keys`: every page, or null when it could not be read whole. */
export type TrailLookup = (
  keys: SessionKeys,
  region: string,
  attribute: { readonly key: "AccessKeyId" | "ResourceName"; readonly value: string },
  since: Date,
) => Promise<readonly TrailRecord[] | null>;

/** The fence writer each Defend account runs (wardensec-member-defend.yaml), by the one alias the act role invokes. */
export const FENCE_WRITER = Object.freeze({ name: "wardensec-fence-writer", qualifier: "live" });

/** The clients the hands other than IAM's take, each signed with one session's keys in one region. */
export interface HandClients {
  readonly kube?: (keys: SessionKeys, region: string, arn: string, beforeSend?: () => Promise<void>) => KubeApi;
  readonly entry?: (keys: SessionKeys, region: string, target: Obj) => EntryApi;
  readonly bucket?: (keys: SessionKeys, region: string, target: Obj) => BucketApi;
  readonly ec2: (keys: SessionKeys, region: string) => Ec2Api & ShareApi;
  readonly asg: (keys: SessionKeys, region: string) => AsgApi;
  readonly waf: (keys: SessionKeys, region: string) => WafSetApi;
  readonly ecs?: (keys: SessionKeys, region: string) => EcsIsolationApi;
  readonly listener?: (keys: SessionKeys, region: string) => ListenerPolicyApi;
  /** A Lambda client's synchronous invoke, signed with `keys`, in the hub's region (FenceWriterHere): its JSON answer. */
  readonly invoke: (
    keys: SessionKeys,
    fn: { readonly name: string; readonly qualifier: string },
    payload: Readonly<Record<string, unknown>>,
  ) => Promise<string>;
  /** The estate's accounts and organisation for an unshare's outside part (ec2-share.ts). */
  readonly estate: () => Promise<ShareEstate>;
  /** The estate's egress set for a perimeter's read-back (iam-perimeter.ts); a throw leaves the call unread. */
  readonly egress: (account: string) => Promise<readonly string[]>;
}

export interface TransportDeps {
  readonly nodeGroupHash?: () => string | undefined;
  readonly nodeGroups?: () => Json | undefined;
  /** The signed protections in effect. Read at the forward write boundary, including when resuming an intent. */
  readonly inScope?: (t: Obj) => boolean;
  readonly protectedIds: () => ReadonlySet<string>;
  /**
   * The unique id IAM gives an access entry's principal now. `outside` is a principal in an account this install does
   * not act in, whose id it cannot read. Absent, no access entry is suspended.
   */
  readonly principalId?: (arn: string) => Promise<{ readonly id: string } | "gone" | "unread" | "outside">;
  readonly assume: (input: AssumeInput) => Promise<{ readonly keys: SessionKeys; readonly packed: number | null }>;
  /** An IAM client signed with `keys` (src/awslite/svc/iam.ts). */
  readonly iam: (keys: SessionKeys) => IamApi & writerApi.FenceReader & PerimeterReader;
  /** The other hands' clients. Absent, only IAM ops have a hand. */
  readonly clients?: HandClients;
  /** A signed plan by its hash, loaded and hashed again by the caller this sweep; undefined when not held. */
  readonly plans?: (plan_hash: string) => ResponsePlan | undefined;
  readonly lookup: TrailLookup;
  /** The ledger's entries as this sweep holds them: the accepted request and the intents a revert names. */
  readonly entries: () => readonly DefendEntry[];
  readonly tags: TagContext;
  readonly partition: string;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
}

/** The Defend roles' session issuers: a write under one of them is Warden's own. */
export const DEFEND_ROLES: ReadonlySet<string> = new Set([
  "Wardensec-Defend-Act",
  "Wardensec-Defend-K8s",
  writerApi.FENCE_WRITER_ROLE,
]);

/**
 * A plan's step as an act body's item (`plan.items[n]`, n the step number): its action, signed target and binding,
 * so tags.ts and session-policy.ts bind its sessions exactly as they bind an act's item.
 */
export function planBody(plan: ResponsePlan, follow: readonly DefendEntry[] = []): Obj {
  const items: Json[] = [];
  for (const s of plan.steps) {
    while (items.length < s.n) items.push(null);
    items[s.n] = {
      action: s.act,
      target: s.target as unknown as Json,
      binding: s.binding as unknown as Json,
      time_box_s: s.time_box_s,
    };
  }
  // A follow firing's items are the plan's items FOLLOW_ITEM_BASE + k, bound by the body its `follow_fired` entry
  // derived from the signed clause and the firing (followItems), exactly as a step is bound by the signed plan.
  for (const { n, item } of followItems(follow)) {
    while (items.length <= n) items.push(null);
    items[n] = item;
  }
  return { instance_id: plan.instance_id, plan: { items } };
}

/** The follow items the ledger's `follow_fired` entries of one plan hold: ledger item number and bound item. */
export function followItems(entries: readonly DefendEntry[]): { readonly n: number; readonly item: Obj }[] {
  const out: { n: number; item: Obj }[] = [];
  for (const e of entries) {
    const f = e.kind === "follow_fired" && isObj(e.follow) ? e.follow : null;
    if (f === null || !Array.isArray(f.items) || typeof f.first_k !== "number") continue;
    f.items.forEach((item, i) => {
      if (isObj(item)) out.push({ n: FOLLOW_ITEM_BASE + (f.first_k as number) + i, item });
    });
  }
  return out;
}

function sessionInput(f: SessionFields, policy: string, roleArn: string): AssumeInput {
  return {
    roleArn,
    roleSessionName: f.RoleSessionName,
    sourceIdentity: f.SourceIdentity,
    durationSeconds: f.DurationSeconds,
    policy,
    tags: f.Tags.map((t) => ({ key: t.Key, value: t.Value })),
  };
}

export interface TrailOwner {
  readonly account: string;
  readonly partition: string;
}

/** Only the exact root-path role in the target account and partition can be our own writer. */
export function issuerOf(record: string, owner: TrailOwner): string | null {
  let v: unknown;
  try {
    v = parseUnknown(record);
  } catch {
    return null;
  }
  const at = (o: unknown, k: string): unknown =>
    typeof o === "object" && o !== null && Object.hasOwn(o, k) ? (o as Record<string, unknown>)[k] : undefined;
  const user = at(v, "userIdentity");
  const issuer = at(at(user, "sessionContext"), "sessionIssuer");
  if (at(user, "type") !== "AssumedRole" || at(issuer, "type") !== "Role" || at(issuer, "accountId") !== owner.account)
    return null;
  const arn = at(issuer, "arn");
  const prefix = `arn:${owner.partition}:iam::${owner.account}:role/`;
  if (typeof arn !== "string" || !arn.startsWith(prefix)) return null;
  const name = arn.slice(prefix.length);
  return name && !name.includes("/") ? name : null;
}

export function foreignWrite(e: TrailRecord, owner: TrailOwner): boolean {
  return e.readOnly !== "true" && !DEFEND_ROLES.has(issuerOf(e.cloudTrailEvent, owner) ?? "");
}

/** The Auto Scaling writes that move the instances they name in or out of a group, or out of service. */
const MEMBER_WRITES = new Set([
  ...["EnterStandby", "ExitStandby", "AttachInstances", "DetachInstances"],
  ...["SetInstanceHealth", "TerminateInstanceInAutoScalingGroup"],
]);

/**
 * Whether a write found only by its Auto Scaling group's name can have moved this instance. Resizing the group moves
 * no named instance; a write whose parameters cannot be read counts.
 */
export function movesInstance(e: TrailRecord, id: string): boolean {
  if (e.eventName === "DeleteAutoScalingGroup") return true;
  let p: Json | undefined;
  try {
    p = (parseUnknown(e.cloudTrailEvent) as Obj | null)?.requestParameters;
  } catch {
    return true;
  }
  if (!isObj(p)) return true;
  if (!MEMBER_WRITES.has(e.eventName)) return false;
  const ids = Array.isArray(p.instanceIds) ? p.instanceIds : [p.instanceIds ?? p.instanceId];
  return ids.includes(id) || !ids.every((x) => typeof x === "string" && /^i-[0-9a-f]+$/.test(x));
}

const WRITER_OUTCOMES = new Set(["ok", "already", "refused", "mismatch", "unconfirmed", "error"]);

/**
 * The fence writer's answer, read strictly: an outcome from its closed list and, when present, a closed code. Anything
 * else throws, as a lost answer does, so the call's intent stays open and reconciliation reads the fence back.
 */
export function writerAnswer(text: string): writerApi.WriterAnswer {
  const v = parseUnknown(text) as Record<string, unknown> | null;
  const outcome = typeof v === "object" && v !== null ? v.outcome : undefined;
  if (typeof outcome !== "string" || !WRITER_OUTCOMES.has(outcome))
    throw new RangeError("session cutoff writer answer");
  const code = (v as Record<string, unknown>).code;
  if (code !== undefined && (typeof code !== "string" || !/^[A-Za-z0-9_.]{1,64}$/.test(code))) {
    throw new RangeError("session cutoff writer answer");
  }
  const { policy_arn, request_id } = v as Record<string, unknown>;
  if (policy_arn !== undefined && typeof policy_arn !== "string") throw new RangeError("session cutoff policy");
  if (request_id !== undefined && (typeof request_id !== "string" || !/^[A-Za-z0-9-]{1,128}$/.test(request_id)))
    throw new RangeError("session cutoff request id");
  return Object.freeze({ outcome, code, policy_arn, request_id }) as writerApi.WriterAnswer;
}

/** The reads an `observe` reader passes on. It has no other method: iam.ts never writes through it, and could not. */
const READS = ["getRole", "getUser", "listAttachedRolePolicies", "listAttachedUserPolicies", "listAccessKeys"];

type Fn = (...a: unknown[]) => Promise<unknown>;

/**
 * Two CloudTrail reads, each under the item's own `confirm` session: the events one access key made (trail-confirm.ts
 * `confirm`), and the writes on the item's target by anyone (undone-by.ts). Null when unread.
 */
export interface TrailOf {
  byKey(
    act_hash: string,
    item: number,
    key: string,
    region: string,
    since: Date,
  ): Promise<readonly TrailRecord[] | null>;
  onTarget(act_hash: string, item: number, since: Date): Promise<readonly TrailRecord[] | null>;
  owner(act_hash: string, item: number): TrailOwner;
}

/**
 * A plan step's target identity read live now under the item's observe session (plan/precheck.ts `identity`): the
 * unique id IAM returns for a role or user, the key id while its user still holds it, the instance, snapshot or image
 * id while EC2 still knows it, null when it is gone. A block set's address is its own identity (Warden's set). Any
 * other target throws: the verifier reads no other identity, so the step is decided by nothing it did not read.
 */
export type IdentityRead = (act_hash: string, item: number) => Promise<string | null>;

const GONE =
  /^(NoSuchEntity|NoSuchBucket|ResourceNotFoundException|ListenerNotFound|WAFNonexistentItemException|InvalidInstanceID\.(NotFound|Malformed)|InvalidSnapshot\.NotFound|InvalidAMIID\.(NotFound|Unavailable))$/;

interface KeyIdentityPage {
  readonly items: readonly { readonly accessKeyId: string }[];
  readonly next: string | null;
}

interface IdReads {
  getRole(name: string): Promise<{ readonly roleId: string; readonly arn: string }>;
  getUser(name: string): Promise<{ readonly userId: string; readonly arn: string }>;
  listAccessKeys(name: string, token: string | null): Promise<KeyIdentityPage>;
}

/** The verifier's hands over its own transport, for one sweep. */
export function transportHands(d: TransportDeps): Hands & {
  readonly foreignWrites: (act_hash: string, item: number, since: Date) => Promise<"none" | "some" | "unknown">;
  readonly trailOf: TrailOf;
  readonly identity: IdentityRead;
} {
  const keysById = new Map<string, SessionKeys>();
  const sessions = new Map<string, Promise<SessionKeys>>();
  const planBodies = new Map<string, { readonly follow: number; readonly body: Obj }>();
  /**
   * The plan a hash names, when the caller holds it: its steps, and its follow items as its ledger records them, as
   * items bound under its hash. Built again whenever the sweep appended a follow firing for it.
   */
  const planOf = (act_hash: string): Obj | null => {
    const follow = d.entries().filter((e) => e.kind === "follow_fired" && e.act_hash === act_hash);
    let b = planBodies.get(act_hash);
    if (b === undefined || b.follow !== follow.length) {
      const plan = d.plans?.(act_hash);
      if (plan === undefined) return null;
      b = { follow: follow.length, body: planBody(plan, follow) };
      planBodies.set(act_hash, b);
    }
    return b.body;
  };
  // An act is an accepted request or a night watch firing's `standing_fired`: the ledger's one reader (actBodyOf) says which.
  const acceptedOf = (act_hash: string) => d.entries().find((x) => x.act_hash === act_hash && actBodyOf(x) !== null);
  const bodyOf = (act_hash: string): Obj => {
    const e = acceptedOf(act_hash);
    const body = e === undefined ? planOf(act_hash) : actBodyOf(e);
    if (!isObj(body)) throw new RangeError("no accepted action");
    return body;
  };
  /** A plan's sessions are bound under the plan hash; an act's under its body's own hash. */
  const bound = (act_hash: string): { plan_hash?: string } =>
    acceptedOf(act_hash) === undefined ? { plan_hash: act_hash } : {};
  const itemOf = (body: Obj, n: number): Obj => {
    const item = isObj(body.plan) && Array.isArray(body.plan.items) ? body.plan.items[n] : undefined;
    if (!isObj(item) || !isObj(item.target)) throw new RangeError("no such item");
    return item;
  };
  const accountOf = (t: Obj) => (t.cloud === "k8s" ? String(t.cluster_arn).split(":")[4] : t.account);
  const owner = (hash: string, item: number): TrailOwner => ({
    account: String(accountOf(itemOf(bodyOf(hash), item).target as Obj)),
    partition: d.partition,
  });
  const roleArn = (account: string, t: Obj, mode: string) =>
    `arn:${d.partition}:iam::${account}:role/Wardensec-Defend-${t.cloud === "k8s" && mode !== "confirm" ? "K8s" : "Act"}`;

  async function assume(
    input: StepInput,
    account: Json | undefined,
    prior?: Json,
  ): Promise<{ f: SessionFields; keys: SessionKeys }> {
    const t = tagsFor(d.tags, input);
    const p = sessionPolicyFor(input);
    if (!t.ok || !p.ok || typeof account !== "string" || !/^[0-9]{12}$/.test(account)) throw new RangeError("unbound");
    const target = itemOf(input.body, input.item).target as Obj;
    if (accountOf(target) !== account || protectedTarget(target)) throw new RangeError("unbound target");
    if ((input.mode === "act" || input.mode === "prepare") && !d.inScope?.(target))
      throw new RangeError("out of scope");
    const role = roleArn(account, target, input.mode);
    if (input.mode === "act" || input.mode === "prepare") await checkRevert(input, role, prior);
    const r = await d.assume(sessionInput(t.session, JSON.stringify(p.policy), role));
    if (r.packed !== null && !packedSizeOk(r.packed)) throw new RangeError("session policy packed too large");
    keysById.set(r.keys.accessKeyId, r.keys);
    return { f: t.session, keys: r.keys };
  }

  async function checkRevert(input: StepInput, role: string, prior?: Json) {
    const probe = async (step: Obj, op: Parameters<typeof revertProbe>[2], data: Obj) => {
      const r = revertProbe(d.tags, { ...input, step, mode: "act" }, op, data);
      const { packed } = await d.assume(sessionInput(r.session, r.policy, role));
      if (packed === null || !packedSizeOk(packed)) throw new RangeError("RevertSessionTooLarge");
    };
    const step = input.step;
    if (!step) return;
    if (step.op === "prepare_isolation_group") {
      const { binding } = itemOf(input.body, input.item);
      if (!isObj(binding) || !Array.isArray(binding.forward)) throw new RangeError("unbound");
      const steps = binding.forward.filter((x): x is Obj => isObj(x) && x.op === "isolate_enis");
      const ids = steps.map((x) => String(x.resource_arn).split("/").pop() as string);
      const boundStep = bindStep(input);
      if (!boundStep.ok || !ids.length) throw new RangeError("unbound");
      const api = lazy(boundStep.bound.act_hash, input.item, (k) => clients().ec2(k, String(step.region)));
      const page = await api.describeNetworkInterfaces({ ids }, null);
      if (page.next !== null || page.items.length !== ids.length) throw new RangeError("Interface listing incomplete");
      for (const [i, s] of steps.entries()) {
        const eni = page.items.find((x) => x.networkInterfaceId === ids[i]);
        if (!eni) throw new RangeError("Interface missing");
        await probe(s, "restore_eni_groups", { Groups: eni.groups.map((g) => g.groupId) });
      }
    }
    if (
      !["isolate_enis", "tag_access_entry", "suspend_access_entry", "disassociate_access_policies"].includes(
        String(step.op),
      )
    )
      return;
    if (!isObj(prior)) throw new RangeError("PriorUnread");
    if (step.op === "isolate_enis") await probe(step, "restore_eni_groups", prior);
    if (step.op === "tag_access_entry" || step.op === "suspend_access_entry")
      await probe(step, "restore_access_entry", prior);
    if (step.op === "tag_access_entry" || step.op === "disassociate_access_policies") {
      const PolicyArns = Array.isArray(prior.Policies) ? prior.Policies.map((x) => x.policyArn) : prior.PolicyArns;
      if (!Array.isArray(PolicyArns)) throw new RangeError("PriorUnread");
      if (PolicyArns.length) await probe(step, "associate_access_policies", { PolicyArns });
    }
  }

  /** The `observe` or `confirm` session of one item of one act, assumed once per sweep; a failure is not kept. */
  function sessionOf(mode: "observe" | "confirm", act_hash: string, item: number): Promise<SessionKeys> {
    const k = `${mode}.${act_hash}.${item}`;
    let r = sessions.get(k);
    if (r === undefined) {
      const body = bodyOf(act_hash);
      const input: StepInput = { body, item, step: null, mode, ...bound(act_hash) };
      r = assume(input, accountOf(itemOf(body, item).target as Obj)).then((a) => a.keys);
      r.catch(() => sessions.delete(k));
      sessions.set(k, r);
    }
    return r;
  }

  const lazyReader = (h: string, i: number) => lazy(h, i, d.iam, READS);

  /** A client over the item's observe session, assumed on first use: only its reads are passed on. */
  function lazy<T>(act_hash: string, item: number, make: (keys: SessionKeys) => T, names?: readonly string[]): T {
    const reads = new Proxy(
      {},
      {
        get: (_t, name) =>
          typeof name === "string" && (names ? names.includes(name) : /^(get|list|describe)[A-Z][A-Za-z]*$/.test(name))
            ? async (...a: unknown[]) => {
                const api = make(await sessionOf("observe", act_hash, item)) as unknown as Record<string, unknown>;
                const f = api[name];
                if (typeof f !== "function") throw new RangeError("not a read");
                return (f as Fn).apply(api, a);
              }
            : undefined,
      },
    );
    return reads as T;
  }

  /** The keys of the session a call's intent recorded: held only by the process that assumed it. */
  const keysOf = (call: Obj): SessionKeys => {
    const keys = keysById.get(String(isObj(call.session) ? call.session.access_key_id : ""));
    if (keys === undefined) throw new RangeError("session not held by this process");
    return keys;
  };
  const writer = (call: Obj): IamApi => d.iam(keysOf(call));
  const regionOf = (r: Json | undefined): string => (typeof r === "string" && r !== "global" ? r : d.tags.iam_region);
  const clients = (): HandClients => {
    if (d.clients === undefined) throw new RangeError("no hand for this call");
    return d.clients;
  };

  function firstIntent(hash: string, item: number, step: number) {
    return d
      .entries()
      .find(
        (e) =>
          e.kind === "intent" && e.act_hash === hash && isObj(e.call) && e.call.item === item && e.call.step === step,
      );
  }

  /** The hand that makes one op, over the item's observe reader and the call's own session as its writer. */
  function handFor(
    kind: string,
    act_hash: string,
    item: number,
    beforeSend?: (call: Obj) => Promise<void>,
    forwardUntil?: ForwardUntil,
  ): Hand {
    const clock = { now: d.now, sleep: d.sleep };
    const guarded = <T extends object>(api: T, call: Obj): T => {
      if (beforeSend === undefined) return api;
      return new Proxy(api, {
        get(target, name) {
          const method = Reflect.get(target, name);
          if (typeof method !== "function") return method;
          return async (...args: unknown[]) => {
            await beforeSend(call);
            return method.apply(target, args);
          };
        },
      });
    };
    const verifyUndo = beforeSend !== undefined;
    const iamWriter = (call: Obj) => guarded(writer(call), call);
    if (kind === "iam") return iamHand({ reader: lazyReader(act_hash, item), writer: iamWriter, verifyUndo, ...clock });
    const c = clients();
    if (kind === "perimeter") {
      return perimeterHand({
        reader: lazy(act_hash, item, d.iam),
        writer: iamWriter,
        verifyUndo,
        egress: c.egress,
        ...clock,
      });
    }
    if (kind === "fence") {
      return writerApi.fenceHand({
        install: d.tags.instance,
        reader: lazy(act_hash, item, d.iam),
        durableMismatch: true,
        writer: (call) => ({
          invoke: async (request: writerApi.WriterRequest): Promise<writerApi.WriterAnswer> => {
            const { target, binding } = itemOf(bodyOf(act_hash), item);
            const id = isObj(target) ? target.unique_id : null;
            if (
              typeof id !== "string" ||
              !isObj(binding) ||
              binding.target_identity !== id ||
              !isObj(target) ||
              request.principal_arn !== target.arn
            ) {
              throw new Answer("TargetIdentityUnread");
            }
            const clean = request.op === "remove";
            await fenceReady(call, clean ? fence.FENCE_RECOVERY_ALIAS : FENCE_WRITER.qualifier);
            if (clean) {
              // A revert session can mark only its own signed IAM principal. The writer independently reads it.
              const name = request.principal_arn.split("/").at(-1) ?? "";
              const tag = [{ key: fence.FENCE_RECOVERY_TAG, value: act_hash.slice(0, 12) }];
              const iam = lazyReader(act_hash, item);
              const principal = target.type === "iam.role" ? await iam.getRole(name) : await iam.getUser(name);
              const existing = principal.tags.find(({ key }) => key === fence.FENCE_RECOVERY_TAG)?.value;
              if (existing !== undefined && existing !== tag[0]?.value) throw new Answer("FenceRecoveryMarkerConflict");
              await assertPinned(act_hash, item, true);
              if (existing === undefined) {
                if (target.type === "iam.role") await writer(call).tagRole(name, tag);
                else await writer(call).tagUser(name, tag);
              }
              await assertPinned(act_hash, item, true);
            }
            if (beforeSend !== undefined) await beforeSend(call);
            else await assertPinned(act_hash, item, clean);
            return writerAnswer(
              await c.invoke(
                keysOf(call),
                clean ? { ...FENCE_WRITER, qualifier: fence.FENCE_RECOVERY_ALIAS } : FENCE_WRITER,
                {
                  ...request,
                  principal_id: id,
                  write_until_ms: clean ? null : (endOf(forwardUntil) ?? null),
                },
              ),
            );
          },
        }),
        ...clock,
      });
    }
    const target = itemOf(bodyOf(act_hash), item).target as Obj;
    const region = regionOf(target.region);
    const instanceId = typeof target.instance_id === "string" ? target.instance_id : undefined;
    const pair = <T extends object>(api: ((k: SessionKeys, r: string, target: Obj) => T) | undefined) => {
      if (!api) throw new RangeError(`${kind} client unavailable`);
      const reader = lazy(act_hash, item, (k) => api(k, region, target));
      const writer = (call: Obj) =>
        guarded(
          api(keysOf(call), kind === "entry" || kind === "bucket" ? region : regionOf(call.region), target),
          call,
        );
      return { ...clock, reader, writer, target };
    };
    if (kind === "kube") {
      const api = c.kube;
      if (!api) throw new RangeError("Kubernetes client unavailable");
      const arn = String(target.cluster_arn);
      const r = regionOf(arn.split(":")[3]);
      return kubeHand({
        target,
        nodeGroupHash: d.nodeGroupHash?.(),
        reader: lazy(act_hash, item, (k) => api(k, r, arn)),
        writer: (call) => api(keysOf(call), r, arn, beforeSend && (() => beforeSend(call))),
        ...clock,
      });
    }
    if (kind === "entry")
      return entryHand({
        ...pair(c.entry),
        intent: (step) => {
          const call = firstIntent(act_hash, item, step)?.call;
          return isObj(call) ? call : undefined;
        },
      });
    if (kind === "bucket")
      return bucketHand({
        ...pair(c.bucket),
        verifiedBlock(call) {
          const original = firstIntent(act_hash, item, 0)?.call;
          return (
            isObj(original) &&
            same(call.recorded_prior, original.recorded_prior ?? null) &&
            d
              .entries()
              .some(
                (e) =>
                  e.kind === "read_back_ok" &&
                  e.act_hash === act_hash &&
                  isObj(e.call) &&
                  e.call.item === item &&
                  e.call.op === "block_public_access" &&
                  e.call.resource_arn === target.arn,
              )
          );
        },
      });
    if (kind === "ec2")
      return ec2Hand({
        ...pair(c.ec2),
        instanceId,
        install: d.tags.instance,
        nodeGroupHash: d.nodeGroupHash?.(),
        nodeGroups: d.nodeGroups?.(),
      });
    if (kind === "asg") return asgHand({ ...pair(c.asg), instanceId, host: hostNow });
    if (kind === "ecs") return taskHand({ ...pair(c.ecs), protectedResource: (id) => d.protectedIds().has(id) });
    if (kind === "listener") return listenerPolicyHand(pair(c.listener));
    if (kind === "share") {
      const ports = pair(c.ec2);
      return shareHand({ ...ports, reader: () => ports.reader, estate: c.estate });
    }
    const ports = pair(c.waf);
    return wafHand({
      ...ports,
      reader: () => ports.reader,
      heldByOthers: async (h, set, address) => blockedByOthers(h, set, address),
    });
  }

  /**
   * Whether a live item of another act or plan holds this address in this set (the ledger's live items, each target
   * read from its accepted act or held plan). An item whose target cannot be read counts as holding it: the address
   * stays blocked until its own box ends, never lifted from under another act.
   */
  function blockedByOthers(act_hash: string, set_arn: string, address: string): boolean {
    const live = new Map<string, { h: string; n: number }>();
    for (const e of d.entries()) {
      const c = isObj(e.call) ? e.call : null;
      if (c === null || String(e.act_hash) === act_hash || typeof c.item !== "number") continue;
      const k = `${String(e.act_hash)}.${c.item}`;
      if (e.kind === "applied" && c.op === "block_address" && c.resource_arn === set_arn) {
        live.set(k, { h: String(e.act_hash), n: c.item });
      } else if (["reverted", "compensated", "moot", "undone_externally"].includes(e.kind)) {
        live.delete(k);
      }
    }
    for (const { h, n } of live.values()) {
      try {
        if ((itemOf(bodyOf(h), n).target as Obj).address === address) return true;
      } catch {
        return true;
      }
    }
    return false;
  }

  const hostNow = async (h: string, item: number): Promise<HostState | null> =>
    (itemOf(bodyOf(h), item).target as Obj).type === "ec2.instance"
      ? ((await handFor("ec2", h, item).host?.(h, item, d.entries())) ?? null)
      : null;

  /** The hand for one call's item: only the routed ops have one. */
  const via = (
    act_hash: string,
    c: { readonly op?: Json; readonly item?: Json },
    beforeSend?: (call: Obj) => Promise<void>,
    forwardUntil?: ForwardUntil,
  ): Hand => {
    const kind = handOf(c.op);
    if (kind === null) throw new RangeError("no hand for this call");
    return handFor(kind, act_hash, typeof c.item === "number" ? c.item : -1, beforeSend, forwardUntil);
  };
  /**
   * Every write on the item's target since `since`, newest first as CloudTrail answers, by any principal. `moved`
   * leaves out what the instance's Auto Scaling group shows and cannot have moved the instance.
   */
  async function onTarget(
    act_hash: string,
    item: number,
    since: Date,
    moved = false,
  ): Promise<readonly TrailRecord[] | null> {
    const target = itemOf(bodyOf(act_hash), item).target as Obj;
    // ECS isolation changes rules on the group pinned by the forward intent, not the task itself.
    const task = target.type === "ecs.task" ? firstIntent(act_hash, item, 0)?.call : undefined;
    const group =
      isObj(task) && task.op === "isolate_task_rules" && task.resource_arn === target.arn
        ? taskNetwork(task.params)?.GroupId
        : undefined;
    const name =
      group ??
      /:(?:role|user)\/(?:.*\/)?([^/]+)$/.exec(String(target.arn))?.[1] ??
      (target.type === "s3.bucket" ? String(target.bucket) : undefined) ??
      (target.type === "elbv2.listener" || target.type === "eks.access_entry" || target.type === "wafv2.ipset"
        ? String(target.arn)
        : undefined) ??
      /:ec2:[^:]*:[0-9]*:(?:snapshot|image|instance)\/((?:snap|ami|i)-[0-9a-f]{8,17})$/.exec(String(target.arn))?.[1];
    if (name === undefined) return null;
    const keys = await sessionOf("confirm", act_hash, item);
    let region = regionOf(target.region);
    if (target.type === "s3.bucket") {
      const first = firstIntent(act_hash, item, 0);
      if (
        !isObj(first?.call) ||
        !isObj(first.call.recorded_prior) ||
        typeof first.call.recorded_prior.Region !== "string"
      )
        return null;
      region = first.call.recorded_prior.Region;
    }
    if (target.type !== "ec2.instance") return d.lookup(keys, region, { key: "ResourceName", value: name }, since);

    // Interface groups and standby can be undone without a write indexed under the instance id.
    const names = new Set([name]);
    const scaling = new Set<string>();
    for (const e of d.entries()) {
      const c = e.call;
      if (e.kind !== "intent" || e.act_hash !== act_hash || !isObj(c) || c.item !== item) continue;
      const prior = isObj(c.recorded_prior) ? c.recorded_prior : null;
      if (c.op === "isolate_enis") {
        if (!Array.isArray(prior?.Enis) || !prior.Enis.length || prior.Enis.length > MAX_ENIS) return null;
        for (const eni of prior.Enis) {
          const id = isObj(eni) ? eni.NetworkInterfaceId : null;
          if (typeof id !== "string" || !/^eni-[0-9a-f]{8,17}$/.test(id)) return null;
          names.add(id);
        }
      } else if (c.op === "enter_standby") {
        const group =
          prior?.AutoScalingGroupName ??
          (isObj(c.params) ? c.params.AutoScalingGroupName : null) ??
          /:autoScalingGroupName\/(.+)$/.exec(String(c.resource_arn))?.[1];
        if (typeof group === "string" && group.length) scaling.add(group);
        else if (prior?.AutoScalingGroupName !== null) return null;
      }
    }
    const events = new Map<string, TrailRecord>();
    for (const value of new Set([...names, ...scaling])) {
      const page = await d.lookup(keys, region, { key: "ResourceName", value }, since);
      if (page === null) return null;
      for (const e of page)
        if (!moved || names.has(value) || movesInstance(e, name)) events.set(e.eventId ?? e.cloudTrailEvent, e);
    }
    return [...events.values()].sort((a, b) => b.eventTime.getTime() - a.eventTime.getTime());
  }

  async function identity(act_hash: string, item: number, forward = false): Promise<string | null> {
    const t = itemOf(bodyOf(act_hash), item).target as Obj;
    const gone = (e: unknown): null => {
      if (GONE.test(String((e as { code?: unknown } | null)?.code))) return null;
      throw e;
    };
    const name = /:(?:role|user)\/(?:.*\/)?([^/]+)$/.exec(String(t.arn))?.[1] ?? "";
    // The real client answers each principal with its id and ARN (src/awslite/svc/iam.ts); the hands' type omits them.
    const iam = lazyReader(act_hash, item) as unknown as IdReads;
    const region = regionOf(t.region);
    if (t.cloud === "k8s") {
      const api = clients().kube;
      if (!api) throw new RangeError("Kubernetes client unavailable");
      const arn = String(t.cluster_arn);
      return kubeIdentity(
        lazy(act_hash, item, (k) => api(k, regionOf(arn.split(":")[3]), arn)),
        t,
        d.nodeGroupHash?.(),
      );
    }
    switch (t.type) {
      case "s3.bucket": {
        const api = clients().bucket;
        if (!api) throw new RangeError("Bucket client unavailable");
        return bucketIdentity(
          lazy(act_hash, item, (k) => api(k, region, t)),
          t,
        ).catch(gone);
      }
      case "eks.access_entry": {
        const api = clients().entry;
        if (!api) throw new RangeError("Access entry client unavailable");
        return entryIdentity(
          lazy(act_hash, item, (k) => api(k, region, t)),
          t,
          firstIntent(act_hash, item, 0) !== undefined,
        ).catch(gone);
      }
      case "iam.role":
        return iam.getRole(name).then((r) => (r.arn === t.arn ? r.roleId : null), gone);
      case "iam.user":
        return iam.getUser(name).then((u) => (u.arn === t.arn ? u.userId : null), gone);
      case "iam.access_key": {
        let token: string | null = null;
        for (let page = 0; page < 5; page++) {
          const keys: KeyIdentityPage | null = await iam.listAccessKeys(name, token).catch(gone);
          if (keys === null) return null;
          if (keys.items.some((k) => k.accessKeyId === t.key_id)) return String(t.key_id);
          token = keys.next;
          if (token === null) return null;
        }
        throw new RangeError("access key listing incomplete");
      }
      case "ec2.instance": {
        const ec2 = lazy(act_hash, item, (k) => clients().ec2(k, region));
        const id = String(t.instance_id);
        const page = await ec2.describeInstances([id], null).then((p) => p.items, gone);
        const host = page?.find((i) => i.instanceId === id);
        if (host && forward) assertIsolatable(host.tags, d.tags.instance, d.nodeGroupHash?.(), d.nodeGroups?.());
        return host && host.state !== "terminated" ? id : null;
      }
      case "ec2.snapshot":
      case "ec2.image": {
        const ec2 = lazy(act_hash, item, (k) => clients().ec2(k, region));
        const id = String(t.type === "ec2.snapshot" ? t.snapshot_id : t.image_id);
        const read = t.type === "ec2.snapshot" ? ec2.describeSnapshotSharing(id) : ec2.describeImageSharing(id);
        return read.then(() => id, gone);
      }
      case "ecs.task": {
        const api = clients().ecs;
        if (!api) throw new RangeError("task client unavailable");
        const task = await attachedTask(
          lazy(act_hash, item, (keys) => api(keys, region)),
          t,
        );
        return task?.arn ?? null;
      }
      case "elbv2.listener": {
        const api = clients().listener;
        if (api === undefined) throw new RangeError("listener client unavailable");
        const arn = String(t.arn);
        const found = await lazy(act_hash, item, (keys) => api(keys, region))
          .describeListener(arn)
          .catch(gone);
        return found?.arn === arn ? arn : null;
      }
      case "wafv2.ipset": {
        const arn = String(t.arn);
        const waf = lazy(act_hash, item, (k) => clients().waf(k, region));
        const set = await waf
          .getIPSet(
            arn.includes(":global/") ? "CLOUDFRONT" : "REGIONAL",
            String(arn.split("/").at(-2)),
            String(t.ipset_id),
          )
          .catch(gone);
        return set && set.arn === arn && set.id === t.ipset_id ? identityOf(t as DefendTarget) : null;
      }
      default:
        throw new RangeError("identity unread");
    }
  }

  async function pinRefusal(act_hash: string, item: number, principalOnly = false): Promise<string | null> {
    const { target, binding } = itemOf(bodyOf(act_hash), item);
    const t = target as Obj;
    const expected = isObj(binding) ? binding.target_identity : null;
    if (typeof expected !== "string" || expected !== identityOf(t as unknown as DefendTarget))
      return "TargetIdentityUnread";
    const principalTarget = t.type === "iam.role" || t.type === "iam.user" || t.type === "iam.access_key";
    // Failure to obtain an observe session says nothing about whether the target exists.
    if (principalTarget && !(await sessionOf("observe", act_hash, item).catch(() => null)))
      return "TargetIdentityUnread";
    try {
      if (principalTarget) {
        const name = /:(?:role|user)\/(?:.*\/)?([^/]+)$/.exec(String(t.arn))?.[1];
        if (name === undefined || typeof t.unique_id !== "string") return "TargetIdentityUnread";
        const iam = lazyReader(act_hash, item) as unknown as IdReads;
        const principal = t.type === "iam.role" ? await iam.getRole(name) : await iam.getUser(name);
        const id = "roleId" in principal ? principal.roleId : principal.userId;
        if (typeof principal.arn !== "string" || typeof id !== "string" || id.length === 0)
          return "TargetIdentityUnread";
        if (principal.arn !== t.arn || id !== t.unique_id) return "TargetIdentityChanged";
        if (t.type !== "iam.access_key" || principalOnly) return null;
        const key = await identity(act_hash, item);
        // The listing itself used the user name. Confirm the same user still owns that name.
        const user = await pinRefusal(act_hash, item, true);
        return user ?? (key === null ? "TargetKeyMissing" : null);
      }
      const live = await identity(act_hash, item);
      if (live === null) return "TargetIdentityMissing";
      if (typeof live !== "string" || live.length === 0) return "TargetIdentityUnread";
      return live === expected ? null : "TargetIdentityChanged";
    } catch (e) {
      return GONE.test(String((e as { code?: unknown } | null)?.code))
        ? "TargetIdentityMissing"
        : "TargetIdentityUnread";
    }
  }

  const identityRefusal = (h: string, item: number, principalOnly = false) =>
    acceptedOf(h)?.kind === "accepted" || d.entries().some((e) => e.act_hash === h && e.kind === "revert_accepted")
      ? pinRefusal(h, item, principalOnly)
      : Promise.resolve(null);

  const iamTarget = (h: string, item: number) =>
    String((itemOf(bodyOf(h), item).target as Obj).type).startsWith("iam.");

  async function assertPinned(h: string, item: number, principalOnly = false): Promise<void> {
    const standalone = acceptedOf(h)?.kind === "accepted";
    if (!standalone && !iamTarget(h, item)) return;
    const refusal = await pinRefusal(h, item, principalOnly);
    if (refusal === "TargetIdentityUnread" && !standalone) throw new Error(refusal);
    if (refusal !== null) throw new Answer(refusal);
  }

  async function fenceAbsent(h: string, item: number, c: Obj): Promise<void> {
    if (!/^untag_(role|user)$/.test(String(c.op)) || !isObj(c.params) || c.params.Key !== fence.FENCE_TAG) return;
    const name = String(c.resource_arn).split("/").at(-1) ?? "";
    const target = itemOf(bodyOf(h), item).target as Obj;
    if (typeof target.unique_id !== "string") throw new Answer("TargetIdentityUnread");
    const reader = lazy(h, item, d.iam);
    if (
      !(await writerApi.readFenceAttachment(
        reader,
        fence.fencePolicyArn(String(c.resource_arn), d.tags.instance),
        name,
        c.op === "untag_role",
      ))
    )
      return assertPinned(h, item, true);
    throw new Answer("FenceRemovalUnverified");
  }

  async function fenceReady(call: Obj, qualifier = fence.FENCE_READY_ALIAS): Promise<void> {
    try {
      const reply = parseUnknown(await clients().invoke(keysOf(call), { ...FENCE_WRITER, qualifier }, {}));
      if (typeof reply === "object" && reply !== null && "protocol" in reply && reply.protocol === fence.FENCE_PROTOCOL)
        return;
    } catch {
      // A missing alias, failed invocation or malformed response leaves the writer's capability unverified.
    }
    throw new Answer("FenceProtocolUnavailable");
  }

  return {
    identity,
    identityRefusal,
    async session(act_hash: string, draft: CallDraft, mode: CallMode | "observe"): Promise<Obj> {
      via(act_hash, draft);
      const body = bodyOf(act_hash);
      const binding = itemOf(body, draft.item).binding;
      const target = itemOf(body, draft.item).target as Obj;
      const { item: _i, step: _s, recorded_prior: _p, ...inverse } = draft;
      const step =
        mode === "act"
          ? (isObj(binding) && Array.isArray(binding.forward) ? binding.forward : [])[draft.step]
          : mode === "observe"
            ? null
            : inverse;
      if (mode !== "observe" && !isObj(step)) throw new RangeError("no such step");
      // A revert is bound to the first intent of the forward step it inverts (tags.ts `bindStep`).
      const intent = mode === "revert" ? firstIntent(act_hash, draft.item, draft.step) : undefined;
      // The isolation group is made once per VPC under its own `prepare` session (tags.ts `opAllowed`).
      const as = mode === "act" && step?.op === "prepare_isolation_group" ? "prepare" : mode;
      const iso =
        ((as === "act" && step?.op === "isolate_enis") ||
          (as === "prepare" && step?.op === "prepare_isolation_group")) &&
        isObj(draft.recorded_prior)
          ? draft.recorded_prior.IsolationGroupId
          : undefined;
      if (["kube", "bucket", "entry"].includes(handOf(draft.op) ?? "")) {
        if (mode === "act" && (!isObj(step) || !same(step, { i: draft.step, ...inverse })))
          throw new RangeError("unbound step");
        if (mode === "revert") {
          if (!isObj(intent?.call)) throw new RangeError("missing forward intent");
          const wanted = via(act_hash, intent.call).inverse(act_hash, intent.call);
          if (!wanted || !same({ ...draft }, { ...wanted })) throw new RangeError("unbound inverse");
        }
      }
      const input: StepInput = {
        ...(mode === "act" &&
        draft.op === "disassociate_access_policies" &&
        isObj(draft.recorded_prior) &&
        draft.recorded_prior.PolicyArns !== undefined
          ? { disassociate: draft.recorded_prior.PolicyArns }
          : {}),
        body,
        item: draft.item,
        step,
        mode: as,
        ...(typeof iso === "string" ? { isolation_group: iso } : {}),
        ...(intent === undefined ? {} : { intent }),
        ...bound(act_hash),
      };
      const { f, keys } = await assume(input, draft.account, draft.recorded_prior);
      return {
        role_arn: roleArn(draft.account, target, mode),
        session_name: f.RoleSessionName,
        source_identity: f.SourceIdentity,
        access_key_id: keys.accessKeyId,
        mode,
        expires: formatUtcSeconds(Math.floor(keys.expiration.getTime() / 1000) * 1000),
      };
    },
    async call(h, c, forwardUntil) {
      const item = Number(c.item);
      const inverse = isObj(c.session) && c.session.mode === "revert";
      const target = itemOf(bodyOf(h), item).target as DefendTarget;
      let principal: string | undefined;
      const protectedNow = () => {
        const ids = d.protectedIds();
        return identityProtected(target, ids, principal) || ids.has(identityOf(target));
      };
      if (!inverse && (!d.inScope?.(target) || protectedNow())) return { outcome: "ProtectedTarget" };
      if (!inverse && target.type === "eks.access_entry") {
        const live = (await d.principalId?.(String(target.principal_arn))) ?? "unread";
        if (live === "gone") return { outcome: "TargetIdentityMissing" };
        if (live === "unread") {
          // A plan's step waits for a later read. A standalone act records why it did not write.
          if (acceptedOf(h)?.kind !== "accepted") throw new Error("access entry principal unread");
          return { outcome: "TargetIdentityUnread" };
        }
        if (live !== "outside") principal = live.id;
        if (protectedNow()) return { outcome: "ProtectedTarget" };
      }
      const fenceTag = isObj(c.params) && c.params.Key === fence.FENCE_TAG;
      if (fenceTag && /^tag_(role|user)$/.test(String(c.op))) {
        try {
          await fenceReady(c);
        } catch {
          return { outcome: "FenceProtocolUnavailable" };
        }
        const arn = String(c.resource_arn);
        const name = arn.split("/").at(-1) ?? "";
        const reader = lazy(h, item, d.iam);
        const role = c.op === "tag_role";
        try {
          const principal = await (role ? reader.getRole(name) : reader.getUser(name));
          const owned = principal.tags.some(({ key, value }) => key === fence.FENCE_TAG && value === h.slice(0, 12));
          if (
            !owned &&
            (await writerApi.readFenceAttachment(reader, fence.fencePolicyArn(arn, d.tags.instance), name, role))
          )
            return { outcome: "FenceAlreadyAttached" };
        } catch (e) {
          if ((e as { code?: unknown } | null)?.code === "NoSuchEntity") return { outcome: "TargetIdentityMissing" };
          throw e;
        }
      }
      const standalone = acceptedOf(h)?.kind === "accepted";
      if (
        inverse &&
        !standalone &&
        !iamTarget(h, item) &&
        forwardUntil === undefined &&
        !["bucket", "entry", "kube"].includes(handOf(c.op) ?? "")
      )
        return via(h, c).call(h, c);
      const principalOnly = standalone && inverse;
      try {
        await assertPinned(h, item, principalOnly);
      } catch (e) {
        if (!(e instanceof Answer)) throw e;
        // An interface can outlive its host, so its restore is done only once each one was read.
        const missing = c.op === "restore_eni_groups" && e.outcome === "TargetIdentityMissing";
        return { outcome: (missing ? await hostNow(h, item) : null) ?? e.outcome };
      }
      let sends = 0;
      const beforeSend = async () => {
        try {
          if (!inverse && target.type === "ec2.instance") {
            // Includes standby and each individual interface mutation, even on plan and follow items.
            if ((await identity(h, item, true)) === null) throw new Answer("TargetIdentityMissing");
          } else if (
            target.cloud !== "k8s" &&
            target.type !== "eks.access_entry" &&
            target.type !== "s3.bucket" &&
            target.type !== "elbv2.listener" &&
            target.type !== "ecs.task"
          ) {
            // Those hands check ownership immediately before sending. Keep that check adjacent to the write.
            if (inverse) await fenceAbsent(h, item, c);
            await assertPinned(h, item, principalOnly);
          }
          if (!inverse && (!d.inScope?.(target) || protectedNow())) throw new Answer("ProtectedTarget");
          // The reads above may outlast the deadline, or see the wall clock set back: it is asked for again here.
          const now = d.now();
          const end = endOf(forwardUntil, now);
          if (!inverse && (end === undefined ? standalone : now >= end)) throw new Answer("ForwardWindowClosed");
        } catch (e) {
          if (sends > 0) throw new Error("a previous mutation may have landed");
          throw e;
        }
        sends++;
      };
      const answer = await via(h, c, beforeSend, forwardUntil).call(h, c);
      if (
        answer.outcome === "ok" ||
        answer.outcome === "already" ||
        (principalOnly && answer.outcome === "TargetKeyMissing")
      ) {
        // A successful return may follow reads or polling. A failed post-check cannot prove a no-op.
        await assertPinned(h, item, principalOnly);
      } else if (sends > 1) {
        // A compound hand may have sent a previous write before this send was refused.
        throw new Error("a previous mutation may have landed");
      }
      // Fence wire refusal codes can contain underscores. The v1 ledger admits dots.
      return { ...answer, outcome: answer.outcome.replaceAll("_", ".") };
    },
    async observe(h, c) {
      const item = Number(c.item);
      await assertPinned(h, item, true);
      const effect = await via(h, c)
        .observe(h, c)
        .catch(async (e: unknown) => {
          if (e instanceof Answer && e.outcome === "FenceMismatch") await assertPinned(h, item, true);
          throw e;
        });
      await assertPinned(h, item, true);
      return effect;
    },
    prior: (h, draft) => via(h, draft).prior(h, draft),
    inverse: (h, forward) => via(h, forward).inverse(h, forward),
    // An item's calls may span hands (a cutoff's hold tag is IAM's, its attachment the writer's): each reads back its own.
    async readBack(h, forward) {
      if (forward[0] === undefined) return false;
      await assertPinned(h, Number(forward[0].item));
      const fenceFirst = [...ROUTED].sort(([a], [b]) => Number(b === "fence") - Number(a === "fence"));
      for (const [kind] of fenceFirst) {
        const mine = forward.filter((c) => handOf(c.op) === kind);
        const item = typeof mine[0]?.item === "number" ? mine[0].item : -1;
        if (mine.length === 0) continue;
        const ok = await handFor(kind, h, item)
          .readBack(h, mine)
          .catch(async (e: unknown) => {
            if (e instanceof Answer && e.outcome === "FenceMismatch") await assertPinned(h, item);
            throw e;
          });
        await assertPinned(h, item);
        if (!ok) return false;
      }
      return forward.every((c) => handOf(c.op) !== null);
    },
    isolation: async (h, c) => (await via(h, c).isolation?.(h, c)) ?? "held",
    host: hostNow,
    heldDocument: (h, c) =>
      heldDocumentOf(lazy(h, typeof c.item === "number" ? c.item : -1, d.iam), (a) => clients().egress(a), c),
    async trail(act_hash: string, call: Obj): Promise<"seen" | "not_seen"> {
      const id = isObj(call.session) ? call.session.access_key_id : undefined;
      if (typeof id !== "string") return "not_seen";
      const keys = await sessionOf("confirm", act_hash, typeof call.item === "number" ? call.item : -1);
      const since = new Date((typeof call.at === "string" ? Date.parse(call.at) : d.now() - 3_600_000) - 300_000);
      let region = regionOf(call.region);
      if (call.op === "block_public_access" || call.op === "restore_public_access") {
        if (!isObj(call.recorded_prior) || typeof call.recorded_prior.Region !== "string")
          throw new RangeError("bucket region unread");
        region = call.recorded_prior.Region;
      }
      const events = await d.lookup(keys, region, { key: "AccessKeyId", value: id }, since);
      if (events === null) throw new RangeError("trail unread");
      return events.some((e) => e.accessKeyId === id) ? "seen" : "not_seen";
    },
    trailOf: {
      async byKey(act_hash, item, key, region, since) {
        const keys = await sessionOf("confirm", act_hash, item);
        return d.lookup(keys, region, { key: "AccessKeyId", value: key }, since);
      },
      onTarget,
      owner,
    },
    async foreignWrites(act_hash: string, item: number, since: Date): Promise<"none" | "some" | "unknown"> {
      try {
        // Kubernetes mutations are not CloudTrail writes. Only separable, UID-checked inverses may proceed.
        if ((itemOf(bodyOf(act_hash), item).target as Obj).cloud === "k8s") return "some";
        const events = await onTarget(act_hash, item, since, true);
        if (events === null) return "unknown";
        const target = owner(act_hash, item);
        const foreign = events.some((e) => foreignWrite(e, target));
        return foreign ? "some" : "none";
      } catch {
        return "unknown";
      }
    },
  };
}
