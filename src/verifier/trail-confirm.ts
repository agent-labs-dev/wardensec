import { taskRules } from "./actions/ecs.js";
// CloudTrail confirmation by act and revert keys. (`confirm.ts` is the mailed confirmation.)
//
// Every effecting call has its own minted credential, so CloudTrail answers for one call at a time. A call is first
// looked up fifteen minutes after its outcome (`applied` for an act or a revert call, `step_failed` for a forward call
// that answered an error) and never before its key has expired plus CloudTrail's delivery bound, so every event the
// key could make is in the trail when it is judged. The sweep looks up the events whose `AccessKeyId` is that call's
// key, in the call's region (the IAM region for IAM). Then, for that call:
//
// - **Ignored**: read-only events, and dry-run events (`errorCode` `Client.DryRunOperation`) of an act or revert key.
// - **Required of every other event**: its name and source among the op's APIs (actions/table.ts), no `errorCode`
//   (a `step_failed` call may show the error it answered, and a key's deactivation the denials its hand retried),
//   `sourceIdentity` = `wd-defend-<act32>`, and the exact request parameters of every residual field: `accessKeyId`
//   and `status` for keys; only `groupSet` for interfaces; only `httpEndpoint` for metadata; all four values
//   for bucket blocks; `policyArn` for attaches and access policies; `permissionsBoundary` for boundaries; `username`
//   and `kubernetesGroups` for access entries; the hold key and this act's `act12` for tags. Restored values come from
//   the prior the call's intent recorded.
// - **Dry run.** Any write by a `dryrun` key, or by any key of a drill, without `Client.DryRunOperation` is
//   `DEFEND_UNLEDGERED_WRITE` (critical, and a deviation): IAM has no DryRun condition key, so this check is the fence
//   on a dry run's EC2 writes, and a drill changes nothing.
// - **Outcomes.** `confirmed` only when a write with that key and parameters was found (principle 7): every event
//   conforms, and an `ok` call (or an `already` or `unknown` one that shows writes, a call that landed with its answer
//   lost) shows every write it planned: one per recorded interface it moves, otherwise at least one. A call that shows
//   no write and was not supposed to (`already` from the hands, a failed step, a dry run) is `no_write`: nothing is
//   recorded, and it is looked up only until an hour and a quarter after its outcome. Any event off the plan:
//   `deviation` (`DEFEND_DEVIATION`, critical): the act is reverted at
//   once with fresh credentials (the revert engine), and Defend pauses (`paused`, by `deviation`). Nothing conforming
//   found after 60 minutes: `unconfirmed` (`DEFEND_UNCONFIRMED`, high), retried every 15 minutes up to 24 hours. A
//   throttled or refused lookup is never "nothing found": it only delays (principle 7: proof or silence).
//
// The event record is attacker-influenced JSON; it is parsed strictly and only compared, never formatted or logged.
// Kubernetes calls are confirmed by read-back and the cluster audit log, not here.

import { type Json, parseStrict } from "../authority/kernel/strictjson.js";
import {
  canonicalCidr,
  FENCE_READY_ALIAS,
  FENCE_RECOVERY_TAG,
  FENCE_TAG,
  FENCE_WRITER_FUNCTION,
} from "./actions/fence.js";
import { blockSetAfter } from "./actions/ipset.js";
import {
  DEFEND_ACTIONS,
  type DefendFinding,
  STEP_OPS,
  type StepOp,
  sameNetwork,
  taskNetwork,
} from "./actions/table.js";
import { shareChangeConforms } from "./actions/unshare.js";
import { fenceOutsideWrites, fenceTrailVerdict } from "./hands/iam-fence.js";
import { ACT12_MARK } from "./judge/plan.js";
import type { DefendEntry, Ledger } from "./ledger.js";

type Obj = { readonly [key: string]: Json };

/** A call's events are first looked up this long after its outcome. */
export const CONFIRM_AFTER_MS = 15 * 60_000;
/** CloudTrail's delivery bound: a key's events are looked up no earlier than this after the key expired. */
export const DELIVERY_MS = 15 * 60_000;
/** A key's lifetime when its session records no expiry (tags.ts SESSION_SECONDS; minted before the intent). */
const KEY_LIFETIME_MS = 900_000;
/** With nothing conforming found by this age, the call is `unconfirmed`. */
export const UNCONFIRMED_AFTER_MS = 60 * 60_000;
/** Lookups repeat at most once per this period per call. */
export const RETRY_MS = 15 * 60_000;
/** After this age a call is not looked up. */
export const GIVE_UP_MS = 24 * 3_600_000;
/** A call that may rightly show no write is looked up only until this age. */
export const NO_WRITE_WINDOW_MS = UNCONFIRMED_AFTER_MS + RETRY_MS;
export const DRY_RUN_CODE = "Client.DryRunOperation";
/** Calls looked up in one sweep at most (step 8); the rest wait for the next sweep, oldest first. */
export const CONFIRMS_PER_SWEEP = 10;

/** One CloudTrail event as LookupEvents returns it (src/awslite/svc/cloudtrail.ts `TrailEvent`). */
export interface TrailEvent {
  readonly eventName: string;
  readonly eventSource: string;
  readonly readOnly: string | null;
  readonly accessKeyId: string | null;
  /** The whole record, as JSON text: attacker-influenced data. */
  readonly cloudTrailEvent: string;
}

export type TrailRead =
  | { readonly outcome: "read"; readonly events: readonly TrailEvent[] }
  | { readonly outcome: "throttled" }
  | { readonly outcome: "refused"; readonly code: string };

export type ConfirmFinding = Extract<
  DefendFinding,
  "DEFEND_DEVIATION" | "DEFEND_UNCONFIRMED" | "DEFEND_UNLEDGERED_WRITE" | "DEFEND_FENCE_MISMATCH"
>;

export interface ConfirmContext {
  readonly ledger: Ledger;
  /** Epoch milliseconds. */
  readonly now: () => number;
  /** The region IAM calls are recorded in (`us-east-1` in the commercial partition). */
  readonly iam_region: string;
  /** LookupEvents by `AccessKeyId` in one region, from `start`, under a `confirm` credential. */
  readonly lookup: (q: {
    readonly access_key_id: string;
    readonly region: string;
    readonly start: Date;
    /** The act and item the call is of: the `confirm` session is the item's own. */
    readonly act_hash: string;
    readonly item: number;
  }) => Promise<TrailRead>;
  /**
   * LookupEvents by `ResourceName` (the principal's name) in the IAM region, under a `confirm` credential: the fence
   * writer's own writes for a fence call, which no act key makes. Absent, a fence call is never confirmed.
   */
  readonly lookupFence?: (q: {
    readonly act_hash: string;
    readonly item: number;
    readonly principal_arn: string;
    readonly region: string;
    readonly start: Date;
  }) => Promise<TrailRead>;
  /** The revert engine: reverts the act at once with fresh credentials (S30). */
  readonly revert: (act_hash: string) => Promise<unknown>;
  /** When each key was last looked up (a warm process skips a key looked up within RETRY_MS). */
  readonly attempts?: Map<string, number>;
}

export interface ConfirmReport {
  readonly looked_up: number;
  readonly confirmed: number;
  readonly deviation: number;
  readonly unconfirmed: number;
  /** Calls that rightly showed no write: never `confirmed`, nothing recorded. */
  readonly no_write: number;
  /** Lookups CloudTrail throttled or refused: delayed, never read as absent. */
  readonly delayed: number;
  /** Attaches and detaches of a call's fence policy on its target by anyone but the fence writer. */
  readonly fence_outside: number;
  readonly findings: readonly { readonly code: ConfirmFinding; readonly act_hash: string }[];
  readonly stopped: boolean;
}

export type Verdict = "confirmed" | "deviation" | "unledgered_write" | "missing" | "no_write";

// ---- Reading one event.

/** A strict parse of the record; anything unreadable is null (and so never conforms). */
export function record(e: TrailEvent): Obj | null {
  const r = parseStrict(e.cloudTrailEvent);
  return r.ok && typeof r.value === "object" && r.value !== null && !Array.isArray(r.value) ? (r.value as Obj) : null;
}

const isObj = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const lower = (k: string): string => k.charAt(0).toLowerCase() + k.slice(1);

/** Request parameters with first-letter-lowercased keys, unwrapping EC2's single `…Request` member. */
export function paramsOf(r: Obj): Map<string, Json> {
  let p = r.requestParameters;
  if (isObj(p)) {
    const keys = Object.keys(p);
    const only = keys[0];
    if (keys.length === 1 && only !== undefined && /Request$/.test(only) && isObj(p[only])) p = p[only];
  }
  const out = new Map<string, Json>();
  if (isObj(p))
    for (const [k, v] of Object.entries(p)) {
      const key = lower(k);
      if (out.has(key)) return new Map([["duplicateParameter", true]]);
      out.set(key, v);
    }
  return out;
}

/** EC2's `{ items: [ { <key>: v } ] }` lists, or a plain array of strings, as strings. */
export function strings(v: Json | undefined, key: string): string[] | null {
  const list = isObj(v) ? v.items : v;
  if (!Array.isArray(list)) return null;
  const out: string[] = [];
  for (const x of list as readonly Json[]) {
    const s = typeof x === "string" ? x : isObj(x) ? x[key] : undefined;
    if (typeof s !== "string") return null;
    out.push(s);
  }
  return out;
}

const sameSet = (a: readonly string[] | null, b: readonly string[]): boolean =>
  a !== null && a.length === b.length && [...a].sort().join("\n") === [...b].sort().join("\n");

/** The tags an event names, as key and value (IAM `tags`/`tagKeys`, EC2 `tagSet`, EKS `tags`/`tagKeys`). */
export function tagsOf(p: Map<string, Json>): { key: string; value: string | null }[] | null {
  const out: { key: string; value: string | null }[] = [];
  const set = p.get("tagSet") ?? p.get("tags");
  if (isObj(set) && !Array.isArray(set.items)) {
    for (const [key, value] of Object.entries(set)) out.push({ key, value: typeof value === "string" ? value : null });
  } else if (set !== undefined) {
    const list = isObj(set) ? set.items : set;
    if (!Array.isArray(list)) return null;
    for (const t of list as readonly Json[]) {
      if (!isObj(t) || typeof t.key !== "string") return null;
      out.push({ key: t.key, value: typeof t.value === "string" ? t.value : null });
    }
  }
  const keys = p.get("tagKeys");
  if (keys !== undefined) {
    const ks = strings(keys, "key");
    if (ks === null) return null;
    for (const key of ks) out.push({ key, value: null });
  }
  return out;
}

// ---- What one call may show.

/** The calls a confirmation reads: the outcome's call, and the call its intent recorded (with the prior). */
export interface ConfirmCall {
  readonly act_hash: string;
  /** The outcome entry's kind. */
  readonly kind: "applied" | "step_failed";
  readonly call: Obj;
  /** The intent's call, with its `recorded_prior`; null when the intent is not among the entries. */
  readonly intent: Obj | null;
  /** The signed target instance id when known from the accepted act body. */
  readonly target_instance?: string;
  /** A drill's call: it changes nothing, so every write must be a dry run. */
  readonly drill?: boolean;
}

/** The hold key an op's tags carry: the step's own `Key`, else the hold key of the action whose path names the op. */
function holdKeyOf(op: StepOp, params: Obj): string | null {
  if (typeof params.Key === "string") return params.Key;
  const a = DEFEND_ACTIONS.find((x) =>
    [x.apply, x.alternate].some((path) => path !== null && [...path.steps, ...path.inverse].includes(op as never)),
  );
  return a?.hold.by === "scp_tag" || a?.hold.by === "reassert_tag" ? a.hold.key : null;
}

const subst = (v: Json | undefined, act12: string): Json | undefined =>
  typeof v === "string" ? v.replace(ACT12_MARK, act12) : v;

/** Whether one write event's request parameters are exactly what the call may send. */
function paramsConform(op: StepOp, name: string, p: Map<string, Json>, c: ConfirmCall): boolean {
  const act12 = c.act_hash.slice(0, 12);
  const params = (c.call.params ?? {}) as Obj;
  const prior = isObj(c.intent?.recorded_prior) ? (c.intent?.recorded_prior as Obj) : {};
  const eq = (k: string, v: Json | undefined) => v !== undefined && p.get(k) === v;
  const only = (...keys: string[]) => [...p.keys()].every((k) => keys.includes(k));
  switch (name) {
    case "AttachRolePolicy":
    case "AttachUserPolicy":
    case "DetachRolePolicy":
    case "DetachUserPolicy":
      return eq("policyArn", params.PolicyArn);
    case "PutRolePermissionsBoundary":
    case "PutUserPermissionsBoundary":
      return eq(
        "permissionsBoundary",
        op.startsWith("restore_") ? prior.PermissionsBoundary : params.PermissionsBoundary,
      );
    case "DeleteRolePermissionsBoundary":
    case "DeleteUserPermissionsBoundary":
      return op.startsWith("restore_") && prior.PermissionsBoundary === null;
    case "UpdateAccessKey":
      return (
        eq("accessKeyId", params.AccessKeyId) && eq("status", op === "deactivate_access_key" ? "Inactive" : "Active")
      );
    case "ModifySecurityGroupRules": {
      const network = taskNetwork(params);
      const undo = op === "restore_task_rules";
      if (
        !network ||
        (!undo && (op !== "isolate_task_rules" || !sameNetwork(network, prior))) ||
        !eq("groupId", network.GroupId) ||
        p.has("securityGroupRule") === p.has("securityGroupRules") ||
        (p.has("xmlns") && typeof p.get("xmlns") !== "string") ||
        !only("groupId", "securityGroupRule", "securityGroupRules", "xmlns")
      )
        return false;
      let raw = p.get("securityGroupRule") ?? p.get("securityGroupRules");
      for (let i = 0; i < 2 && isObj(raw) && ("item" in raw || "items" in raw); i++) {
        const keys = Object.keys(raw).filter((k) => k !== "xmlns");
        if (keys.length !== 1 || ("xmlns" in raw && typeof raw.xmlns !== "string")) return false;
        raw = raw.item ?? raw.items;
      }
      const rules = Array.isArray(raw) ? raw : [raw];
      const expected = taskRules(network, undo);
      if (rules.length !== expected.length) return false;
      return expected.every((want) =>
        rules.some((value: Json) => {
          if (
            !isObj(value) ||
            Object.keys(value).length !== 2 ||
            (value.SecurityGroupRuleId ?? value.securityGroupRuleId) !== want.SecurityGroupRuleId
          )
            return false;
          const fields = value.SecurityGroupRule ?? value.securityGroupRule;
          const entries = Object.entries(want.SecurityGroupRule);
          return (
            isObj(fields) &&
            Object.keys(fields).length === entries.length &&
            entries.every(([k, v]) => (fields[k] ?? fields[lower(k)]) === v)
          );
        }),
      );
    }
    case "ModifyNetworkInterfaceAttribute": {
      if (!only("networkInterfaceId", "groupSet")) return false;
      const eni = p.get("networkInterfaceId");
      const enis = Array.isArray(prior.Enis) ? (prior.Enis as readonly Obj[]) : [];
      const was = enis.find((e) => e.NetworkInterfaceId === eni);
      if (was === undefined || typeof prior.IsolationGroupId !== "string") return false;
      const want = op === "isolate_enis" ? [prior.IsolationGroupId] : (strings(was.Groups, "groupId") ?? []);
      return sameSet(strings(p.get("groupSet"), "groupId"), want);
    }
    case "ModifyInstanceMetadataOptions":
      return (
        only("instanceId", "httpEndpoint") && eq("httpEndpoint", op === "disable_metadata" ? "disabled" : "enabled")
      );
    case "DeleteBucketPublicAccessBlock":
    case "DeletePublicAccessBlock":
      return (
        op === "restore_public_access" &&
        prior.Absent === true &&
        eq("bucketName", String(c.call.resource_arn).split(":::")[1])
      );
    case "PutPublicAccessBlock":
    case "PutBucketPublicAccessBlock": {
      if (!eq("bucketName", String(c.call.resource_arn).split(":::")[1])) return false;
      const conf = p.get("publicAccessBlockConfiguration") ?? p.get("publicAccessBlock");
      if (!isObj(conf)) return false;
      const want = op === "block_public_access" ? params : prior;
      const four = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"];
      return four.every((k) => typeof want[k] === "boolean" && (conf[k] ?? conf[lower(k)]) === want[k]);
    }
    case "UpdateAccessEntry": {
      const restore = op === "restore_access_entry";
      const user = restore ? prior.Username : subst(params.Username, act12);
      const groups = strings(restore ? prior.KubernetesGroups : params.KubernetesGroups, "");
      return eq("username", user) && groups !== null && sameSet(strings(p.get("kubernetesGroups") ?? [], ""), groups);
    }
    case "AssociateAccessPolicy":
    case "DisassociateAccessPolicy": {
      const allowed =
        op === "associate_access_policies" || params.All === true
          ? strings(prior.PolicyArns, "")
          : [String(params.policyArn)];
      const arn = p.get("policyArn");
      if (typeof arn !== "string" || !allowed) return false;
      if (!allowed.includes(arn)) {
        // Only disassociation carries the policy ARN as a URL path parameter.
        if (name !== "DisassociateAccessPolicy") return false;
        try {
          return allowed.includes(decodeURIComponent(arn));
        } catch {
          return false;
        }
      }
      if (op !== "associate_access_policies") return true;
      const scope = p.get("accessScope");
      const recorded = Array.isArray(prior.Policies)
        ? prior.Policies.find((x) => isObj(x) && x.policyArn === arn)
        : undefined;
      return (
        isObj(recorded) &&
        isObj(scope) &&
        recorded.scopeType === scope.type &&
        sameSet(strings(scope.namespaces ?? [], ""), strings(recorded.namespaces, "") ?? [])
      );
    }
    // WAF replaces the whole list, so the list itself is the residual: a block shows exactly the recorded list plus
    // this act's address; an unblock shows a list without it (what else the set held at revert time was not recorded,
    // and the hand changes nothing else).
    case "ModifyListener":
      return (
        (op === "set_listener_policy" || op === "restore_listener_policy") &&
        only("listenerArn", "sslPolicy") &&
        eq("listenerArn", c.call.resource_arn) &&
        eq("sslPolicy", params.SslPolicy)
      );
    case "UpdateIPSet": {
      const addr = params.Address;
      const sent = strings(p.get("addresses"), "");
      if (typeof addr !== "string" || sent === null) return false;
      // Either way the one write is exactly the list the intent recorded, with this address added or taken out:
      // an unblock that adds addresses or empties the set is a deviation, not a confirmation.
      const was = strings(prior.Addresses, "");
      return was !== null && sameSet(sent.map(canonicalCidr), blockSetAfter(was, addr, op !== "unblock_address"));
    }
    // The share change is exactly the recorded outside entries, removed (unshare) or added back (re-share).
    case "ModifySnapshotAttribute":
    case "ModifyImageAttribute":
      return shareChangeConforms(op, p, String(c.call.resource_arn), c.intent?.recorded_prior);
    case "TagRole":
    case "TagUser":
    case "UntagRole":
    case "UntagUser":
    case "CreateTags":
    case "DeleteTags":
    case "TagResource":
    case "UntagResource": {
      if (op === "prepare_isolation_group") return true; // the group's own tag rides on its create
      const tags = tagsOf(p);
      const key = holdKeyOf(op, params);
      if ((op === "untag_role" || op === "untag_user") && key === FENCE_TAG) {
        const target = String(c.call.resource_arn).split("/").at(-1);
        return (
          p.get(op === "untag_role" ? "roleName" : "userName") === target &&
          tags !== null &&
          tags.length > 0 &&
          tags.every((t) => (t.key === key || t.key === FENCE_RECOVERY_TAG) && t.value === null)
        );
      }
      return (
        key !== null &&
        tags !== null &&
        tags.length > 0 &&
        tags.every((t) => t.key === key && (t.value === null || t.value === act12))
      );
    }
    case "EnterStandby":
    case "ExitStandby": {
      if (op !== (name === "EnterStandby" ? "enter_standby" : "exit_standby")) return false;
      const arn = String(c.call.resource_arn);
      const boundGroup =
        /^arn:aws(?:-[a-z]+)*:autoscaling:[a-z0-9-]{1,32}:[0-9]{12}:autoScalingGroup:[^:]+:autoScalingGroupName\/(.+)$/.exec(
          arn,
        )?.[1] ?? null;
      const priorGroup = typeof prior.AutoScalingGroupName === "string" ? prior.AutoScalingGroupName : null;
      if (boundGroup !== null && priorGroup !== null && boundGroup !== priorGroup) return false;
      const group = boundGroup ?? priorGroup;
      const arnInst = /:instance\/(i-[0-9a-f]{8,17})$/.exec(arn)?.[1] ?? null;
      const priorInst = typeof prior.InstanceId === "string" ? prior.InstanceId : null;
      if (c.target_instance !== undefined && priorInst !== null && c.target_instance !== priorInst) return false;
      const host = c.target_instance ?? priorInst ?? arnInst;
      const ids = strings(p.get("instanceIds"), "");
      return (
        group !== null &&
        host !== null &&
        /^i-[0-9a-f]{8,17}$/.test(host) &&
        eq("autoScalingGroupName", group) &&
        ids !== null &&
        ids.length === 1 &&
        ids[0] === host
      );
    }
    default:
      // The remaining APIs (create and seal the isolation group) carry no residual field.
      return true;
  }
}

/** The APIs an op may call, as CloudTrail names them: `<service>.amazonaws.com` and the event name. */
function apisOf(op: StepOp): { source: string; name: string }[] {
  if (op === "block_public_access" || op === "restore_public_access") {
    const names = ["PutBucketPublicAccessBlock", "PutPublicAccessBlock"];
    if (op === "restore_public_access") names.push("DeleteBucketPublicAccessBlock", "DeletePublicAccessBlock");
    return names.map((name) => ({ source: "s3.amazonaws.com", name }));
  }
  return STEP_OPS[op].api
    .filter((a) => !a.startsWith("k8s:"))
    .map((a) => {
      const [svc = "", name = ""] = a.split(":");
      return { source: `${svc}.amazonaws.com`, name };
    });
}

/**
 * The interfaces an `isolate_enis` call must show moved, each by its own write: every interface the intent recorded
 * that was not already in the isolation group alone. Empty for every other op, which shows at least one write.
 */
function requiredEnis(op: string, c: ConfirmCall): string[] {
  if (op !== "isolate_enis") return [];
  const prior = isObj(c.intent?.recorded_prior) ? (c.intent?.recorded_prior as Obj) : {};
  const iso = prior.IsolationGroupId;
  const enis = Array.isArray(prior.Enis) ? (prior.Enis as readonly Json[]) : [];
  const out: string[] = [];
  for (const e of enis) {
    if (!isObj(e) || typeof e.NetworkInterfaceId !== "string") continue;
    const groups = strings(e.Groups, "groupId");
    if (typeof iso === "string" && groups !== null && sameSet(groups, [iso])) continue;
    out.push(e.NetworkInterfaceId);
  }
  return out;
}

/** Decides one call from the events its key shows. Pure. */
export function judgeCall(c: ConfirmCall, events: readonly TrailEvent[]): Verdict {
  const op = String(c.call.op);
  if (!Object.hasOwn(STEP_OPS, op)) return "deviation";
  const session = (c.call.session ?? {}) as Obj;
  const key = String(session.access_key_id);
  const dry = session.mode === "dryrun" || c.drill === true;
  const apis = apisOf(op as StepOp);
  const identity = `wd-defend-${c.act_hash.slice(0, 32)}`;
  let writes = 0;
  const moved = new Set<string>();
  for (const e of events) {
    if (e.accessKeyId !== null && e.accessKeyId !== key) continue; // not this key's event
    const r = record(e);
    if (r === null) return dry ? "unledgered_write" : "deviation";
    if (e.readOnly === "true" || r.readOnly === true) continue;
    const errorCode = typeof r.errorCode === "string" ? r.errorCode : null;
    if (dry) {
      if (errorCode !== DRY_RUN_CODE) return "unledgered_write";
      continue;
    }
    if (errorCode === DRY_RUN_CODE) continue;
    const ui = isObj(r.userIdentity) ? r.userIdentity : {};
    const ctx = isObj(ui.sessionContext) ? ui.sessionContext : {};
    const si = typeof ctx.sourceIdentity === "string" ? ctx.sourceIdentity : r.sourceIdentity;
    const invoke = e.eventSource === "lambda.amazonaws.com" && e.eventName === "Invoke";
    if (STEP_OPS[op as StepOp].writer !== undefined) {
      if (invoke) continue;
      // A release can write its own marker. Only the writer's detach can confirm the effect.
      const role = op === "remove_role_fence";
      if (
        (role || op === "remove_user_fence") &&
        session.mode === "revert" &&
        si === identity &&
        errorCode === null &&
        e.eventSource === "iam.amazonaws.com" &&
        e.eventName === (role ? "TagRole" : "TagUser")
      ) {
        const params = paramsOf(r);
        const tags = tagsOf(params);
        if (
          params.get(role ? "roleName" : "userName") === String(c.call.resource_arn).split("/").at(-1) &&
          tags?.length === 1 &&
          tags[0]?.key === FENCE_RECOVERY_TAG &&
          tags[0].value === c.act_hash.slice(0, 12)
        )
          continue;
      }
      return "deviation";
    }
    // The fence hold probes only the ready alias. Its invocation cannot confirm a tag.
    if (
      invoke &&
      (op === "tag_role" || op === "tag_user") &&
      isObj(c.call.params) &&
      c.call.params.Key === FENCE_TAG &&
      si === identity &&
      errorCode === null
    ) {
      const resources = r.resources;
      if (
        Array.isArray(resources) &&
        resources.some(
          (x) =>
            isObj(x) &&
            typeof x.ARN === "string" &&
            x.ARN.split(":")[4] === c.call.account &&
            x.ARN.endsWith(`:function:${FENCE_WRITER_FUNCTION}:${FENCE_READY_ALIAS}`),
        )
      )
        continue;
    }
    if (!apis.some((a) => a.name === e.eventName && a.source === e.eventSource)) return "deviation";
    if (si !== identity) return "deviation";
    if (errorCode !== null) {
      if (c.kind === "step_failed") continue; // the error the call answered
      // The hand retries a denied key change while IAM catches up with the hold tag. A denied call wrote nothing.
      if (op === "deactivate_access_key" && errorCode === "AccessDenied") continue;
      return "deviation";
    }
    const params = paramsOf(r);
    if (!paramsConform(op as StepOp, e.eventName, params, c)) return "deviation";
    writes++;
    const eni = params.get("networkInterfaceId");
    if (e.eventName === "ModifyNetworkInterfaceAttribute" && typeof eni === "string") moved.add(eni);
  }
  if (dry) return "no_write";
  const outcome = String(c.call.outcome);
  if (writes === 0) {
    // A failed step, or the hands' `already` (the effect was in place, nothing was written), rightly shows nothing.
    // An `unknown`, or an `ok`, that shows nothing is not proven.
    return c.kind === "step_failed" || outcome === "already" ? "no_write" : "missing";
  }
  if (c.kind === "step_failed") return "confirmed";
  return requiredEnis(op, c).every((eni) => moved.has(eni)) ? "confirmed" : "missing";
}

/** The fence compare, where a call off its shape is a mismatch, never a throw. */
function fenceVerdictSafe(
  act_hash: string,
  call: Obj,
  events: readonly TrailEvent[],
  since: number,
): "confirmed" | "mismatch" | "missing" {
  try {
    return fenceTrailVerdict(act_hash, call, events, since);
  } catch {
    return "mismatch";
  }
}

// ---- The sweep step.

const keyOf = (call: Json | undefined): string | null => {
  const s = isObj(call) && isObj(call.session) ? call.session.access_key_id : undefined;
  return typeof s === "string" ? s : null;
};

interface Pending {
  readonly c: ConfirmCall;
  /** When the call's key has expired and CloudTrail has delivered what it made: the first lookup's time. */
  readonly due: number;
  /** The outcome's time, and its intent's (the lookup window starts before the intent). */
  readonly at: number;
  readonly since: number;
  unconfirmed: boolean;
}

/** The calls with an outcome and no final confirmation yet, from the entries (oldest first). */
export function pendingCalls(entries: readonly DefendEntry[]): Pending[] {
  const intents = new Map<string, { call: Obj; at: number }>();
  const targetInstances = new Map<string, string>();
  const out = new Map<string, Pending>();
  const done = new Set<string>();
  for (const e of entries) {
    const h = e.act_hash as string | undefined;
    if (h !== undefined && e.kind === "accepted" && isObj(e.request) && isObj(e.request.body)) {
      const plan = isObj(e.request.body.plan) ? e.request.body.plan : null;
      const items = plan !== null && Array.isArray(plan.items) ? (plan.items as readonly Json[]) : [];
      items.forEach((it, idx) => {
        const id = isObj(it) && isObj(it.target) ? it.target.instance_id : undefined;
        if (typeof id === "string") targetInstances.set(`${h}:${idx}`, id);
      });
    }
    const key = keyOf(e.call);
    if (h === undefined || key === null) continue;
    const drill = e.drill === true;
    if (e.kind === "intent" || e.kind === "revert_intent")
      intents.set(key, { call: e.call as Obj, at: Date.parse(String(e.at)) });
    else if ((e.kind === "applied" || e.kind === "step_failed") && !out.has(key)) {
      const intent = intents.get(key);
      const at = Date.parse(String(e.at));
      const since = intent?.at ?? at;
      const expires = Date.parse(String(((e.call as Obj).session as Obj).expires));
      const keyEnd = Number.isFinite(expires) ? expires : since + KEY_LIFETIME_MS;
      const itemIdx = typeof (e.call as Obj).item === "number" ? ((e.call as Obj).item as number) : -1;
      const targetInstance = targetInstances.get(`${h}:${itemIdx}`);
      out.set(key, {
        c: {
          act_hash: h,
          kind: e.kind,
          call: e.call as Obj,
          intent: intent?.call ?? null,
          ...(targetInstance === undefined ? {} : { target_instance: targetInstance }),
          ...(drill ? { drill } : {}),
        },
        due: Math.max(at + CONFIRM_AFTER_MS, keyEnd + DELIVERY_MS),
        at,
        since,
        unconfirmed: false,
      });
    } else if (e.kind === "confirmed" || e.kind === "deviation") done.add(key);
    else if (e.kind === "unconfirmed") {
      const p = out.get(key);
      if (p !== undefined) p.unconfirmed = true;
    }
  }
  return [...out.entries()].filter(([k]) => !done.has(k)).map(([, p]) => p);
}

/** Sweep step: looks up the calls that are due, oldest first and at most CONFIRMS_PER_SWEEP, and records what CloudTrail proves. */
export async function confirm(ctx: ConfirmContext, entries: readonly DefendEntry[]): Promise<ConfirmReport> {
  const t = { looked_up: 0, confirmed: 0, deviation: 0, unconfirmed: 0, no_write: 0, delayed: 0, fence_outside: 0 };
  const findings: { code: ConfirmFinding; act_hash: string }[] = [];
  const deviated = new Set<string>();
  const report = (stopped: boolean): ConfirmReport =>
    Object.freeze({ ...t, findings: Object.freeze(findings), stopped });
  for (const p of pendingCalls(entries)) {
    const now = ctx.now();
    const age = now - p.at;
    const key = keyOf(p.c.call) as string;
    if (now < p.due || age > GIVE_UP_MS) continue;
    const mayShowNone =
      p.c.drill === true ||
      (p.c.call.session as Obj | undefined)?.mode === "dryrun" ||
      p.c.kind === "step_failed" ||
      p.c.call.outcome === "already";
    if (mayShowNone && age > NO_WRITE_WINDOW_MS) continue;
    const last = ctx.attempts?.get(key);
    if (last !== undefined && now - last < RETRY_MS) continue;
    if (t.looked_up >= CONFIRMS_PER_SWEEP) break;
    ctx.attempts?.set(key, now);
    const prior = p.c.intent?.recorded_prior;
    const region =
      (p.c.call.op === "block_public_access" || p.c.call.op === "restore_public_access") &&
      isObj(prior) &&
      typeof prior.Region === "string"
        ? prior.Region
        : String(p.c.call.region) === "global"
          ? ctx.iam_region
          : String(p.c.call.region);
    const start = new Date(p.since - 5 * 60_000);
    t.looked_up++;
    const item = typeof p.c.call.item === "number" ? p.c.call.item : -1;
    const read = await ctx
      .lookup({ access_key_id: key, region, start, act_hash: p.c.act_hash, item })
      .catch(() => null);
    if (read === null || read.outcome !== "read") {
      t.delayed++;
      continue;
    }
    let verdict = judgeCall(p.c, read.events);
    let fenceMismatch = false;
    if (verdict === "missing" && STEP_OPS[String(p.c.call.op) as StepOp]?.writer !== undefined) {
      // The fence writer's write, under its own role, carries the proof.
      const fr =
        ctx.lookupFence === undefined
          ? null
          : await ctx
              .lookupFence({
                act_hash: p.c.act_hash,
                item,
                principal_arn: String(p.c.call.resource_arn),
                region: ctx.iam_region,
                start,
              })
              .catch(() => null);
      if (fr === null || fr.outcome !== "read") {
        if (ctx.lookupFence !== undefined) {
          t.delayed++;
          continue;
        }
      } else {
        const call = {
          ...p.c.call,
          ...(p.c.intent?.recorded_prior === undefined ? {} : { recorded_prior: p.c.intent.recorded_prior }),
        } as Obj;
        const v = fenceVerdictSafe(p.c.act_hash, call, fr.events, p.since);
        t.fence_outside += fenceOutsideWrites(call, fr.events, p.since);
        if (v === "confirmed") verdict = "confirmed";
        else if (v === "mismatch") {
          verdict = "deviation";
          fenceMismatch = true;
        }
      }
    }
    if (verdict === "no_write") {
      t.no_write++;
      continue;
    }
    if (verdict === "missing") {
      if (age >= UNCONFIRMED_AFTER_MS && !p.unconfirmed) {
        const r = await ctx.ledger.append({ kind: "unconfirmed", act_hash: p.c.act_hash, call: p.c.call });
        if (!r.ok) return report(true);
        p.unconfirmed = true;
        t.unconfirmed++;
        findings.push({ code: "DEFEND_UNCONFIRMED", act_hash: p.c.act_hash });
      }
      continue;
    }
    if (verdict === "confirmed") {
      const r = await ctx.ledger.append({ kind: "confirmed", act_hash: p.c.act_hash, call: p.c.call });
      if (!r.ok) return report(true);
      t.confirmed++;
      continue;
    }
    const r = await ctx.ledger.append({ kind: "deviation", act_hash: p.c.act_hash, call: p.c.call });
    if (!r.ok) return report(true);
    t.deviation++;
    findings.push({
      code: fenceMismatch
        ? "DEFEND_FENCE_MISMATCH"
        : verdict === "unledgered_write"
          ? "DEFEND_UNLEDGERED_WRITE"
          : "DEFEND_DEVIATION",
      act_hash: p.c.act_hash,
    });
    if (!deviated.has(p.c.act_hash)) {
      deviated.add(p.c.act_hash);
      // Revert at once (fresh credentials, the revert engine), then pause; a failed revert does not stop the pause.
      await ctx.revert(p.c.act_hash).catch(() => undefined);
      if (ctx.ledger.state.paused === null) {
        const pr = await ctx.ledger.append({ kind: "paused", act_hash: p.c.act_hash, pause: { by: "deviation" } });
        if (!pr.ok) return report(true);
      }
    }
  }
  return report(false);
}
