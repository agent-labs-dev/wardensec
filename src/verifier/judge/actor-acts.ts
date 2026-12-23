// The actor-to-act table with its class rules. For one actor of a case input (src/defend/case-input.ts), the contain
// acts in the table's order, each with its target taken only from the actor's exact target, its class, its tranche and
// why it is held, plus the keeper tasks the row adds. Pure: the builder (response-plan.ts) orders, numbers, dry-runs
// and words what this returns.
//
// Class rules, on top of each act row's raises (actions/table.ts) decided from the inventory:
// - any fence on a role with a consumer in the inventory (instance profile, IRSA or Pod Identity association, Lambda,
//   ECS task role) or on a node role is critical, so it is held; a role absent from the inventory counts as
//   one with consumers, the side that needs more keepers;
// - a role with consumers gets the perimeter first, which is standard and so can run now, unless the role was used
//   from outside the estate's egress in the last 30 days; its session cutoff is offered critical and held, with the
//   keeper task that restarts its workloads; quarantine only when the case shows the workload itself acting;
// - a linked actor reaches a plan only when a keeper added it, and then every step for it is held;
// - a pod whose isolation is not available gets a keeper task and its node's isolation offered at critical.
// The facts the judge alone decides (a crown-jewel account, the live cap, a target outside the evidence) raise the
// class again at the judge; nothing here lowers a class.

import type { ActorId, CaseForDefend, DefendActor, ExactTarget } from "../../defend/case-input.js";
import { type AddressGuardContext, type AddressRefusal, addressGuard } from "../actions/ipset.js";
import { actionOf, type ClassRaise, DEFEND_ACTION_IDS } from "../actions/table.js";
import { handOf } from "../hands/routed.js";
import type { DefendTarget } from "../parse.js";
import type { ConsumerKind, KeeperTaskCode, PlanActionId, PlanCaveat, StepFacts } from "../plan/records.js";

/** Why the table chose an act: one closed code per row line. */
export const ACT_RULES = Object.freeze([
  "key_deactivate",
  "key_user_fence",
  "user_quarantine",
  "user_fence",
  "user_key_deactivate",
  "role_quarantine",
  "role_perimeter",
  "role_fence",
  "session_perimeter",
  "session_fence",
  "task_isolate",
  "instance_isolate",
  "workload_role_quarantine",
  "workload_role_perimeter",
  "workload_role_fence",
  "cordon_node",
  "suspend_cronjob",
  "pod_isolate",
  "pod_node_isolate",
  "address_block",
] as const);
export type ActRule = (typeof ACT_RULES)[number];

export const HOLD_REASONS = Object.freeze(["critical", "linked"] as const);
export type HoldReason = (typeof HOLD_REASONS)[number];

/** Why an actor gets no act of its own. */
export const CONTEXT_REASONS = Object.freeze([
  "no_aws_control",
  "no_exact_target",
  "identity_center_role",
  "address_refused",
  "act_unavailable",
  "linked_not_added",
] as const);
export type ContextReason = (typeof CONTEXT_REASONS)[number];

/** The acts this release builds: the catalogue's rows whose every op a hand makes. Any other is a keeper task. */
export const BUILT_ACTS: ReadonlySet<PlanActionId> = new Set<PlanActionId>(
  DEFEND_ACTION_IDS.filter((id) => {
    const a = actionOf(id);
    const paths = a === null ? [] : [a.apply, ...(a.alternate === null ? [] : [a.alternate])];
    return paths.length > 0 && paths.every((p) => [...p.steps, ...p.inverse].every((op) => handOf(op) !== null));
  }),
);

export const PERIMETER_ACTION = "aws.iam.role.perimeter";
export const PERIMETER_WITHHELD = "the verifier cannot independently check this install's egress addresses";
export const OFFERED_ACTS: ReadonlySet<PlanActionId> = new Set([...BUILT_ACTS].filter((id) => id !== PERIMETER_ACTION));

/** An ECS installation has no cluster access role, even when its scan found an EKS principal. */
export function offeredOn(id: PlanActionId, hosting: "ecs" | "eks"): boolean {
  return (
    OFFERED_ACTS.has(id) && (hosting !== "ecs" || (!id.startsWith("k8s.") && id !== "aws.eks.access_entry.suspend"))
  );
}

export interface RoleInventory {
  /** Live evidence for attributing a new consumer. These fields never enter a proposal. */
  readonly profiles?: readonly string[];
  readonly trust?: string;
  /** What uses the role; [] when nothing does. */
  readonly consumers: readonly ConsumerKind[];
  /** The longest time a consumer takes to refresh its credentials, hours (1..36). */
  readonly refresh_h: number;
  /** Distinct addresses outside the estate's egress that used the role in the last 30 days; null when none. */
  readonly outside_use: StepFacts["outside_use"] | null;
}
export interface UserInventory {
  readonly console_signin: boolean;
  readonly keys_used_24h: number;
  readonly workload_consumer: boolean;
}
export interface InstanceInventory {
  readonly asg?: string | null;
  readonly tags?: readonly { readonly key: string; readonly value: string }[];
  readonly cluster_node: boolean;
  readonly node_may_be_reclaimed: boolean;
}
/** The inventory facts the table reads, by role or user unique id and by instance id. */
export interface DefendInventory {
  readonly roles: ReadonlyMap<string, RoleInventory>;
  readonly users: ReadonlyMap<string, UserInventory>;
  readonly instances: ReadonlyMap<string, InstanceInventory>;
}

/** One of the account's block sets, when block sets are on and a web ACL references it. */
export interface BlockSetRef {
  readonly account: string;
  readonly region: string;
  readonly arn: string;
  readonly ipset_id: string;
}

export type BlockSets =
  | { readonly byActor: ReadonlyMap<string, BlockSetRef>; readonly setsSeen: ReadonlySet<string> }
  | { readonly v4: BlockSetRef | null; readonly v6: BlockSetRef | null };
export interface ActorTableContext {
  /** The case's actors by id. */
  readonly actors: ReadonlyMap<ActorId, DefendActor>;
  readonly inventory: DefendInventory;
  /** The acts available to this plan: built, and not switched off by signed settings (a fence when `fence: false`). */
  readonly available: ReadonlySet<PlanActionId>;
  readonly podObserved?: (target: DefendTarget) => boolean;
  readonly block_sets: BlockSets;
  readonly addresses: AddressGuardContext;
}

export interface ActorAct {
  readonly rule: ActRule;
  readonly act: PlanActionId;
  readonly target: DefendTarget;
  readonly actor_ids: readonly ActorId[];
  readonly entry: "lineage" | "linked";
  readonly class: "standard" | "critical";
  /** The inventory raises that hold, in the act row's order; `forced` when the table itself raised it. */
  readonly raises: readonly (ClassRaise | "forced")[];
  readonly tranche: "now" | "held";
  readonly held_by: readonly HoldReason[];
  /** Whether this act attaches the fixed session cutoff policy. */
  readonly fence: boolean;
  readonly facts: StepFacts;
  readonly caveats: readonly PlanCaveat[];
}

export interface ActorTask {
  readonly code: KeeperTaskCode;
  readonly target?: DefendTarget;
  readonly actor_ids: readonly ActorId[];
}

export interface ActorRow {
  readonly actor_id: ActorId;
  readonly acts: readonly ActorAct[];
  readonly tasks: readonly ActorTask[];
  /** Why the actor has no act of its own, or null. */
  readonly context: ContextReason | null;
  /** A lineage address that passed all block-set guards. */
  readonly deny_source: string | null;
  /** Why its address was refused, when it was. */
  readonly address_refused: AddressRefusal | null;
  /** Other actors whose rows this one brings in: a session's source credential. */
  readonly also: readonly ActorId[];
}

const INVENTORY_RAISES: ReadonlySet<ClassRaise> = new Set<ClassRaise>([
  "cluster_node",
  "node_may_be_reclaimed",
  "console_signin",
  "multi_key_24h",
  "workload_consumer",
  "used_outside_estate",
]);

type Subject =
  | { readonly kind: "role"; readonly target: DefendTarget }
  | { readonly kind: "user"; readonly target: DefendTarget }
  | { readonly kind: "instance"; readonly target: DefendTarget }
  | { readonly kind: "other"; readonly target: DefendTarget };

function uniqueId(t: DefendTarget): string {
  return String(t.unique_id);
}

/** The user an access key belongs to, from the key's own target. */
export function userOfKey(key: DefendTarget): DefendTarget {
  return Object.freeze({
    cloud: "aws",
    account: key.account,
    region: "global",
    type: "iam.user",
    arn: key.arn,
    unique_id: key.unique_id,
  }) as DefendTarget;
}

/** Identity Center's roles (`role/aws-reserved/...`) cannot be changed by any customer principal. */
export function isIdentityCenterRole(t: DefendTarget): boolean {
  return t.type === "iam.role" && /:role\/aws-reserved\//.test(String(t.arn));
}

function roleHasConsumers(inv: RoleInventory | undefined): boolean {
  return inv === undefined || inv.consumers.length > 0;
}

/** The inventory raises of one act on one target, from the act row's list. An absent inventory raises each fact. */
export function inventoryRaises(act: PlanActionId, s: Subject, inventory: DefendInventory): ClassRaise[] {
  const row = actionOf(act);
  if (row === null) return [];
  const role = s.kind === "role" ? inventory.roles.get(uniqueId(s.target)) : undefined;
  const user = s.kind === "user" ? inventory.users.get(uniqueId(s.target)) : undefined;
  const inst = s.kind === "instance" ? inventory.instances.get(String(s.target.instance_id)) : undefined;
  const holds = (r: ClassRaise): boolean => {
    switch (r) {
      case "workload_consumer":
        if (s.kind === "role") return roleHasConsumers(role);
        if (s.kind === "user") return user?.workload_consumer ?? true;
        return false;
      case "used_outside_estate":
        return s.kind === "role" && (role === undefined || role.outside_use !== null);
      case "console_signin":
        return s.kind === "user" && (user?.console_signin ?? true);
      case "multi_key_24h":
        return s.kind === "user" && (user === undefined || user.keys_used_24h > 1);
      case "cluster_node":
        return s.kind === "instance" && (inst?.cluster_node ?? true);
      case "node_may_be_reclaimed":
        return s.kind === "instance" && (inst?.node_may_be_reclaimed ?? true);
      default:
        return false;
    }
  };
  return row.class.raises.filter((r) => INVENTORY_RAISES.has(r) && holds(r));
}

/** The inventory raises of one act on a target, the subject read from the target's type: what the plan builder uses
 *  for a step no actor row produced (a secure step). */
export function targetRaises(act: PlanActionId, target: DefendTarget, inventory: DefendInventory): ClassRaise[] {
  const type = target.cloud === "k8s" ? "" : String(target.type);
  const kind: Subject["kind"] =
    type === "iam.role"
      ? "role"
      : type === "iam.user" || type === "iam.access_key"
        ? "user"
        : type === "ec2.instance"
          ? "instance"
          : "other";
  return inventoryRaises(act, { kind, target } as Subject, inventory);
}

/** The actor table's rows for one actor. */
export function actorActs(actor: DefendActor, ctx: ActorTableContext): ActorRow {
  const acts: ActorAct[] = [];
  const tasks: ActorTask[] = [];
  const also: ActorId[] = [];
  const ids: readonly ActorId[] = [actor.actor_id];
  const linked = actor.entry === "linked";
  const created: StepFacts["created"] | undefined =
    actor.facts.created_by !== null && actor.facts.created_at !== null
      ? { at: actor.facts.created_at, by: actor.facts.created_by }
      : undefined;

  const add = (
    rule: ActRule,
    act: PlanActionId,
    s: Subject,
    o: { forced?: boolean; facts?: StepFacts; actor_ids?: readonly ActorId[] } = {},
  ): boolean => {
    if (!ctx.available.has(act)) return false;
    const raises: (ClassRaise | "forced")[] = inventoryRaises(act, s, ctx.inventory);
    if (o.forced === true) raises.push("forced");
    const cls = raises.length > 0 ? "critical" : "standard";
    const held_by: HoldReason[] = [];
    if (cls === "critical") held_by.push("critical");
    if (linked) held_by.push("linked");
    const fence = act === "aws.iam.role.fence" || act === "aws.iam.user.fence";
    const facts: StepFacts = { ...(created === undefined ? {} : { created }), ...(o.facts ?? {}) };
    acts.push(
      Object.freeze({
        rule,
        act,
        target: s.target,
        actor_ids: o.actor_ids ?? ids,
        entry: actor.entry,
        class: cls,
        raises: Object.freeze(raises),
        tranche: held_by.length > 0 ? "held" : "now",
        held_by: Object.freeze(held_by),
        fence,
        facts: Object.freeze(facts),
        caveats: Object.freeze([]),
      }),
    );
    return true;
  };
  const task = (code: KeeperTaskCode, target?: DefendTarget): void => {
    tasks.push(Object.freeze({ code, ...(target === undefined ? {} : { target }), actor_ids: ids }));
  };
  const row = (context: ContextReason | null, deny: string | null = null, refused: AddressRefusal | null = null) =>
    Object.freeze({
      actor_id: actor.actor_id,
      acts: Object.freeze(acts),
      tasks: Object.freeze(tasks),
      context: acts.length === 0 ? (context ?? "act_unavailable") : null,
      deny_source: deny,
      address_refused: refused,
      also: Object.freeze(also),
    });

  /** A role that is not the attacker's own and has consumers: perimeter now, the fence offered held. */
  const roleWithConsumers = (target: DefendTarget, prefix: "role" | "workload_role" | "session"): void => {
    const inv = ctx.inventory.roles.get(uniqueId(target));
    const s: Subject = { kind: "role", target };
    const perimeterFacts: StepFacts =
      inv?.outside_use !== undefined && inv.outside_use !== null ? { outside_use: inv.outside_use } : {};
    if (
      !add(prefix === "session" ? "session_perimeter" : `${prefix}_perimeter`, PERIMETER_ACTION, s, {
        facts: perimeterFacts,
      })
    )
      task("perimeter_unread", target);
    if (prefix === "session") return;
    const consumers =
      inv !== undefined && inv.consumers.length > 0
        ? { consumers: { kinds: inv.consumers, refresh_h: inv.refresh_h } }
        : {};
    if (add(`${prefix}_fence`, "aws.iam.role.fence", s, { facts: consumers })) {
      if (inv !== undefined && inv.consumers.length > 0) task("restart_workloads", target);
    }
  };
  /** A role's own step: quarantine when the attacker created it or the case shows its workload acting; the
   *  perimeter and a held fence when it has consumers; else the fence. */
  const roleStep = (target: DefendTarget, prefix: "role" | "workload_role", quarantine: boolean): void => {
    if (isIdentityCenterRole(target)) {
      task("disable_in_identity_source", target);
      return;
    }
    const s: Subject = { kind: "role", target };
    const inv = ctx.inventory.roles.get(uniqueId(target));
    if (quarantine && add(`${prefix}_quarantine` as ActRule, "aws.iam.role.quarantine", s)) return;
    if (roleHasConsumers(inv)) {
      roleWithConsumers(target, prefix);
      return;
    }
    if (add(`${prefix}_fence`, "aws.iam.role.fence", s)) return;
    // Fences switched off by signed settings: the quarantine of a role nothing uses.
    add(`${prefix}_quarantine` as ActRule, "aws.iam.role.quarantine", s);
  };

  // A linked actor is context unless a keeper added it to the signed body.
  if (linked && !actor.keeper_added) return row("linked_not_added");
  const exact: ExactTarget | null = actor.exact;
  switch (actor.kind) {
    case "asn":
      task("block_network_at_edge");
      return row("no_aws_control");
    case "user_agent":
      return row("no_aws_control");
    default:
      break;
  }
  if (exact === null) return row("no_exact_target");

  switch (exact.kind) {
    case "iam.access_key": {
      // Deactivating a key does not end the sessions it minted (up to 36 h); the fence on its user ends them.
      const user = userOfKey(exact.target);
      add("key_deactivate", "aws.iam.access_key.deactivate", { kind: "user", target: exact.target });
      add("key_user_fence", "aws.iam.user.fence", { kind: "user", target: user });
      return row(null);
    }
    case "iam.user": {
      const inv = ctx.inventory.users.get(uniqueId(exact.target));
      const s: Subject = { kind: "user", target: exact.target };
      // A person's or a pipeline's user is not switched off when cutting its stolen sessions and keys does the job.
      if (actor.facts.created_by !== null || inv?.workload_consumer === false) {
        if (add("user_quarantine", "aws.iam.user.quarantine", s)) return row(null);
      }
      add("user_fence", "aws.iam.user.fence", s);
      for (const k of actor.facts.keys_used) {
        const key = ctx.actors.get(k)?.exact;
        if (
          key?.kind !== "iam.access_key" ||
          key.target.unique_id !== exact.target.unique_id ||
          key.target.arn !== exact.target.arn
        )
          continue;
        add(
          "user_key_deactivate",
          "aws.iam.access_key.deactivate",
          { kind: "user", target: key.target },
          {
            actor_ids: [actor.actor_id, k],
          },
        );
      }
      return row(null);
    }
    case "iam.role": {
      if (isIdentityCenterRole(exact.target)) {
        task("disable_in_identity_source", exact.target);
        return row("identity_center_role");
      }
      const inv = ctx.inventory.roles.get(uniqueId(exact.target));
      // The attacker's own role is quarantined whatever uses it; the shared-role test quarantines a role nothing else
      // called, unless something in the inventory runs as it (then the perimeter and a held fence).
      const quarantine =
        actor.facts.created_by !== null || (actor.facts.shared_role_test_passed && !roleHasConsumers(inv));
      roleStep(exact.target, "role", quarantine);
      return row(null);
    }
    case "sts.session": {
      if (actor.facts.source_credential !== null) also.push(actor.facts.source_credential);
      const issuer = exact.issuer;
      if (issuer.type === "iam.user") {
        add("session_fence", "aws.iam.user.fence", { kind: "user", target: issuer });
        return row(null);
      }
      if (isIdentityCenterRole(issuer)) {
        task("disable_in_identity_source", issuer);
        return row("identity_center_role");
      }
      // AWS cannot end one session alone: the perimeter on its issuer when the role has consumers, else its fence.
      if (roleHasConsumers(ctx.inventory.roles.get(uniqueId(issuer)))) roleWithConsumers(issuer, "session");
      else add("session_fence", "aws.iam.role.fence", { kind: "role", target: issuer });
      return row(null);
    }
    case "ecs.task":
      add("task_isolate", "aws.ecs.task.isolate", { kind: "other", target: exact.target }, { forced: true });
      return row(null);
    case "ec2.instance": {
      add("instance_isolate", "aws.ec2.instance.isolate", { kind: "instance", target: exact.target });
      // A fresh session from a compromised box is as hostile as the old one: its role goes too.
      if (exact.role !== null) roleStep(exact.role, "workload_role", actor.facts.acting_itself);
      return row(null);
    }
    case "k8s.node":
      add("cordon_node", "k8s.node.cordon", { kind: "other", target: exact.target });
      return row(null);
    case "k8s.cronjob":
      add("suspend_cronjob", "k8s.cronjob.suspend", { kind: "other", target: exact.target });
      return row(null);
    case "k8s.pod": {
      if (
        ctx.podObserved?.(exact.target) &&
        add("pod_isolate", "k8s.pod.isolate", { kind: "other", target: exact.target })
      ) {
        if (exact.role !== null) roleStep(exact.role, "workload_role", actor.facts.acting_itself);
        return row(null);
      }
      // Pod isolation not available: the keeper isolates the pod; the node's isolation is offered at critical.
      task("isolate_pod_yourself", exact.target);
      if (exact.node !== null) {
        add(
          "pod_node_isolate",
          "aws.ec2.instance.isolate",
          { kind: "instance", target: exact.node.target },
          {
            forced: true,
          },
        );
      }
      return row("act_unavailable");
    }
    case "ip": {
      const refused = addressGuard(exact.address, ctx.addresses);
      if (refused !== null) return row("address_refused", null, refused);
      const set =
        "byActor" in ctx.block_sets
          ? (ctx.block_sets.byActor.get(actor.actor_id) ?? null)
          : exact.address.endsWith("/128")
            ? ctx.block_sets.v6
            : ctx.block_sets.v4;
      if (set !== null) {
        const target = Object.freeze({
          cloud: "aws",
          account: set.account,
          region: set.region,
          type: "wafv2.ipset",
          arn: set.arn,
          ipset_id: set.ipset_id,
          address: exact.address,
        }) as DefendTarget;
        add("address_block", "aws.wafv2.ipset.block", { kind: "other", target });
      }
      // A linked address is a held block at most.
      return row("no_aws_control", linked ? null : exact.address);
    }
  }
}

/** The rows for every actor of a case input, in the case's actor order. */
export function actorTable(c: CaseForDefend, ctx: Omit<ActorTableContext, "actors">): ActorRow[] {
  const actors = new Map(c.actors.map((a) => [a.actor_id, a]));
  return c.actors.map((a) => actorActs(a, { ...ctx, actors }));
}
