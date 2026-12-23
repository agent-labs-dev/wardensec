// The response-plan builder: `buildResponsePlan(input)`, pure. From a case input (src/defend/case-input.ts), the edges
// its events prove, the inventory and the observations of each target, it builds one `ResponsePlan` body: contain every
// actor by the actor table (actor-acts.ts), then secure the paths they used (secure-edges.ts), each step bound,
// dry-run, time-boxed, classed and assigned to a tranche, with the keeper tasks and the fixed words.
//
// - **Order**: (1) the lineage roots and every actor the simulator says can create or assume, origin first;
//   (2) key deactivations and fences of actors seen in the last 15 minutes; (3) the remaining contain steps;
//   (4) isolations; (5) address blocks; (6) secure steps. Within a group: last seen, newest first, then the row's
//   first target id, then the row's own order (a key's deactivation before its user's fence; a perimeter before the
//   fence). Ties end on the actor id, so the plan does not depend on the order the case lists its actors.
// - **Tranches**: a step is held when it is critical, serves only linked actors, cites an event the verifier's
//   own index has not seen and LookupEvents has not confirmed (`evidence_unconfirmed`), would remove the
//   account's last admin-capable principal (`last_admin_path`), or is a secure step on something no actor
//   is; and once `plan_unheld_items` now steps whose target no actor created are taken, every later one is held.
//   The origin comes first, so its step is in the now tranche whenever nothing above holds it.
// - **Never in a plan**: a protected identity (it becomes the keeper task that says so), an act this release does not
//   build or signed settings switched off, a target with no observation (it was not read, so it cannot be bound).
// - Targets come only from exact targets and AWS-written edge fields; no actor `value` and no model text is read.
// The judge recomputes the tranches (`assignTranches`) and the words (`planWords`) and refuses a mismatch.

import { createHash } from "node:crypto";
import { canon } from "../../authority/kernel/canon.js";
import { formatUtcSeconds, parseUtcSeconds } from "../../authority/kernel/clock.js";
import type { ActorId, CaseForDefend, DefendActor, DefendEventRef } from "../../defend/case-input.js";
import { keeperTasks, type TaskAsk } from "../../defend/keeper-tasks.js";
import { actionWords, planWords } from "../../defend/plan-words.js";
import type { AddressGuardContext } from "../actions/ipset.js";
import { actionOf } from "../actions/table.js";
import type { DefendTarget } from "../parse.js";
import {
  type Follow,
  MAX_PLAN_SPAN_S,
  PLAN_CAVEATS,
  PLAN_CTX,
  PLAN_KIND,
  type PlanActionId,
  type PlanBody,
  type PlanCaveat,
  type PlanRefusal,
  planCaps,
  type ResponsePlan,
  type Step,
  type StepFacts,
} from "../plan/records.js";
import {
  type ActorRow,
  type ActorTableContext,
  actorActs,
  type BlockSets,
  BUILT_ACTS,
  type DefendInventory,
  targetRaises,
  userOfKey,
} from "./actor-acts.js";
import type { SignedClassFacts } from "./class.js";
import { subjectIdsOf } from "./evidence.js";
import type { Limits } from "./limits.js";
import { buildPlan, identityOf, type Observed } from "./plan.js";
import { type PlanCapId, planCapHit } from "./plan-caps.js";
import { matchesProtectedPin, type ProtectedSet } from "./protect.js";
import { type SecureEdge, secureEdges } from "./secure-edges.js";

/** What the plan read of one target for one act: the observation that binds it, and its dry run. */
export interface StepObservation {
  readonly observed: Observed;
  readonly dry_run: Step["dry_run"];
  /** The box this act takes on this target, when the target decides it (a role fence: its longest session + 5 min). */
  readonly time_box_s?: number;
}

/** How the verifier's own event index knows a cited event. */
export type EventStanding = "indexed" | "confirmed";

export interface ResponsePlanInput {
  readonly plan_id: string;
  readonly instance_id: string;
  readonly hub_account_id: string;
  readonly verifier_build: string;
  readonly nonce: string;
  readonly drill: boolean;
  /** The instant the plan is built, whole seconds UTC. */
  readonly now: string;
  readonly case: CaseForDefend;
  /** The edges the case's events prove were used. */
  readonly edges: readonly SecureEdge[];
  readonly inventory: DefendInventory;
  /** By `observationKey(act, target)`. */
  readonly observations: ReadonlyMap<string, StepObservation>;
  readonly limits: Limits;
  readonly available: ReadonlySet<PlanActionId>;
  readonly block_sets: BlockSets;
  readonly addresses: AddressGuardContext;
  readonly signed: SignedClassFacts;
  /** A keeper's explicit one-resource case request always requires the held approval. */
  readonly requestedResource?: boolean;
  readonly protected: ProtectedSet;
  /** Each account's admin-capable principals by unique id, from the simulator. Absent account: none known. */
  readonly admins: ReadonlyMap<string, readonly string[]>;
  /** The verifier's event index and LookupEvents confirmations, by event id. */
  readonly events: ReadonlyMap<string, EventStanding>;
  /** Plan only these actors (a part); every actor when absent. */
  readonly only?: ReadonlySet<ActorId>;
  /** Steps an earlier part of this case already holds, by `observationKey`: left out of this plan. */
  readonly exclude?: ReadonlySet<string>;
  /** The plan's follow clause (part 1 of a split case); none when absent. */
  readonly follow?: Follow | null;
}

export interface NotPlannedItem {
  readonly act: PlanActionId | null;
  readonly actor_ids: readonly ActorId[];
  readonly why: "protected" | "not_observed" | "attacker_created" | "no_target" | "no_act_in_release" | PlanRefusal;
}

export type BuildOutcome =
  | { readonly ok: true; readonly plan: ResponsePlan; readonly not_planned: readonly NotPlannedItem[] }
  | {
      readonly ok: false;
      readonly why: "no_steps" | "over_caps";
      readonly cap?: PlanCapId;
      readonly not_planned: readonly NotPlannedItem[];
    };

const ACTIVE_WINDOW_MS = 15 * 60_000;
const MAX_BECAUSE = 32;
const ISOLATIONS: ReadonlySet<string> = new Set([
  "aws.ec2.instance.isolate",
  "aws.ecs.task.isolate",
  "k8s.pod.isolate",
]);
/** Key deactivations and fences, the perimeter fence included, of actors seen in the last 15 minutes. */
const SWIFT: ReadonlySet<string> = new Set([
  "aws.iam.access_key.deactivate",
  "aws.iam.user.fence",
  "aws.iam.role.fence",
  "aws.iam.role.perimeter",
]);
/** The acts that leave a principal unable to administer anything. */
const DISABLES: ReadonlySet<string> = new Set([
  "aws.iam.role.quarantine",
  "aws.iam.user.quarantine",
  "aws.iam.role.fence",
  "aws.iam.user.fence",
]);

/** The key a target's observation is stored under. */
export function observationKey(act: PlanActionId, target: DefendTarget): string {
  return `${act} ${target.cloud === "k8s" ? canon(target) : identityOf(target)}`;
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function accountOf(t: DefendTarget): string {
  return t.cloud === "k8s" ? (String(t.cluster_arn).split(":")[4] ?? "") : String(t.account);
}

interface Candidate {
  readonly stage: "contain" | "secure";
  readonly act: PlanActionId;
  readonly target: DefendTarget;
  actor_ids: ActorId[];
  entry: "lineage" | "linked" | "secure";
  raises: string[];
  readonly facts: StepFacts;
  caveats: Set<PlanCaveat>;
  statement_ids: Set<string>;
  events: Map<string, DefendEventRef>;
  readonly group: number;
  readonly origin: boolean;
  readonly last_seen: number;
  readonly anchor: string;
  readonly index: number;
  readonly actor: string;
}

function protectedTarget(t: DefendTarget, p: ProtectedSet): boolean {
  if (t.cloud === "k8s") return p.k8s_uids.has(String(t.uid));
  if (matchesProtectedPin(t, p.ids)) return true;
  if (t.instance_id !== undefined && p.instances.has(String(t.instance_id))) return true;
  return t.bucket !== undefined && p.buckets.has(String(t.bucket));
}

/** The digest of what decided a step's class (the binding's `class_inputs_sha256`). */
function classDigest(act: PlanActionId, target: DefendTarget, raises: readonly string[], bySettings: boolean): string {
  const decided = { action: act, target: [...subjectIdsOf(target)], raises: [...raises].sort(), bySettings };
  return createHash("sha256").update(canon(decided)).digest("hex");
}

/** The evidence standing of a step: every cited event indexed, or each indexed or confirmed; anything else is not. */
function evidenceOf(events: readonly DefendEventRef[], index: ReadonlyMap<string, EventStanding>): Step["evidence"] {
  if (events.length === 0) return "unconfirmed";
  const s = events.map((e) => index.get(e.event_id));
  if (s.some((x) => x === undefined)) return "unconfirmed";
  return s.every((x) => x === "indexed") ? "indexed" : "confirmed";
}

/** Why a step must be held before the unheld cap is counted. */
export function heldByRule(
  s: Pick<Step, "class" | "entry" | "evidence" | "caveats" | "stage">,
  actorTarget: boolean,
): boolean {
  return (
    s.class === "critical" ||
    s.entry === "linked" ||
    s.evidence === "unconfirmed" ||
    s.caveats.includes("last_admin_path") ||
    // A now step acts on a case actor's own target. Any other target, whatever the stage, waits the second rendering:
    // the verifier cannot check "something an actor created" from a signed fact alone.
    !actorTarget
  );
}

/**
 * The tranche of every step, in plan order: held by rule, else now while the now steps whose target no actor created
 * stay within `plan_unheld_items`. `actorTargets` holds the identities of the case actors' exact targets.
 */
export function assignTranches(
  steps: readonly Pick<Step, "class" | "entry" | "evidence" | "caveats" | "stage" | "target" | "facts">[],
  actorTargets: ReadonlySet<string>,
  unheldCap: number,
): ("now" | "held")[] {
  let unheld = 0;
  return steps.map((s) => {
    const actorTarget = actorTargets.has(actorTargetKey(s.target));
    if (heldByRule(s, actorTarget)) return "held";
    // Past the cap only a step on an actor target that carries an actor's creation fact stays now; the fact is
    // signed, not verified, so it can only widen the cap over targets the case itself names.
    if (actorTarget && s.facts.created !== undefined) return "now";
    if (unheld >= unheldCap) return "held";
    unheld++;
    return "now";
  });
}

/** The key a step target is looked up by in `actorTargetIds`: an address block by its address, else its identity. */
export function actorTargetKey(t: DefendTarget): string {
  return t.cloud === "aws" && t.type === "wafv2.ipset" ? `ip:${String(t.address)}` : identityOf(t);
}

/** The keys (`actorTargetKey`) of every exact target the case's actors carry, and of the targets derived from them. */
export function actorTargetIds(c: CaseForDefend): Set<string> {
  const out = new Set<string>();
  for (const a of c.actors) {
    const e = a.exact;
    if (e === null) continue;
    if (e.kind === "ip") {
      out.add(`ip:${e.address}`);
      continue;
    }
    if (e.kind === "sts.session") out.add(identityOf(e.issuer));
    else out.add(identityOf(e.target));
    // A key's own user: its fence ends the sessions the key minted (the user and key share the user's id).
    if (e.kind === "iam.access_key") out.add(identityOf(userOfKey(e.target)));
    if ((e.kind === "ec2.instance" || e.kind === "k8s.pod") && e.role !== null) out.add(identityOf(e.role));
  }
  return out;
}

export function buildResponsePlan(x: ResponsePlanInput): BuildOutcome {
  const now = parseUtcSeconds(x.now);
  if (now === null) throw new RangeError("a plan is built at a whole-second UTC instant");
  const not_planned: NotPlannedItem[] = [];
  const all = new Map(x.case.actors.map((a) => [a.actor_id, a]));
  const ctx: ActorTableContext = {
    actors: all,
    inventory: x.inventory,
    available: x.available,
    podObserved: (t) => x.observations.has(observationKey("k8s.pod.isolate", t)),
    block_sets: x.block_sets,
    addresses: x.addresses,
  };

  // The actors this plan serves, with the credentials their sessions came from.
  const chosen = x.case.actors.filter((a) => x.only === undefined || x.only.has(a.actor_id));
  const rows = new Map<ActorId, ActorRow>();
  const queue = [...chosen];
  while (queue.length > 0) {
    const a = queue.shift() as DefendActor;
    if (rows.has(a.actor_id)) continue;
    const r = actorActs(a, ctx);
    rows.set(a.actor_id, r);
    for (const id of r.also) {
      const b = all.get(id);
      if (b !== undefined && !rows.has(id)) queue.push(b);
    }
  }

  const tasks: TaskAsk[] = [];
  const cands: Candidate[] = [];
  for (const [id, r] of rows) {
    const a = all.get(id) as DefendActor;
    for (const t of r.tasks) {
      const code = t.target && protectedTarget(t.target, x.protected) ? "protected_identity" : t.code;
      tasks.push({ code, ...(t.target === undefined ? {} : { target: t.target }) });
    }
    const origin = a.entry === "lineage" && a.role_in_case === "origin";
    const root = origin || (a.entry === "lineage" && a.facts.can_create_or_assume);
    const seen = Date.parse(a.last_seen);
    const anchor = r.acts[0] === undefined ? "" : identityOf(r.acts[0].target);
    r.acts.forEach((act, index) => {
      const iso = ISOLATIONS.has(act.act);
      const group = root
        ? 1
        : act.act === "aws.wafv2.ipset.block"
          ? 5
          : iso
            ? 4
            : SWIFT.has(act.act) && now - seen <= ACTIVE_WINDOW_MS
              ? 2
              : 3;
      const because = act.actor_ids.map((i) => all.get(i)?.because).filter((b) => b !== undefined);
      cands.push({
        stage: "contain",
        act: act.act,
        target: act.target,
        actor_ids: [...act.actor_ids],
        entry: act.entry,
        raises: [...act.raises],
        facts: act.facts,
        caveats: new Set(act.caveats),
        statement_ids: new Set(because.flatMap((b) => b.statement_ids)),
        events: new Map(because.flatMap((b) => b.events.map((e) => [e.event_id, e] as const))),
        group,
        origin,
        last_seen: seen,
        anchor,
        index,
        actor: id,
      });
    });
  }

  // Secure: only edges a served lineage actor (or a keeper-added one) used.
  const edges = x.edges.filter((e) => {
    const a = all.get(e.by);
    return rows.has(e.by) && a !== undefined && (a.entry === "lineage" || a.keeper_added);
  });
  const sec = secureEdges(edges, x.available);
  tasks.push(...sec.tasks);
  for (const n of sec.not_planned) not_planned.push({ act: null, actor_ids: [], why: n.why });
  sec.steps.forEach((s, index) => {
    cands.push({
      stage: "secure",
      act: s.act,
      target: s.target,
      actor_ids: [],
      entry: "secure",
      raises: targetRaises(s.act, s.target, x.inventory),
      facts: {},
      caveats: new Set(),
      statement_ids: new Set(s.because.statement_ids),
      events: new Map(s.because.events.map((e) => [e.event_id, e] as const)),
      group: 6,
      origin: false,
      last_seen: 0,
      anchor: identityOf(s.target),
      index,
      actor: "",
    });
  });

  cands.sort(
    (p, q) =>
      p.group - q.group ||
      Number(q.origin) - Number(p.origin) ||
      q.last_seen - p.last_seen ||
      cmp(p.anchor, q.anchor) ||
      p.index - q.index ||
      cmp(p.actor, q.actor),
  );

  // One step per act and target: the first in order serves every actor that asked for it.
  const merged = new Map<string, Candidate>();
  for (const c of cands) {
    const k = observationKey(c.act, c.target);
    const m = merged.get(k);
    if (m === undefined) {
      merged.set(k, c);
      continue;
    }
    if (c.stage === "secure" || m.stage === "secure") {
      for (const s of c.statement_ids) m.statement_ids.add(s);
      for (const [id, e] of c.events) m.events.set(id, e);
      continue;
    }
    m.actor_ids = [...new Set([...m.actor_ids, ...c.actor_ids])].sort();
    if (c.entry === "lineage") m.entry = "lineage";
    m.raises = [...new Set([...m.raises, ...c.raises])];
    for (const v of c.caveats) m.caveats.add(v);
    for (const s of c.statement_ids) m.statement_ids.add(s);
    for (const [id, e] of c.events) m.events.set(id, e);
  }

  // Protected identities are never in a plan; what was not observed cannot be bound.
  const kept: Candidate[] = [];
  for (const c of merged.values()) {
    // Whatever `available` says, a step no hand executes never enters a plan a keeper would sign.
    if (x.exclude?.has(observationKey(c.act, c.target)) === true || !BUILT_ACTS.has(c.act)) continue;
    if (protectedTarget(c.target, x.protected)) {
      tasks.push({ code: "protected_identity", target: c.target });
      not_planned.push({ act: c.act, actor_ids: c.actor_ids, why: "protected" });
      continue;
    }
    if (!x.observations.has(observationKey(c.act, c.target))) {
      not_planned.push({ act: c.act, actor_ids: c.actor_ids, why: "not_observed" });
      continue;
    }
    kept.push(c);
  }

  // A plan that would disable every admin-capable principal of an account holds those steps.
  const lastAdmin = new Set<string>();
  for (const [account, admins] of x.admins) {
    if (admins.length === 0) continue;
    const disabled = kept.filter(
      (c) => DISABLES.has(c.act) && accountOf(c.target) === account && admins.includes(String(c.target.unique_id)),
    );
    const gone = new Set(disabled.map((c) => String(c.target.unique_id)));
    if (admins.every((u) => gone.has(u))) for (const c of disabled) lastAdmin.add(observationKey(c.act, c.target));
  }

  const actorTargets = actorTargetIds(x.case);
  const created = formatUtcSeconds(now);
  const drafts: Omit<Step, "tranche" | "n">[] = [];
  for (const c of kept) {
    const row = actionOf(c.act);
    if (row === null) continue;
    const obs = x.observations.get(observationKey(c.act, c.target)) as StepObservation;
    const raised_by_settings = x.signed.raise_class.includes(c.act);
    const jewel = x.signed.crown_jewel_accounts.includes(accountOf(c.target));
    const raises = [...c.raises, ...(jewel ? ["crown_jewel_account"] : []), ...(x.requestedResource ? ["forced"] : [])];
    const cls = raises.length > 0 || raised_by_settings ? "critical" : "standard";
    const box = Math.min(Math.max(obs.time_box_s ?? row.boxes.default_s, 60), row.boxes.max_s);
    const built = buildPlan({
      install: x.instance_id,
      plan_id: x.plan_id,
      request_sha256: x.case.case_sha256,
      at: created,
      verifier_build: x.verifier_build,
      intent: "apply",
      evidence_check: "plan",
      census: 1,
      second_path: "mail",
      items: [
        {
          action: row,
          target: c.target,
          time_box_s: box,
          observed: obs.observed,
          cls: {
            cls,
            raises: [],
            raised_by_settings,
            class_inputs_sha256: classDigest(c.act, c.target, raises, raised_by_settings),
          },
        },
      ],
      addresses: {
        guards: x.addresses,
        block_sets:
          "byActor" in x.block_sets
            ? x.block_sets.setsSeen.has(String(c.target.arn))
            : x.block_sets.v4 !== null || x.block_sets.v6 !== null,
      },
    });
    if (!built.ok) {
      not_planned.push({ act: c.act, actor_ids: c.actor_ids, why: built.why });
      continue;
    }
    const item = (built.plan.items as readonly Record<string, unknown>[])[0] as {
      binding: Step["binding"];
      effective: Step["effective"];
      info: { caveats: readonly PlanCaveat[] };
    };
    const events = [...c.events.values()].sort((p, q) => cmp(p.event_id, q.event_id)).slice(0, MAX_BECAUSE);
    const statement_ids = [...c.statement_ids].sort().slice(0, MAX_BECAUSE);
    const evidence = evidenceOf(events, x.events);
    const caveats = new Set<PlanCaveat>([...c.caveats, ...item.info.caveats]);
    if (evidence === "unconfirmed") caveats.add("evidence_unconfirmed");
    if (lastAdmin.has(observationKey(c.act, c.target))) caveats.add("last_admin_path");
    drafts.push({
      stage: c.stage,
      entry: c.entry,
      evidence,
      actor_ids: c.actor_ids,
      act: c.act,
      target: c.target,
      facts: c.facts,
      binding: item.binding,
      time_box_s: box,
      class: cls,
      dry_run: obs.dry_run,
      undo: { inverse_rule: item.binding.inverse_rule, preview: actionWords(c.act).undo },
      caveats: PLAN_CAVEATS.filter((v) => caveats.has(v)),
      effective: item.effective,
      because: { statement_ids, events },
    });
  }

  const tranches = assignTranches(drafts, actorTargets, x.limits.plan_unheld_items);
  const steps: Step[] = drafts.map((d, i) => ({ ...d, n: i + 1, tranche: tranches[i] as "now" | "held" }));
  if (steps.length === 0) return { ok: false, why: "no_steps", not_planned };
  const follow = x.follow ?? null;

  const body: PlanBody = {
    v: 1,
    ctx: PLAN_CTX,
    kind: PLAN_KIND,
    plan_id: x.plan_id,
    case_id: x.case.case_id,
    case_sha256: x.case.case_sha256,
    instance_id: x.instance_id,
    hub_account_id: x.hub_account_id,
    created,
    expires_at: formatUtcSeconds(now + MAX_PLAN_SPAN_S * 1000),
    steps,
    follow,
    keeper_tasks: keeperTasks(tasks),
    caps: planCaps(steps, follow),
    class: steps.some((s) => s.tranche === "held") ? "critical" : "standard",
    drill: x.drill,
    nonce: x.nonce,
    verifier_build: x.verifier_build,
  };
  const plan: ResponsePlan = { ...body, preview: planWords(body) };
  const cap = planCapHit(plan, x.limits);
  if (cap !== null) return { ok: false, why: "over_caps", cap, not_planned };
  return { ok: true, plan, not_planned };
}
