// Attacker churn at apply. Immediately before a step's write the verifier re-validates it with two rules the attacker
// cannot steer:
//
//   - **Protection is decided only from signed sets**: break-glass, the customer's protected roles, Warden's own
//     ids and the deploy-assumer snapshot genesis carried (re-snapshotted by any later signed `defend.settings`). A
//     live reading never protects: a policy that names the deploy role's ARN, or a name or tag like Warden's, is
//     reported here and the step runs (`protectedNowOf`, `deploy_assumer_unsigned`, `name_looks_ours`).
//   - **Class is decided from facts as of the case's T0.** A later change raises a step's class only when the
//     verifier's event index or CloudTrail shows a principal outside the case made it (`class_rose`). A change
//     a case actor or its lineage made after T0, or one nobody can attribute yet, is **attacker churn**: the step runs,
//     the keeper's page says "This changed after the attack began; it was done as you signed", and
//     PLAN_ATTACKER_CHURN (high) records what changed.
//
// An identity a case actor created after T0 is offspring: contained even when its name looks like Warden's
// (protect.ts `offspring`). A case actor that deletes and recreates its own identity under the same name is followed as
// offspring, not `target_changed` (`identity_recreated`): only a recreation someone outside the case made refuses.
//
// Everything this file returns is a closed code, a number, an AWS-written event reference or a fixed sentence.

import { canon } from "../../authority/kernel/canon.js";
import { parseStrict } from "../../authority/kernel/strictjson.js";
import type { CaseForDefend } from "../../defend/case-input.js";
import { CHURN_WHAT_WORDS } from "../../defend/plan-words.js";
import { own } from "../../rules/clauses/event-fields.js";
import { CLUSTER_TAG, PROVISIONER_TAG_KEYS } from "../hands/asg.js";
import { type AuthenticEvent, successfulMutation } from "../intake/authentic.js";
import type { DefendInventory } from "../judge/actor-acts.js";
import { buildProtectedSet, judgeProtection, type ProtectedSources, protectingSource } from "../judge/protect.js";
import {
  type DefendTarget,
  PLAN_CHURN_WHAT,
  type PlanChurnWhat,
  type PlanClassRoseWhy,
  type PlanProtectedWhy,
} from "../parse.js";
import type { Step } from "./records.js";

/** The self code the verifier raises for attacker churn. */
export const PLAN_ATTACKER_CHURN = "PLAN_ATTACKER_CHURN";

/** The case's T0 and every principal of its actors and their lineage, by the ids AWS writes. */
export interface CaseLineage {
  readonly t0_ms: number;
  /** IAM unique ids (AROA, AIDA), access key ids, identity ARNs and instance ids of the case's actors. */
  readonly principals: ReadonlySet<string>;
}

/** An event AWS wrote, as the verifier's event index refers to it. */
export interface ChurnEventRef {
  readonly account: string;
  readonly region: string;
  readonly event_id: string;
}

/** Who made a change, from the event's own identity block (the index's or CloudTrail's copy of it). */
export interface ChangeActor {
  /** `userIdentity.principalId`: a unique id, or `AROA…:session` for a role session. */
  readonly principal_id?: string;
  readonly access_key_id?: string;
  readonly arn?: string;
}

/** A change observed after signing, with AWS's time for it and the event that made it, when one is known. */
export interface ObservedChange<W extends string> {
  readonly what: W;
  readonly at_ms: number;
  readonly event: ChurnEventRef | null;
}

/** How one change stands against the case. */
export type ChangeBy = "before_t0" | "outside" | "case_actor" | "unattributed";

/** One piece of attacker churn, as PLAN_ATTACKER_CHURN records it. */
export interface ChurnChange {
  readonly what: PlanChurnWhat;
  /** `outside` only for a live reading that would have protected the target: it never does, whoever made it. */
  readonly by: "case_actor" | "unattributed" | "outside";
  readonly at_ms: number;
  readonly event: ChurnEventRef | null;
}

const ACCESS_KEY = /^(AKIA|ASIA)[A-Z0-9]{12,124}$/;
const EVENT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function idsOf(t: DefendTarget | null | undefined): string[] {
  if (t === null || t === undefined) return [];
  const out: string[] = [];
  for (const k of ["unique_id", "key_id", "arn", "instance_id"] as const) {
    const v = (t as Record<string, unknown>)[k];
    if (typeof v === "string" && v.length > 0) out.push(v);
  }
  return out;
}

/** The lineage of a case: its first event's time and every id its actors' exact targets carry. */
export function lineageOf(c: Pick<CaseForDefend, "actors">): CaseLineage {
  const principals = new Set<string>();
  let t0 = Number.POSITIVE_INFINITY;
  for (const a of c.actors) {
    const seen = Date.parse(a.first_seen);
    if (Number.isFinite(seen) && seen < t0) t0 = seen;
    const x = a.exact;
    if (x === null) continue;
    if (x.kind === "sts.session") for (const id of idsOf(x.issuer)) principals.add(id);
    else if ("target" in x) for (const id of idsOf(x.target as DefendTarget)) principals.add(id);
  }
  return Object.freeze({ t0_ms: t0, principals });
}

/** Whether a change's maker is a case actor or its lineage, by any id AWS wrote for it. */
export function inLineage(who: ChangeActor, l: CaseLineage): boolean {
  const pid = who.principal_id?.split(":")[0];
  if (pid !== undefined && pid.length > 0 && l.principals.has(pid)) return true;
  if (who.access_key_id !== undefined && ACCESS_KEY.test(who.access_key_id) && l.principals.has(who.access_key_id)) {
    return true;
  }
  return who.arn !== undefined && l.principals.has(who.arn);
}

/**
 * How a change stands: a case actor's (whenever it was made), a fact that already held at T0, one an outside principal
 * made after T0, or one nobody can attribute yet.
 */
export function changeBy(at_ms: number, who: ChangeActor | null, l: CaseLineage): ChangeBy {
  if (who !== null && inLineage(who, l)) return "case_actor";
  if (at_ms < l.t0_ms) return "before_t0";
  if (who === null) return "unattributed";
  return "outside";
}

/** A class change and how it stands. */
export interface JudgedClassChange extends ObservedChange<PlanClassRoseWhy> {
  readonly by: ChangeBy;
}

/**
 * The class at apply: the first change that held at T0 or that an outside principal made raises it; every change a
 * case actor made, or nobody can attribute yet, is churn and raises nothing.
 */
export function classAtApply(changes: readonly JudgedClassChange[]): {
  readonly rose: PlanClassRoseWhy | null;
  readonly churn: readonly ChurnChange[];
} {
  const rising = changes.find((c) => c.by === "before_t0" || c.by === "outside");
  const churn = changes
    .filter((c) => c.by === "case_actor" || c.by === "unattributed")
    .map((c) =>
      Object.freeze({ what: c.what, by: c.by as "case_actor" | "unattributed", at_ms: c.at_ms, event: c.event }),
    );
  return Object.freeze({ rose: rising?.what ?? null, churn: Object.freeze(churn) });
}

/**
 * Protection at apply, from signed sets only: the source that protects the target now and did not when the plan was
 * signed, as `protected_now`'s reason; null when none does (a target protected at signing was never planned).
 */
export function protectedNowOf(
  t: DefendTarget,
  atSigning: ProtectedSources,
  now: ProtectedSources,
): PlanProtectedWhy | null {
  const was = protectingSource(t, atSigning, {});
  const is = protectingSource(t, now, {});
  return is !== null && was === null ? (`protected_${is}` as PlanProtectedWhy) : null;
}

/** Whether a case actor created the step's target after T0, by the plan's own signed facts: offspring. */
export function isOffspring(step: Step, l: CaseLineage): boolean {
  const at = step.facts.created?.at;
  if (at === undefined) return false;
  const ms = Date.parse(at);
  return Number.isFinite(ms) && ms >= l.t0_ms;
}

/** The churn codes for a step's outcome record: sorted, each once (parse.ts `plan_step_outcome.churn`). */
export function churnCodes(changes: readonly ChurnChange[]): PlanChurnWhat[] {
  return [...new Set(changes.map((c) => c.what))].filter((w) => PLAN_CHURN_WHAT.includes(w)).sort();
}

/** What the reads behind the apply-time check come from. Each may throw; a throw is never read as an answer. */
export interface ChurnSources {
  /** The lineage of the case the plan answers (the case its `case_sha256` names). */
  lineage(plan_hash: string): Promise<CaseLineage>;
  /** The signed protected sources in effect when the plan was signed: signed records and Warden's own ids only. */
  signedAtSigning(plan_hash: string): Promise<ProtectedSources>;
  /** The same sources as signed now. */
  signedNow(): Promise<ProtectedSources>;
  /** Facts that would make the step critical now and did not decide its class as signed, each with when it changed. */
  classChanges(plan_hash: string, step: Step): Promise<readonly ObservedChange<PlanClassRoseWhy>[]>;
  /** Live readings that would protect the target and that no signed set holds (judge/protected.ts). */
  unsignedProtection(plan_hash: string, step: Step): Promise<readonly ObservedChange<"deploy_assumer_unsigned">[]>;
  /** The creation of the live identity under the step's name when it is not the signed one. */
  recreation(plan_hash: string, step: Step, identity: string): Promise<{ at_ms: number; event: ChurnEventRef | null }>;
  /** The target's tag and label keys read live, for the squat check. */
  markerKeys(plan_hash: string, step: Step): Promise<readonly string[]>;
  /** Who made the change, from the verifier's event index or CloudTrail; null when not attributable yet. */
  attribute(event: ChurnEventRef): Promise<ChangeActor | null>;
}

async function who(src: ChurnSources, e: ChurnEventRef | null): Promise<ChangeActor | null> {
  if (e === null || !EVENT_ID.test(e.event_id)) return null;
  return await src.attribute(e);
}

async function judged(src: ChurnSources, plan_hash: string, step: Step): Promise<readonly JudgedClassChange[]> {
  const l = await src.lineage(plan_hash);
  const out: JudgedClassChange[] = [];
  for (const c of await src.classChanges(plan_hash, step)) {
    out.push({ ...c, by: changeBy(c.at_ms, await who(src, c.event), l) });
  }
  return out;
}

/** Who recreated a live identity under the step's name, when, and the event that did. */
export interface Recreation {
  readonly by: "case_actor" | "unattributed" | "outside";
  readonly at_ms: number;
  readonly event: ChurnEventRef | null;
}

/** The apply-time ports precheck.ts asks, built from the sources above. */
export interface ChurnPorts {
  protectedNow(plan_hash: string, step: Step): Promise<PlanProtectedWhy | null>;
  classRose(plan_hash: string, step: Step): Promise<PlanClassRoseWhy | null>;
  recreatedBy(plan_hash: string, step: Step, identity: string): Promise<Recreation>;
  churn(plan_hash: string, step: Step): Promise<readonly ChurnChange[]>;
}

export function churnPorts(src: ChurnSources): ChurnPorts {
  return {
    async protectedNow(plan_hash, step) {
      return protectedNowOf(step.target, await src.signedAtSigning(plan_hash), await src.signedNow());
    },
    async classRose(plan_hash, step) {
      return classAtApply(await judged(src, plan_hash, step)).rose;
    },
    async recreatedBy(plan_hash, step, identity) {
      const l = await src.lineage(plan_hash);
      const r = await src.recreation(plan_hash, step, identity);
      const by = changeBy(Math.max(r.at_ms, l.t0_ms), await who(src, r.event), l);
      return Object.freeze({ by: by === "case_actor" || by === "unattributed" ? by : "outside", ...r });
    },
    async churn(plan_hash, step) {
      const l = await src.lineage(plan_hash);
      const out: ChurnChange[] = [...classAtApply(await judged(src, plan_hash, step)).churn];
      for (const p of await src.unsignedProtection(plan_hash, step)) {
        const by = changeBy(Math.max(p.at_ms, l.t0_ms), await who(src, p.event), l);
        out.push({
          what: p.what,
          by: by === "case_actor" || by === "unattributed" ? by : "outside",
          at_ms: p.at_ms,
          event: p.event,
        });
      }
      if (isOffspring(step, l)) {
        const now = buildProtectedSet(await src.signedNow());
        const facts = { marker_keys: await src.markerKeys(plan_hash, step) };
        // What the squat check would say of it were it not offspring: a name or tag like ours.
        if (judgeProtection(step.target, now, facts) === "squatted_name") {
          const at = Date.parse(step.facts.created?.at ?? "");
          out.push({ what: "name_looks_ours", by: "case_actor", at_ms: at, event: null });
        }
      }
      return Object.freeze(out);
    },
  };
}

const BY_WORDS: Readonly<Record<ChurnChange["by"], string>> = Object.freeze({
  case_actor: "by an actor in the case",
  unattributed: "by someone not yet known",
  outside: "by someone outside the case",
});

const iso = (ms: number): string =>
  Number.isFinite(ms) ? new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z") : "an unknown time";

/** PLAN_ATTACKER_CHURN's page: fixed words, the step, and each change with who made it, when and its event id. */
export function churnPage(plan_hash: string, step: Pick<Step, "n">, changes: readonly ChurnChange[]): string {
  const lines = [
    `${PLAN_ATTACKER_CHURN} (high): plan ${plan_hash.slice(0, 12)} step ${step.n} changed after the attack began. It was done as you signed.`,
  ];
  for (const c of changes) {
    const event = c.event !== null && EVENT_ID.test(c.event.event_id) ? ` (event ${c.event.event_id})` : "";
    lines.push(`- ${CHURN_WHAT_WORDS[c.what]}, ${BY_WORDS[c.by]}, at ${iso(c.at_ms)}${event}.`);
  }
  return lines.join("\n");
}

/** Attribution is a relaxation. Require the exact live fact and a single matching successful mutation. */
export async function causeOf(
  target: DefendTarget,
  what: PlanClassRoseWhy,
  inventory: DefendInventory,
  read: (name: string) => Promise<readonly AuthenticEvent[] | null>,
): Promise<AuthenticEvent | null> {
  const name = String(target.arn).split("/").at(-1);
  const one = async (eventName: string, match: (req: AuthenticEvent["detail"]) => boolean) => {
    const events = await read(eventName);
    const matches = events?.filter((e) => {
      const req = e.detail.requestParameters;
      return (
        e.account === target.account &&
        (target.region === "global" || target.region === e.region) &&
        e.event_name === eventName &&
        successfulMutation(e) &&
        req &&
        typeof req === "object" &&
        !Array.isArray(req) &&
        match(req as AuthenticEvent["detail"])
      );
    });
    return matches?.length === 1 ? (matches[0] ?? null) : null;
  };
  if (target.type === "iam.role" && what === "workload_consumer") {
    const role = inventory.roles.get(String(target.unique_id));
    if (role?.consumers.length !== 1) return null;
    if (role.consumers[0] === "instance_profile") {
      const profile = role.profiles?.[0];
      if (!profile || role.profiles?.length !== 1 || !role.trust || /"(Federated|Service)"\s*:/.test(role.trust))
        return null;
      return await one("AddRoleToInstanceProfile", (r) => r.roleName === name && r.instanceProfileName === profile);
    }
    const live = parseStrict(role.trust ?? "");
    if (!live.ok) return null;
    return await one("UpdateAssumeRolePolicy", (r) => {
      if (r.roleName !== name || typeof r.policyDocument !== "string") return false;
      const change = parseStrict(r.policyDocument);
      return change.ok && canon(change.value) === canon(live.value);
    });
  }
  if (target.type === "iam.user" && what === "console_signin")
    return await one("CreateLoginProfile", (r) => r.userName === name);
  if (target.type !== "ec2.instance" || (what !== "cluster_node" && what !== "node_may_be_reclaimed")) return null;
  const instance = inventory.instances.get(String(target.instance_id));
  if (!instance?.tags) return null;
  const cluster = what === "cluster_node";
  const tags = instance.tags.filter((t) => (cluster ? CLUSTER_TAG.test(t.key) : PROVISIONER_TAG_KEYS.includes(t.key)));
  if (!cluster && instance.asg) {
    if (tags.length) return null;
    return await one(
      "AttachInstances",
      (r) =>
        r.autoScalingGroupName === instance.asg &&
        Array.isArray(r.instanceIds) &&
        r.instanceIds.includes(target.instance_id),
    );
  }
  const tag = tags[0];
  if (!tag || tags.length !== 1) return null;
  return await one("CreateTags", (r) => {
    const ids = own(r.resourcesSet, "items"),
      changes = own(r.tagSet, "items");
    return (
      Array.isArray(ids) &&
      ids.some((x) => own(x, "resourceId") === target.instance_id) &&
      Array.isArray(changes) &&
      changes.some((x) => own(x, "key") === tag.key && own(x, "value") === tag.value)
    );
  });
}
