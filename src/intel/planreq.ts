import { compositeHash, isMint } from "../correlate/lineage.js";
import type { ActorId as DefendActorId, DefendRequestItem, ExactTarget, StatementId } from "../defend/case-input.js";
import type { EventRecord } from "../model/event.js";
import { type EvidenceRecord, eidFor } from "../model/evidence.js";
import type { Finding } from "../model/finding.js";
import type { Eid, IsoDateTime, KeyedHash, Sha256Hex, Tid } from "../model/primitives.js";
import { ecsImageTasks, guardDutyWorkload } from "../model/workload-activity.js";
import { actionOf, taskOf } from "../verifier/actions/table.js";
import type { DefendTarget } from "../verifier/parse.js";
import type { PlanActionId } from "../verifier/plan/records.js";
import { type Actor, type ActorId, type ActorKind, actorIdOf } from "./actor.js";
import type { Case, CaseStatement } from "./casefile.js";
import { claimRefs, codeClaimRefs } from "./claims.js";
import type { CodeStatement } from "./status.js";
import type { EvidenceStore } from "./store.js";

// Watch hand-off to Defend: the `CasePlanRequest`, built by pure code from the
// case, its checked statements and the actors' exact targets, before any model call.

export const PLAN_URGENCIES = ["active_attack", "suspected"] as const;
export type PlanUrgency = (typeof PLAN_URGENCIES)[number];

/** Why an actor of the case has no request item. Closed. */
export const NOT_SUGGESTED_REASONS = [
  "linked",
  "network_context",
  "no_exact_target",
  "no_confirmed_statement",
  "key_not_minted_or_active",
  "session_not_active",
  "shared_role",
  "shared_role_unverified",
  "instance_role_not_lineage",
  "pod_by_keeper",
  "protected",
  "same_target",
  "over_cap",
] as const;
export type NotSuggestedReason = (typeof NOT_SUGGESTED_REASONS)[number];

/** At most this many items (the case input's cap, src/defend/case-input.ts MAX_REQUEST_ITEMS). */
export const PLAN_REQUEST_MAX = 200;
/** At most this many statements justify one item (the case input's cap). */
export const BECAUSE_MAX = 32;
/** The shared-role test's window. */
export const SHARED_ROLE_WINDOW_MS = 24 * 3_600_000;

/** One `DefendPlanRequest` item (DEF 3.5.3: action, target, time box), with the lineage actor it is for. */
export interface PlanRequestItem {
  readonly action: PlanActionId;
  readonly target: DefendTarget;
  readonly time_box_s: number;
  readonly actor_id: ActorId;
}

export interface CasePlanRequest {
  readonly case_id: string;
  readonly case_sha256: Sha256Hex;
  readonly built_at: IsoDateTime;
  readonly urgency: PlanUrgency;
  readonly requests: readonly PlanRequestItem[];
  /** Item index to the confirmed statements that justify it (at least one each). */
  readonly because: Readonly<Record<number, readonly StatementId[]>>;
  /** Actors passed as context: linked actors and network actors. B decides whether its table has an act for them. */
  readonly context: readonly { readonly actor_id: ActorId; readonly kind: ActorKind }[];
  readonly not_suggested: readonly { readonly actor_id: ActorId; readonly reason: NotSuggestedReason }[];
}

export interface PlanRequestInput {
  readonly case: Pick<Case, "case_id" | "status" | "actors" | "origin" | "findings">;
  readonly case_sha256: Sha256Hex;
  readonly built_at: IsoDateTime;
  /** The case's statements as checked (only confirmed ones count). */
  readonly statements: readonly CaseStatement[];
  /** The code activity statements: `seen_active` is read from here. */
  readonly code: readonly CodeStatement[];
  /** Each actor's exact target, read server-side from AWS-written fields. Never from a handle or model text. */
  readonly exact: Readonly<Record<string, ExactTarget>>;
  /** ARNs never targeted (Warden's own identities, the protected set). */
  readonly protected_arns: readonly string[];
  /** Current vulnerability findings matched in code to the workload's exact inventory identity. */
  readonly task_arns?: Pick<ReadonlyMap<KeyedHash, string>, "get"> | undefined;
  readonly host_findings?: Readonly<Record<string, Finding>>;
}

const NETWORK_KINDS: ReadonlySet<ActorKind> = new Set(["source_ip", "asn", "user_agent"]);

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function stable(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(stable).join(",")}]`;
  if (typeof v === "object" && v !== null) {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o)
      .filter((k) => o[k] !== undefined)
      .sort(cmp)
      .map((k) => `${JSON.stringify(k)}:${stable(o[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v);
}

/** A statement's stable id: a hash of its claim. The same claim has the same id in every run. */
export function statementIdOf(claim: unknown): StatementId {
  return `s/${compositeHash("statement", stable(claim))}`;
}

interface Named {
  readonly id: StatementId;
  readonly t: string;
  /** The actors the statement names, through its references and the events it cites. */
  readonly actors: ReadonlySet<ActorId>;
  /** For `minted` and `seen_active`: the credential the claim is about. */
  readonly subject: ReadonlySet<ActorId>;
}

/** Resolves a statement reference to the case's actors: a handle by value, an event by its principal and key. */
function resolver(actors: readonly Actor[], store: EvidenceStore) {
  const ids = new Set(actors.map((a) => a.actor_id));
  const byValue = new Map<string, ActorId[]>();
  for (const a of actors) byValue.set(a.value, [...(byValue.get(a.value) ?? []), a.actor_id]);
  const keyActor = (h: string | undefined): ActorId[] =>
    h === undefined
      ? []
      : [actorIdOf("access_key", h as never), actorIdOf("session", h as never)].filter((id) => ids.has(id));
  const eventActors = (e: EventRecord): ActorId[] =>
    [actorIdOf("principal", e.principal.arn_h), ...keyActor(e.principal.access_key_h)].filter((id) => ids.has(id));
  return {
    keyActor,
    eventActors,
    ref(r: string): ActorId[] {
      if (r.startsWith("t/")) {
        const e = store.events.get(r as Tid);
        return e === undefined ? [] : eventActors(e);
      }
      return byValue.get(r) ?? [];
    },
    // A credential reference: a handle by value, an event by the key it was made with, or, for a mint event, the key
    // it returned.
    credential(r: string): ActorId[] {
      if (!r.startsWith("t/")) return (byValue.get(r) ?? []).filter((id) => ids.has(id));
      const e = store.events.get(r as Tid);
      if (e === undefined) return [];
      const minted = e.error_code === undefined && isMint(e) ? keyActor(e.response_ref?.access_key_h) : [];
      return [...keyActor(e.principal.access_key_h), ...minted];
    },
  };
}

function namedStatements(input: PlanRequestInput, store: EvidenceStore): Named[] {
  const r = resolver(input.case.actors, store);
  const out: Named[] = [];
  const add = (claim: { readonly t: string }, refs: readonly string[], cites: readonly string[], subj: string[]) => {
    const actors = new Set<ActorId>();
    for (const x of [...refs, ...cites]) for (const id of r.ref(x)) actors.add(id);
    const subject = new Set<ActorId>(subj.flatMap((x) => r.credential(x)));
    for (const id of subject) actors.add(id);
    out.push({ id: statementIdOf(claim), t: claim.t, actors, subject });
  };
  for (const s of input.statements) {
    if (s.status !== "confirmed") continue;
    add(
      s.claim,
      claimRefs(s.claim),
      s.cites.map((c) => c.ref),
      s.claim.t === "minted" ? [s.claim.child] : [],
    );
  }
  for (const s of input.code) {
    if (s.status !== "confirmed" || s.claim.t !== "seen_active") continue;
    add(
      s.claim,
      codeClaimRefs(s.claim),
      s.cites.map((c) => c.ref),
      [s.claim.subject],
    );
  }
  return out.sort((a, b) => cmp(a.id, b.id));
}

function targetArn(t: DefendTarget): string {
  return typeof t.arn === "string" ? t.arn : "";
}

/** Only the runtime that belongs to the cited task on this image can supply a task actor. */
export function taskActivities(records: readonly EvidenceRecord[]) {
  return records.flatMap((record) => {
    const gd = guardDutyWorkload(record);
    if (gd?.kind !== "ecs") return [];
    return records.flatMap((image) =>
      ecsImageTasks(image).flatMap((task) => {
        const created = Date.parse(task.created_at);
        if (
          !task.eni_h ||
          task.task_h !== gd.id ||
          task.cluster_h !== gd.cluster ||
          !task.runtime_ids_h.includes(gd.runtime) ||
          (Date.parse(gd.created) !== created && Date.parse(gd.created) !== Math.floor(created / 1000) * 1000) ||
          Date.parse(gd.at) < created
        )
          return [];
        const actor_id = actorIdOf("workload", compositeHash(image.source.account, image.source.region, gd.id));
        return [{ image, actor_id, activity: gd, record }];
      }),
    );
  });
}

// A host response can bypass role lineage, so use its finding ID only as a pointer into the sealed case.
// The target must be the very instance the actor and the current finding both cite.
function confirmsHost(
  input: PlanRequestInput,
  store: EvidenceStore,
  actor: Actor,
  target: DefendTarget,
  id: Finding["finding_id"],
): boolean {
  const f = store.findings.get(id);
  if (
    !input.case.findings.includes(id) ||
    f?.rule_id !== "V-047" ||
    f.facts.check !== "EXPLOITATION_HERE" ||
    f.facts.exploited !== "here" ||
    f.facts.before_install === true ||
    f.facts.network_vector !== true ||
    !f.exposure.internet ||
    !["NEW", "CHANGED", "REOPENED", "PERSISTING", "OPEN"].includes(f.state) ||
    f.account !== target.account ||
    f.region === undefined ||
    f.region !== target.region
  )
    return false;
  if (target.type === "ecs.task") {
    const task = taskOf(target);
    if (!task) return false;
    const records = f.evidence.flatMap((cite) => {
      const r = store.evidence.get(cite.ref as Eid);
      return r &&
        r.ahash === cite.ahash_at_eval &&
        r.source.account === f.account &&
        r.source.region === f.region &&
        r.collector_run_id === store.run_id &&
        actor.evidence.includes(r.eid)
        ? [r]
        : [];
    });
    return taskActivities(records).some(
      ({ image, actor_id, activity }) =>
        actor_id === actor.actor_id &&
        actor.value === image.resource.handle &&
        input.task_arns?.get(activity.id) === task.arn,
    );
  }
  if (typeof target.instance_id !== "string") return false;
  const eid = eidFor("ec2.instance", f.account, f.region, target.instance_id);
  const host = store.evidence.get(eid);
  return (
    host?.kind === "ec2.instance" &&
    host.collector_run_id === store.run_id &&
    host.source.account === f.account &&
    host.source.region === f.region &&
    host.resource.handle === actor.value &&
    actor.evidence.includes(eid) &&
    f.evidence.some((cite) => cite.ref === eid && cite.ahash_at_eval === host.ahash)
  );
}

// The shared-role test: the role's distinct callers in the last 24 hours, other than the lineage, number zero.
function sharedRoleTest(
  issuers: ReadonlySet<string>,
  account: string,
  lineage: ReadonlySet<ActorId>,
  store: EvidenceStore,
): boolean | undefined {
  if (issuers.size === 0) return undefined;
  const horizon = Date.parse(store.horizon);
  const from = horizon - SHARED_ROLE_WINDOW_MS;
  const cells = (store.coverage.activity ?? []).filter((c) => c.account === account);
  if (cells.length === 0 || !cells.every((c) => c.read_events && Date.parse(c.read_from) <= from)) return undefined;
  for (const e of store.events.values()) {
    const at = Date.parse(e.time);
    if (at < from || at > horizon || e.principal.session_issuer_h === undefined) continue;
    if (!issuers.has(e.principal.session_issuer_h)) continue;
    const k = e.principal.access_key_h;
    const mine =
      lineage.has(actorIdOf("principal", e.principal.arn_h)) ||
      (k !== undefined && (lineage.has(actorIdOf("session", k)) || lineage.has(actorIdOf("access_key", k))));
    if (!mine) return false;
  }
  return true;
}

interface Draft {
  readonly actor: Actor;
  readonly action: PlanActionId;
  readonly target: DefendTarget;
  readonly because: readonly StatementId[];
}

/**
 * The case's plan request, or null when the case is neither under attack nor suspected (a contained or closed case asks
 * for nothing).
 */
export function buildPlanRequest(input: PlanRequestInput, store: EvidenceStore): CasePlanRequest | null {
  if (input.case.origin === "model-found") return null;
  const status = input.case.status;
  if (status !== "active_attack" && status !== "suspected") return null;
  const actors = [...input.case.actors].sort((a, b) => cmp(a.actor_id, b.actor_id));
  const byId = new Map(actors.map((a) => [a.actor_id, a]));
  const lineage = new Set(actors.filter((a) => a.entry === "lineage").map((a) => a.actor_id));
  const named = namedStatements(input, store);
  const protectedArns = new Set(input.protected_arns);
  const exactOf = (a: Actor): ExactTarget | undefined =>
    Object.hasOwn(input.exact, a.actor_id) ? input.exact[a.actor_id] : undefined;
  const naming = (id: ActorId, pred: (n: Named) => boolean = () => true): StatementId[] =>
    named.filter((n) => n.actors.has(id) && pred(n)).map((n) => n.id);
  const issuersOf = (a: Actor): Set<string> => {
    const out = new Set<string>();
    for (const t of a.evidence) {
      const h = store.events.get(t as Tid)?.principal.session_issuer_h;
      if (h !== undefined) out.add(h);
    }
    return out;
  };
  // The issuers' ARNs of the lineage sessions a confirmed statement names: the roles whose credentials are lineage.
  const lineageRoles = new Set<string>();
  for (const a of actors) {
    const x = exactOf(a);
    if (a.entry === "lineage" && a.kind === "session" && x?.kind === "sts.session" && naming(a.actor_id).length > 0) {
      lineageRoles.add(targetArn(x.issuer));
    }
  }

  const drafts: Draft[] = [];
  const not: { actor_id: ActorId; reason: NotSuggestedReason }[] = [];
  const context: { actor_id: ActorId; kind: ActorKind }[] = [];
  const skip = (a: Actor, reason: NotSuggestedReason): void => {
    not.push({ actor_id: a.actor_id, reason });
  };
  const quarantine = (a: Actor, who: DefendTarget, because: StatementId[]): void => {
    if (protectedArns.has(targetArn(who))) skip(a, "protected");
    else if (who.type === "iam.user")
      drafts.push({ actor: a, action: "aws.iam.user.quarantine", target: who, because });
    else if (who.type !== "iam.role") skip(a, "no_exact_target");
    else {
      const passed = sharedRoleTest(issuersOf(a), String(who.account), lineage, store);
      if (passed === undefined) skip(a, "shared_role_unverified");
      else if (!passed) skip(a, "shared_role");
      else drafts.push({ actor: a, action: "aws.iam.role.quarantine", target: who, because });
    }
  };

  for (const a of actors) {
    if (NETWORK_KINDS.has(a.kind)) {
      context.push({ actor_id: a.actor_id, kind: a.kind });
      continue;
    }
    if (a.entry !== "lineage") {
      context.push({ actor_id: a.actor_id, kind: a.kind });
      skip(a, "linked");
      continue;
    }
    const x = exactOf(a);
    switch (a.kind) {
      case "access_key": {
        if (x?.kind !== "iam.access_key") {
          skip(a, "no_exact_target");
          break;
        }
        const because = naming(
          a.actor_id,
          (n) => (n.t === "minted" || n.t === "seen_active") && n.subject.has(a.actor_id),
        );
        if (because.length === 0) skip(a, "key_not_minted_or_active");
        else if (protectedArns.has(targetArn(x.target))) skip(a, "protected");
        else drafts.push({ actor: a, action: "aws.iam.access_key.deactivate", target: x.target, because });
        break;
      }
      case "principal": {
        if (x?.kind !== "iam.role" && x?.kind !== "iam.user") {
          skip(a, "no_exact_target");
          break;
        }
        const because = naming(a.actor_id);
        if (because.length === 0) skip(a, "no_confirmed_statement");
        else quarantine(a, x.target, because);
        break;
      }
      case "session": {
        if (x?.kind !== "sts.session") {
          skip(a, "no_exact_target");
          break;
        }
        const because = naming(a.actor_id, (n) => n.t === "seen_active" && n.subject.has(a.actor_id));
        if (because.length === 0) skip(a, "session_not_active");
        else quarantine(a, x.issuer, because);
        break;
      }
      case "workload": {
        if (x?.kind === "k8s.pod") {
          skip(a, "pod_by_keeper");
          break;
        }
        if (x?.kind !== "ec2.instance" && x?.kind !== "ecs.task") {
          skip(a, "no_exact_target");
          break;
        }
        const finding = input.host_findings?.[a.actor_id];
        if (finding !== undefined) {
          const task = taskOf(x.target);
          if (
            protectedArns.has(targetArn(x.target)) ||
            (task && protectedArns.has(task.prefix + ":cluster/" + task.cluster))
          )
            skip(a, "protected");
          else if (!confirmsHost(input, store, a, x.target, finding.finding_id)) skip(a, "no_confirmed_statement");
          else {
            const because = [statementIdOf({ t: "host_vulnerability", finding_id: finding.finding_id })];
            drafts.push({
              actor: a,
              action: x.kind === "ecs.task" ? "aws.ecs.task.isolate" : "aws.ec2.instance.isolate",
              target: x.target,
              because,
            });
          }
          break;
        }
        if (x.kind === "ecs.task") {
          skip(a, "no_confirmed_statement");
          break;
        }
        if (x.role === null || !lineageRoles.has(targetArn(x.role))) {
          skip(a, "instance_role_not_lineage");
          break;
        }
        const because = named
          .filter((n) =>
            [...n.actors].some((id) => {
              const s = byId.get(id);
              const sx = s === undefined ? undefined : exactOf(s);
              return (
                s?.entry === "lineage" &&
                s.kind === "session" &&
                sx?.kind === "sts.session" &&
                x.role !== null &&
                targetArn(sx.issuer) === targetArn(x.role)
              );
            }),
          )
          .map((n) => n.id);
        if (protectedArns.has(targetArn(x.target))) skip(a, "protected");
        else drafts.push({ actor: a, action: "aws.ec2.instance.isolate", target: x.target, because });
        break;
      }
      default:
        skip(a, "network_context");
    }
  }

  // One item per target: the first actor (by role in the case, then id) keeps it, with every actor's reasons.
  const ROLE: Readonly<Record<Actor["role_in_case"], number>> = { origin: 0, child: 1, member: 2, infrastructure: 3 };
  drafts.sort(
    (a, b) =>
      ROLE[a.actor.role_in_case] - ROLE[b.actor.role_in_case] ||
      cmp(a.action, b.action) ||
      cmp(a.actor.actor_id, b.actor.actor_id),
  );
  const items: PlanRequestItem[] = [];
  const because: Record<number, StatementId[]> = {};
  const at = new Map<string, number>();
  for (const d of drafts) {
    // The table must have the act and it must fit the target: otherwise the map does not apply.
    const row = actionOf(d.action);
    if (row === null || row.target !== d.target.type) {
      skip(d.actor, "no_exact_target");
      continue;
    }
    const key = `${d.action} ${stable(d.target)}`;
    const seen = at.get(key);
    if (seen !== undefined) {
      because[seen] = [...new Set([...(because[seen] ?? []), ...d.because])].sort(cmp).slice(0, BECAUSE_MAX);
      skip(d.actor, "same_target");
      continue;
    }
    if (items.length >= PLAN_REQUEST_MAX) {
      skip(d.actor, "over_cap");
      continue;
    }
    at.set(key, items.length);
    because[items.length] = [...new Set(d.because)].sort(cmp).slice(0, BECAUSE_MAX);
    items.push({ action: d.action, target: d.target, time_box_s: row.boxes.default_s, actor_id: d.actor.actor_id });
  }
  return {
    case_id: input.case.case_id,
    case_sha256: input.case_sha256,
    built_at: input.built_at,
    urgency: status,
    requests: items,
    because,
    context: context.sort((a, b) => cmp(a.actor_id, b.actor_id)),
    not_suggested: not.sort((a, b) => cmp(a.actor_id, b.actor_id) || cmp(a.reason, b.reason)),
  };
}

/** The request as Defend's case input reads it (`CaseForDefend.request`, src/defend/case-input.ts). */
export function requestForDefend(r: CasePlanRequest): {
  readonly built_at: string;
  readonly urgency: PlanUrgency;
  readonly items: readonly DefendRequestItem[];
} {
  return {
    built_at: r.built_at,
    urgency: r.urgency,
    items: r.requests.map((it, i) => ({
      act: it.action,
      actor_id: it.actor_id as DefendActorId,
      statement_ids: r.because[i] ?? [],
    })),
  };
}
