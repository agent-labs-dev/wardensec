// Plan parts: a case larger than one plan's caps becomes parts. Each part is its own plan and its own signature, built
// by the one builder (response-plan.ts) over a subset of the case's actors.
//
// - **Who goes first.** Part 1 holds the origin and the most recently active actors: actors are taken origin first,
//   then by last seen, newest first, then by id, and a part closes when the next actor would put it past a cap.
// - **No step twice.** A step a part already holds (one act on one target, however many actors it serves) is left out
//   of every later part, so two signatures never bind the same act on the same target.
// - **Follow coverage.** Part 1's follow clause covers the whole case's origin lineage (its keys, principals and issuer
//   roles, origin first): a single plan carries it too, so what the same attacker makes after the keeper signs is
//   contained without a new signature, and a split case stops growing while the keeper reads part 2. Its window and
//   count are the effective limits; its acts are the follow acts this release can take. A case whose lineage names no
//   source, or a release with no follow act, gets none.
// - **Counted once.** Every part carries the case's id, so the keeper's daily cap counts the parts of one case once
//   (plan-caps.ts `claimKeeperPlan`, up to CASE_PARTS parts).
// - An actor whose own steps alone pass a cap is planned in no part; it is listed so the console can say so.
// "Part k of N" is said by `partWords`; the part number is not in the signed body (see the build log's open item).

import { formatUtcSeconds, parseUtcSeconds } from "../../authority/kernel/clock.js";
import type { ActorId, CaseForDefend, DefendActor } from "../../defend/case-input.js";
import type { DefendTarget } from "../parse.js";
import { FOLLOW_ACTS, type Follow, MAX_FOLLOW_SPAN_S, MAX_FOLLOW_TARGETS, type ResponsePlan } from "../plan/records.js";
import type { Limits } from "./limits.js";
import {
  type BuildOutcome,
  buildResponsePlan,
  type NotPlannedItem,
  observationKey,
  type ResponsePlanInput,
} from "./response-plan.js";

export interface PlanPart {
  readonly part: number;
  readonly parts: number;
  readonly plan: ResponsePlan;
  /** The actors this part was built for. */
  readonly actor_ids: readonly ActorId[];
}

export type PartsInput = Omit<ResponsePlanInput, "plan_id" | "nonce" | "only" | "exclude" | "follow"> & {
  /** The plan id and nonce of part k (1-based). */
  readonly ids: (k: number) => { readonly plan_id: string; readonly nonce: string };
};

export type PartsOutcome =
  | {
      readonly ok: true;
      readonly parts: readonly PlanPart[];
      /** Actors whose own steps alone pass a cap. */
      readonly too_large: readonly ActorId[];
      readonly not_planned: readonly NotPlannedItem[];
    }
  | {
      readonly ok: false;
      readonly why: "no_steps";
      readonly too_large: readonly ActorId[];
      readonly not_planned: readonly NotPlannedItem[];
    };

const FOLLOW_SOURCES_MAX = 60;

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** The order actors are taken into parts: origin first, then last seen (newest first), then id. */
export function partOrder(c: CaseForDefend): DefendActor[] {
  return [...c.actors].sort(
    (a, b) =>
      Number(b.entry === "lineage" && b.role_in_case === "origin") -
        Number(a.entry === "lineage" && a.role_in_case === "origin") ||
      Date.parse(b.last_seen) - Date.parse(a.last_seen) ||
      cmp(a.actor_id, b.actor_id),
  );
}

/** "Part k of N", as the console and the signer show it. */
export function partWords(part: number, parts: number): string {
  return `Part ${part} of ${parts}`;
}

/**
 * The follow clause over the case's origin lineage: every lineage key, principal and issuer role, origin first then by
 * mint depth and last seen, at most sixty of each; null when the lineage names no source.
 */
export function originLineageFollow(
  c: CaseForDefend,
  created: string,
  limits: Limits,
  available: ReadonlySet<string>,
): Follow | null {
  const at = parseUtcSeconds(created);
  if (at === null) throw new RangeError("a follow clause starts at a whole-second UTC instant");
  const lineage = c.actors
    .filter((a) => a.entry === "lineage")
    .sort(
      (a, b) =>
        Number(b.role_in_case === "origin") - Number(a.role_in_case === "origin") ||
        (a.generation ?? 0) - (b.generation ?? 0) ||
        Date.parse(b.last_seen) - Date.parse(a.last_seen) ||
        cmp(a.actor_id, b.actor_id),
    );
  const keys: string[] = [];
  const principals: string[] = [];
  const roles: string[] = [];
  const add = (xs: string[], v: string): void => {
    if (!xs.includes(v) && xs.length < FOLLOW_SOURCES_MAX) xs.push(v);
  };
  const role = (t: DefendTarget | null): void => {
    if (t !== null) add(roles, String(t.arn));
  };
  for (const a of lineage) {
    const e = a.exact;
    if (e === null) continue;
    switch (e.kind) {
      case "iam.access_key":
        add(keys, String(e.target.key_id));
        break;
      case "iam.role":
      case "iam.user":
        add(principals, String(e.target.arn));
        break;
      case "sts.session":
        if (e.issuer.type === "iam.role") role(e.issuer);
        else add(principals, String(e.issuer.arn));
        break;
      case "ec2.instance":
      case "k8s.pod":
        role(e.role);
        break;
      case "ip":
        break;
    }
  }
  if (keys.length + principals.length + roles.length === 0) return null;
  const acts = FOLLOW_ACTS.filter((a) => available.has(a));
  if (acts.length === 0) return null;
  const span = Math.min(limits.plan_follow_window_s, MAX_FOLLOW_SPAN_S);
  return {
    until: formatUtcSeconds(at + span * 1000),
    max_targets: Math.min(limits.plan_follow_targets, MAX_FOLLOW_TARGETS),
    sources: { access_key_ids: keys, principal_arns: principals, issuer_role_arns: roles },
    acts,
  };
}

/** A case's plan, or its parts when one plan cannot hold it. */
export function planParts(x: PartsInput): PartsOutcome {
  const { ids, ...base } = x;
  const served = new Set<string>();
  const groups: ActorId[][] = [];
  const too_large: ActorId[] = [];
  const try_ = (only: readonly ActorId[], k: number, follow: Follow | null = null): BuildOutcome =>
    buildResponsePlan({ ...base, ...ids(k), only: new Set(only), exclude: served, follow });
  const close = (group: ActorId[]): void => {
    const o = try_(group, groups.length + 1);
    if (!o.ok) return;
    for (const s of o.plan.steps) served.add(observationKey(s.act, s.target));
    groups.push(group);
  };

  let current: ActorId[] = [];
  for (const a of partOrder(x.case)) {
    const trial = [...current, a.actor_id];
    const o = try_(trial, groups.length + 1);
    if (o.ok || o.why === "no_steps") {
      current = trial;
      continue;
    }
    if (current.length > 0) close(current);
    current = [];
    const alone = try_([a.actor_id], groups.length + 1);
    if (alone.ok || alone.why === "no_steps") current = [a.actor_id];
    else too_large.push(a.actor_id);
  }
  if (current.length > 0) close(current);

  // The final build of each part, with the follow clause on part 1, a single plan's included. Its count and window
  // are the limits' own (originLineageFollow), so it never puts a part past a cap.
  served.clear();
  const parts: PlanPart[] = [];
  const not_planned: NotPlannedItem[] = [];
  const n = groups.length;
  groups.forEach((group, i) => {
    const follow = i === 0 ? originLineageFollow(x.case, x.now, x.limits, x.available) : null;
    const o = try_(group, i + 1, follow);
    not_planned.push(...o.not_planned);
    if (!o.ok) throw new Error("a closed part no longer builds");
    for (const s of o.plan.steps) served.add(observationKey(s.act, s.target));
    parts.push({ part: i + 1, parts: n, plan: o.plan, actor_ids: group });
  });
  if (parts.length === 0) return { ok: false, why: "no_steps", too_large, not_planned };
  return { ok: true, parts, too_large, not_planned };
}
