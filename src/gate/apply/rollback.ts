import type { AdoptionView } from "../../authority/kernel/fold.js";
import { releaseCommand } from "../../release/command.js";
import { STORES } from "../../release/text.js";
import { inEffectOrder } from "../adoption-order.js";
import { unread } from "../adoption-proof.js";
import type { GateCode } from "../api.js";
import { type LoadInput, type LoadResult, loadRelease, type ReleaseStore } from "../release-load.js";
import type { GateIssue } from "./params.js";
import { valueSha256 } from "./params.js";

// Rollback floors, freshness and channel.
//
// Floors. Only an effectively adopted release can bind a rollback: a release that ships `rollback-floor` equal to its
// own `seq`, or raises a schema no older release reads, would otherwise hold the recovery lever it is the reason for.
// The release that binds is the newest effective adoption the gate counts, vouches for, and that itself passed these
// rules when it was adopted (`bindingAdoption`): an adoption of a release below the floor of the one it replaced,
// without `below_floor: true`, or across a schema, is void for the gate whatever the ledger says. A rollback target
// must have `seq >= max(binding.rollback_floor, index.minimum)` (ROLLBACK_BELOW_FLOOR, naming the release that raised
// the floor) and, for every store, `target.reads_min <= binding.writes <= target.writes` (ROLLBACK_SCHEMA, with the
// values). An adoption with `below_floor: true` (root, `min(2, K)` keepers, at once with two and a 1-hour solo lock,
// kernel row `release.adopt.below_floor`) passes the adopted floor and nothing else: not the index minimum, which only
// a root `reset` line moves, and not the schema rule. A running release that is only `adoption.active` has its floor
// shown, never enforced, and cannot have raised `writes` (3.9.3 step 6 makes that a widening case, 24 hours with one
// approver), so the schemas that bind are always adopted ones.
//
// Freshness. For a plan that changes the running release (an upgrade or a rollback) the index must not have expired by
// AWS's clock: the Date header of an STS GetCallerIdentity reply, never the gate's local clock. A refresh of the
// running release and a parameter plan ask no freshness, so a withheld index can delay a move but never stop the watch.
// An unreadable AWS clock refuses the move (fail closed) and leaves a refresh alone.
//
// Channel. A `candidate` release is planned only when the keeper parameter `AllowCandidate` is signed `true` (keeper,
// `widens`): its newest effective signed value hash must equal the hash of "true". Anything else, absent included, is
// off.
//
// Pure except `loadForPlan`, which reads the AWS clock and the release bucket. Every detail is built from values the
// gate loaded and verified itself (versions, seqs, schema numbers), never from a request.

/** The facts of a release the gate loaded and verified itself (consent.ts builds them with `releaseFacts`). */
export interface FloorFacts {
  readonly release_sha256: string;
  readonly version: string;
  readonly seq: number;
  readonly rollback_floor: number;
  /** Each store's schema `writes`. */
  readonly schema: Readonly<Record<(typeof STORES)[number], number>>;
  /** Each store's schema `reads_min`. */
  readonly reads_min: Readonly<Record<(typeof STORES)[number], number>>;
}

export const ROLLBACK_CODES = ["ROLLBACK_BELOW_FLOOR", "ROLLBACK_SCHEMA"] as const satisfies readonly GateCode[];

export interface RollbackInput<F extends FloorFacts = FloorFacts> {
  readonly target: F;
  /** The release that binds: the newest effective adoption that passed these rules (`bindingAdoption`). */
  readonly binding: F;
  /** The verified index's `minimum`. */
  readonly index_minimum: number;
  /** The target's own effective adoption says `below_floor: true`. */
  readonly below_floor: boolean;
  /** The running release when it is not the binding one (only `adoption.active`): its floor is shown, not enforced. */
  readonly running?: F | null;
}

export interface RollbackJudgment {
  /** Empty when the move may go on as far as floors and schemas go. */
  readonly issues: readonly GateIssue[];
  /** The adopted floor alone refused it: a `release.adopt` with `below_floor: true` would let it pass. */
  readonly below_floor_fixes: boolean;
  /** Floors that are shown and not enforced. */
  readonly shown: readonly string[];
}

/** Whether moving from `binding` to `target` is allowed by the floors and the schema rule. A move up is not judged. */
export function judgeRollback<F extends FloorFacts>(i: RollbackInput<F>): RollbackJudgment {
  const { target, binding } = i;
  const shown: string[] = [];
  const running = i.running ?? null;
  if (running !== null && running.release_sha256 !== binding.release_sha256 && running.rollback_floor > 0) {
    shown.push(
      `${running.version} sets floor ${running.rollback_floor}; it is not effectively adopted, so it does not bind`,
    );
  }
  if (target.seq >= binding.seq) return Object.freeze({ issues: [], below_floor_fixes: false, shown });

  const issues: GateIssue[] = [];
  let floorOnly = false;
  if (target.seq < i.index_minimum) {
    issues.push({
      code: "ROLLBACK_BELOW_FLOOR",
      detail: `${target.version} is seq ${target.seq}, below the index minimum ${i.index_minimum}; only a root reset line moves it`,
    });
  }
  if (target.seq < binding.rollback_floor && !i.below_floor) {
    floorOnly = issues.length === 0;
    issues.push({
      code: "ROLLBACK_BELOW_FLOOR",
      detail: `${target.version} is seq ${target.seq}, below floor ${binding.rollback_floor} raised by ${binding.version}; approvers may adopt it with below_floor`,
    });
  }
  for (const s of STORES) {
    const written = binding.schema[s];
    if (target.reads_min[s] > written || written > target.schema[s]) {
      floorOnly = false;
      issues.push({
        code: "ROLLBACK_SCHEMA",
        detail: `${s} written by ${binding.version} is schema ${written}; ${target.version} reads ${target.reads_min[s]} to ${target.schema[s]}`,
      });
    }
  }
  return Object.freeze({ issues: Object.freeze(issues), below_floor_fixes: floorOnly, shown: Object.freeze(shown) });
}

/**
 * The upgrade's schema rule: a move up must read every store the release keepers adopted
 * writes, `target.reads_min <= binding.writes` (GATE_UPGRADE_SCHEMA, naming the store). The binding release's `writes`
 * are the running ones: a release that is only `adoption.active` cannot have raised them. A move down or sideways is
 * `judgeRollback`'s.
 */
export function judgeUpgrade<F extends FloorFacts>(target: F, binding: F): readonly GateIssue[] {
  if (target.seq <= binding.seq) return Object.freeze([]);
  const issues: GateIssue[] = [];
  for (const s of STORES) {
    if (target.reads_min[s] > binding.schema[s]) {
      issues.push({
        code: "GATE_UPGRADE_SCHEMA",
        detail: `${s} written by ${binding.version} is schema ${binding.schema[s]}; ${target.version} reads ${target.reads_min[s]} and up. Run \`warden uninstall\`, then run \`${releaseCommand("setup", "go", [], target.version)}\` with the new release.`,
      });
    }
  }
  return Object.freeze(issues);
}

export type BindingResult<F extends FloorFacts> =
  | {
      readonly ok: true;
      /** The adoption that binds, and its release's facts; null when no effective adoption counts. */
      readonly binding: { readonly adoption: AdoptionView; readonly facts: F } | null;
      /** The other release that bound before it, and the approval that took over: one release can be approved again. */
      readonly replaced: { readonly facts: F; readonly by: AdoptionView } | null;
      /** Effective adoptions the gate treats as void, each with why. */
      readonly void: readonly { readonly adoption: AdoptionView; readonly issues: readonly GateIssue[] }[];
    }
  | { readonly ok: false; readonly refusals: readonly GateIssue[]; readonly proof: ReturnType<typeof unread> };

/**
 * The adoption that binds: walk the effective adoptions the gate counts in the order the fold applied them, which is the
 * order it lists them in, so it ends at the release the fold names. Missing verified facts stop the walk. The first
 * binds (genesis adopts its own release); each later one binds only when `judgeRollback` and `judgeUpgrade` pass it
 * against the one that binds before it, with its own `below_floor`. The index minimum is the current index's question,
 * asked of the plan's target, not of history.
 */
export function bindingAdoption<F extends FloorFacts>(
  adoptions: readonly AdoptionView[],
  vouched: (release_sha256: string) => boolean,
  facts: (release_sha256: string) => F | null,
): BindingResult<F> {
  let binding: { adoption: AdoptionView; facts: F } | null = null;
  let replaced: { facts: F; by: AdoptionView } | null = null;
  const voided: { adoption: AdoptionView; issues: readonly GateIssue[] }[] = [];
  for (const a of inEffectOrder(adoptions)) {
    const f = vouched(a.release_sha256) ? facts(a.release_sha256) : null;
    if (f === null) {
      return {
        ok: false,
        proof: unread("release history"),
        refusals: [
          {
            code: "GATE_FOLD_DEGRADED",
            detail: `the install service has not loaded adopted release ${a.release_sha256}`,
          },
        ],
      };
    }
    if (binding !== null) {
      const j = judgeRollback({ target: f, binding: binding.facts, index_minimum: 0, below_floor: a.below_floor });
      // An adoption of a release that cannot read what the binding one wrote is void too.
      const issues = [...j.issues, ...judgeUpgrade(f, binding.facts)];
      if (issues.length > 0) {
        voided.push({ adoption: a, issues });
        continue;
      }
      if (binding.adoption.release_sha256 !== a.release_sha256) replaced = { facts: binding.facts, by: a };
    }
    binding = { adoption: a, facts: f };
  }
  return Object.freeze({ ok: true, binding, replaced, void: Object.freeze(voided) });
}

/** What a plan does to the running release; only a move asks freshness. */
export type PlanChange = "upgrade" | "rollback" | "refresh" | "params";

/** The one AWS read the clock needs: GetCallerIdentity, whose reply Date header is AWS's time. */
export interface AwsClock {
  getCallerIdentity(): Promise<{ readonly date: Date }>;
}

export type ClockResult =
  | { readonly ok: true; readonly now: number | null }
  | { readonly ok: false; readonly code: GateCode; readonly detail: string };

/** The clock loadRelease checks the index's expiry with: AWS's, for a move only; null for a refresh or parameters. */
export async function freshnessClock(change: PlanChange, aws: AwsClock): Promise<ClockResult> {
  if (change === "refresh" || change === "params") return { ok: true, now: null };
  let now: number;
  try {
    now = (await aws.getCallerIdentity()).date.getTime();
  } catch {
    now = Number.NaN;
  }
  if (!Number.isFinite(now)) {
    return {
      ok: false,
      code: "GATE_INDEX_EXPIRED",
      detail: `AWS's clock could not be read: a ${change} needs a fresh index`,
    };
  }
  return { ok: true, now };
}

/** The keeper parameter that lets the gate plan a `candidate` release. */
export const ALLOW_CANDIDATE = "AllowCandidate";
const TRUE_SHA256 = valueSha256("true");

/** `AllowCandidate` is on only when its newest effective signed value hash is the hash of "true". */
export function candidateAllowed(signedSha256: string | null): boolean {
  return signedSha256 === TRUE_SHA256;
}

export interface PlanLoadInput extends Omit<LoadInput, "now" | "allowCandidate"> {
  readonly change: PlanChange;
  /** The newest effective signed value hash of `AllowCandidate`, or null when none is signed. */
  readonly allowCandidateSigned: string | null;
}

/** Loads a plan's target with the freshness and channel this file decides. */
export async function loadForPlan(store: ReleaseStore, aws: AwsClock, i: PlanLoadInput): Promise<LoadResult> {
  const clock = await freshnessClock(i.change, aws);
  if (!clock.ok) return clock;
  const { change: _change, allowCandidateSigned, ...rest } = i;
  return loadRelease(store, { ...rest, now: clock.now, allowCandidate: candidateAllowed(allowCandidateSigned) });
}
