import { defendOn } from "../../authority/kernel/defend-on.js";
import type { AdoptionView, FoldState } from "../../authority/kernel/fold.js";
import { entitlementsOf } from "../../authority/kernel/licstate.js";
import { TRUST_PATH_FILES } from "../../release/files.js";
import { STORES } from "../../release/text.js";
import type { VerifiedRelease } from "../../release/verify.js";
import type { AdoptionProof } from "../adoption-proof.js";
import { DEFEND_LICENSE_WORDS } from "../api.js";
import type { GateIssue, GateStack } from "./params.js";
import { templateFile } from "./params.js";
import { bindingAdoption, countable, judgeRollback, judgeUpgrade } from "./rollback.js";

// Consent. Which signed records a plan needs before it may execute.
// Pure: the caller hands in the gate's own fold lanes, the releases it loaded and verified, and the delta its own
// derivation produced; nothing here takes a delta from a request, the console or the target's word.
//
// After genesis, in this order:
//   1. the target is the newest effectively adopted release: no adoption needed;
//   2. it was effectively adopted at an earlier position and the rollback rules pass (rollback.ts: the
//      binding adoption's floor, the index minimum, the schema rule): no adoption needed, except that a Defend stack
//      still waits for an effective `rollback: true` adoption of it. Below the binding floor it needs a new effective
//      adoption with `below_floor: true` (ROLLBACK_BELOW_FLOOR blocks until then); below the index minimum or across a
//      schema it is refused, since no keeper record mends either;
//   3. otherwise `needs: adoption.effective` (GATE_NEEDS_ADOPTION until it is) when the derived delta widens or removes
//      detection, the release's manifests disagree with the derivation (or there is no derivation yet: fail closed), a
//      TRUST_PATH_FILES file differs from the adopted release's (always), a parameter is new (GATE_PARAM_NEW), or
//      a store's schema `writes` rises above the adopted release's (a one-way door, shown on the warrant);
//   4. otherwise `needs: adoption.active`. In that lane only a stack plan whose template equals the adopted release's,
//      or the Kubernetes plan that moves only the scanner Job, executes; any other plan waits for effective adoption,
//      so live stacks always match an adopted release.
// "Adopted" means the BINDING adoption (rollback.ts `bindingAdoption`): the newest effective one that itself passed the
// rollback rules against the one before it. An adoption counts only when the fold holds it in a lane AND the gate's own verifyRelease (built-in roots) passes for
// its release AND the release is in a verified index (`vouched`); a keeper-signed adoption of bytes the vendor did not
// sign is void (GATE_ADOPTION_UNSIGNED). Distribution's form counts, genesis's at position 0, and the authority form
// once effective (after its widening-row wait: 24 hours with one approver, 1 hour with two), judged on the gate's own facts with `below_floor` false.
//
// A move up whose target cannot read a store the adopted release writes is refused (GATE_UPGRADE_SCHEMA).
//
// Before genesis there are no keepers: every plan is executable on the installer's authority. Defend is the exception
// at every stage: a plan for its stack needs an effective `defend.enable` (GATE_NEEDS_DEFEND), so with Defend off no
// principal, the installer included, can create its write path (step 7).

/** The facts of a release the gate loaded and verified itself. */
export interface ReleaseFacts {
  readonly release_sha256: string;
  readonly version: string;
  readonly seq: number;
  readonly rollback_floor: number;
  /** Every `file` line, by name, to its SHA-256. */
  readonly files: ReadonlyMap<string, string>;
  /** Each store's schema `writes`. */
  readonly schema: Readonly<Record<(typeof STORES)[number], number>>;
  /** Each store's schema `reads_min`. */
  readonly reads_min: Readonly<Record<(typeof STORES)[number], number>>;
}

export function releaseFacts(r: VerifiedRelease): ReleaseFacts {
  const t = r.text;
  return Object.freeze({
    release_sha256: r.release_sha256,
    version: t.release,
    seq: t.seq,
    rollback_floor: t.rollback_floor,
    files: new Map(t.files.map((f) => [f.name, f.sha256])),
    schema: Object.freeze(Object.fromEntries(STORES.map((s) => [s, t.schema[s].writes]))) as ReleaseFacts["schema"],
    reads_min: Object.freeze(
      Object.fromEntries(STORES.map((s) => [s, t.schema[s].reads_min])),
    ) as ReleaseFacts["reads_min"],
  });
}

/** What the plan changes: one stack, or the Kubernetes objects (where only a scanner move may run in the active lane). */
export type ConsentPlan =
  | { readonly kind: "stack"; readonly stack: GateStack }
  | { readonly kind: "kube"; readonly scanner_only: boolean };

/** The gate's own derivation: whether the delta widens, and whether the release's manifests agree. */
export interface DerivedDelta {
  readonly widens: boolean;
  readonly declared_agrees: boolean;
}

export interface ConsentInput {
  readonly mode: "pre_genesis" | "signed";
  readonly plan: ConsentPlan;
  readonly target: ReleaseFacts;
  /** The binding adoption's release, as the gate loaded it; null before genesis. */
  readonly adopted: ReleaseFacts | null;
  /**
   * The releases the install's workloads run now, as status.ts `runningRelease` names them from the pods' image IDs
   * (one, two during a rollout; the verified ones it matched when unverified). What they wrote is what the target must
   * read: an upgrade is judged against each, not only against the binding adoption.
   */
  readonly running: readonly ReleaseFacts[];
  /** Every release the gate loaded and verified, by hash: the binding walk judges each effective adoption by them. */
  readonly facts: (release_sha256: string) => ReleaseFacts | null;
  /** The gate's own fold's adoption lanes, in ledger order (`install_records.adoptions`). */
  readonly adoptions: readonly AdoptionView[];
  /** The gate's own verifyRelease passes for this release AND it is in a verified index. */
  readonly vouched: (release_sha256: string) => boolean;
  /** The verified index's `minimum`. */
  readonly index_minimum: number;
  /** Null when the gate has not derived the delta: fail closed, as widening. */
  readonly derived: DerivedDelta | null;
  /** GATE_PARAM_NEW parameters (params.ts). */
  readonly param_new: readonly string[];
  /** An effective `defend.enable` exists (`defendEnabled`). */
  readonly defend_enabled: boolean;
  /** The gate's own fold holds a Defend licence now (`defendLicensed`); only the refusal's words depend on it. */
  readonly defend_licensed: boolean;
}

export type ConsentNeed = "adoption.active" | "adoption.effective" | "defend.enable";

export type ConsentResult =
  | {
      readonly ok: true;
      /** Which rule decided: the newest adopted release, a rollback, a lane, or pre-genesis. */
      readonly lane: "pre_genesis" | "adopted" | "rollback" | "active" | "effective";
      readonly needs: readonly ConsentNeed[];
      readonly executable: boolean;
      /** Why the plan needs effective adoption, in the gate's own words. */
      readonly reasons: readonly string[];
      /** Sentences for the warrant (the one-way schema door). */
      readonly warrant: readonly string[];
      /** Why it is not executable yet. */
      readonly blockers: readonly GateIssue[];
    }
  | { readonly ok: false; readonly refusals: readonly GateIssue[]; readonly proof?: AdoptionProof };

/** Stacks that are Defend's write path (step 7). */
// the hub account's member-defend stack and the per-cluster defend-cluster stacks are Defend's write path too.
const DEFEND_STACKS: ReadonlySet<GateStack> = new Set<GateStack>(["defend", "memberDefend", "defendCluster"]);

/** The newest effective adoption the gate counts and vouches for, or null. */
export function newestAdopted(
  adoptions: readonly AdoptionView[],
  vouched: (release_sha256: string) => boolean,
): AdoptionView | null {
  let out: AdoptionView | null = null;
  for (const a of adoptions) if (a.lane === "effective" && countable(a) && vouched(a.release_sha256)) out = a;
  return out;
}

/**
 * Whether Defend is on in the gate's own fold: the one predicate the Defend verifier's judge and the console use
 * (src/authority/kernel/defend-on.ts), so the gate never plans the Defend write path while the judge treats Defend as
 * off. Genesis's Defend choice with its A17 readback recorded, or an applied `defend.enable`, the newest applied
 * on/off record deciding.
 */
export function defendEnabled(state: Pick<FoldState, "defend">): boolean {
  return defendOn(state);
}

/**
 * Whether the gate's own fold holds a Defend licence now. It never turns Defend on: the kernel admits a
 * `defend.enable`, or a genesis Defend choice, only under a Defend licence, so `defendEnabled` already carries it. It
 * names what is missing, and a licence that lapses later never blocks a Defend stack Defend is on for.
 */
export function defendLicensed(state: Pick<FoldState, "license">): boolean {
  return entitlementsOf(state.license).defend;
}

function defendBlock(i: ConsentInput): GateIssue | null {
  if (i.plan.kind !== "stack" || !DEFEND_STACKS.has(i.plan.stack) || i.defend_enabled) return null;
  if (!i.defend_licensed) return { code: "GATE_NEEDS_DEFEND_LICENSE", detail: DEFEND_LICENSE_WORDS };
  return { code: "GATE_NEEDS_DEFEND", detail: "a Defend stack needs an effective defend.enable record" };
}

/** Why the target needs effective adoption against the adopted release; empty when it does not. */
function wideningReasons(i: ConsentInput, adopted: ReleaseFacts): { reasons: string[]; warrant: string[] } {
  const reasons: string[] = [];
  const warrant: string[] = [];
  if (i.derived === null) reasons.push("the install service has not derived the delta");
  else {
    if (i.derived.widens) reasons.push("the derived delta widens or removes detection");
    if (!i.derived.declared_agrees)
      reasons.push("the release's manifests disagree with the install service's derivation");
  }
  for (const f of TRUST_PATH_FILES) {
    if (i.target.files.get(f) !== adopted.files.get(f)) reasons.push(`trust path changed: ${f}`);
  }
  if (i.param_new.length > 0) reasons.push(`a parameter is new: ${[...i.param_new].join(", ")}`);
  for (const s of STORES) {
    const n = i.target.schema[s];
    if (n > adopted.schema[s]) {
      reasons.push(`schema ${s} writes rises to ${n}`);
      warrant.push(`this release writes ${s} schema ${n}; ${adopted.version} and older cannot read it`);
    }
  }
  return { reasons, warrant };
}

export function decideConsent(i: ConsentInput): ConsentResult {
  const defend = defendBlock(i);
  const done = (
    lane: Extract<ConsentResult, { ok: true }>["lane"],
    needs: ConsentNeed[],
    blockers: GateIssue[],
    reasons: string[] = [],
    warrant: string[] = [],
  ): ConsentResult => {
    const allNeeds = defend === null ? needs : [...needs, "defend.enable" as const];
    const allBlockers = defend === null ? blockers : [...blockers, defend];
    return Object.freeze({
      ok: true,
      lane,
      needs: Object.freeze(allNeeds),
      executable: allBlockers.length === 0,
      reasons: Object.freeze(reasons),
      warrant: Object.freeze(warrant),
      blockers: Object.freeze(allBlockers),
    });
  };

  if (i.mode === "pre_genesis") return done("pre_genesis", [], []);

  const walk = bindingAdoption(i.adoptions, i.vouched, i.facts);
  if (!walk.ok) return walk;
  const newest = walk.binding?.adoption ?? null;
  if (newest === null || i.adopted === null) {
    return {
      ok: false,
      refusals: [{ code: "GATE_FOLD_DEGRADED", detail: "no effective adoption the install service can verify" }],
    };
  }
  if (newest.release_sha256 !== i.adopted.release_sha256) {
    return {
      ok: false,
      refusals: [
        {
          code: "GATE_FOLD_DEGRADED",
          detail: `the binding effective adoption is ${newest.release_sha256}, the install service loaded ${i.adopted.release_sha256}`,
        },
      ],
    };
  }
  const adopted = i.adopted;
  const target = i.target;
  // A move up from what runs must read what it wrote, whatever the keepers adopted since (3.17 step 6): adoption to
  // adoption passes step by step while the stores still hold the running release's schema.
  for (const r of i.running) {
    const fromRunning = judgeUpgrade(target, r);
    if (fromRunning.length > 0) return { ok: false, refusals: fromRunning };
  }
  if (target.release_sha256 === adopted.release_sha256) return done("adopted", [], []);

  const ofTarget = i.adoptions.filter((a) => a.release_sha256 === target.release_sha256 && countable(a));
  const unsigned = ofTarget.length > 0 && !i.vouched(target.release_sha256);
  const counted = unsigned ? [] : ofTarget;
  // The rollback rules. An earlier adoption of the target never carries past the binding floor: only a new
  // `below_floor` adoption does, and that one becomes the binding adoption itself (lane "adopted" above).
  const judged = judgeRollback({ target, binding: adopted, index_minimum: i.index_minimum, below_floor: false });
  if (judged.issues.length > 0 && !judged.below_floor_fixes) return { ok: false, refusals: judged.issues };
  // A move up that cannot read what the adopted release wrote is refused: no keeper record mends it.
  const upward = judgeUpgrade(target, adopted);
  if (upward.length > 0) return { ok: false, refusals: upward };
  const aboveFloor = judged.issues.length === 0;
  const effective = counted.filter((a) => a.lane === "effective");
  const blockers: GateIssue[] = [];
  if (unsigned) {
    blockers.push({
      code: "GATE_ADOPTION_UNSIGNED",
      detail: `the adoption of ${target.release_sha256} names bytes the install service's roots and index do not verify`,
    });
  }

  // A rollback to code keepers already accepted.
  if (effective.length > 0 && aboveFloor) {
    const isDefend = i.plan.kind === "stack" && DEFEND_STACKS.has(i.plan.stack);
    if (!isDefend || effective.some((a) => a.rollback)) return done("rollback", [], blockers);
    blockers.push({
      code: "GATE_NEEDS_ADOPTION",
      detail: `a Defend rollback to ${target.release_sha256} waits for an effective rollback adoption`,
    });
    return done("effective", ["adoption.effective"], blockers, ["a Defend rollback"]);
  }

  const { reasons, warrant } = wideningReasons(i, adopted);
  if (!aboveFloor) {
    reasons.push("the release is below the adopted floor: it needs a release.adopt with below_floor");
    blockers.push(...judged.issues);
  }
  // In the active lane only an unchanged stack template, or the scanner's move, may run.
  const lanePlanOk =
    i.plan.kind === "kube"
      ? i.plan.scanner_only
      : target.files.get(templateFile(i.plan.stack)) === adopted.files.get(templateFile(i.plan.stack));
  if (!lanePlanOk && reasons.length === 0) reasons.push("this plan does not run in the active live-event reader");

  if (reasons.length > 0) {
    if (effective.length === 0 || !aboveFloor) {
      blockers.push({
        code: "GATE_NEEDS_ADOPTION",
        detail: `${target.release_sha256} needs an effective release.adopt${aboveFloor ? "" : " with below_floor"}`,
      });
    }
    return done("effective", ["adoption.effective"], blockers, reasons, warrant);
  }
  if (counted.length === 0) {
    blockers.push({ code: "GATE_NEEDS_ADOPTION", detail: `${target.release_sha256} needs an active release.adopt` });
  }
  return done("active", ["adoption.active"], blockers);
}
