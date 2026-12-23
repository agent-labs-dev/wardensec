// L1 purity (closes S9 step 2).

// The store's read surface (src/intel/store.ts): the only methods an L1 argument may carry.
type StoreRead = "get" | "has" | "size" | "values" | "keys" | "entries";

type Depth = [never, 0, 1, 2, 3, 4, 5, 6];

// True when T carries a capability anywhere within six levels.
export type Impure<T, D extends number = 7> = [D] extends [never]
  ? false
  : 0 extends 1 & T
    ? true
    : T extends PromiseLike<unknown>
      ? true
      : T extends (...args: never[]) => unknown
        ? true
        : T extends string | number | boolean | bigint | symbol | null | undefined
          ? false
          : T extends readonly (infer E)[]
            ? Impure<E, Depth[D]>
            : T extends object
              ? true extends {
                  [K in keyof T]-?: K extends StoreRead | typeof Symbol.iterator
                    ? false
                    : T[K] extends (...args: never[]) => unknown
                      ? true
                      : Impure<T[K], Depth[D]>;
                }[keyof T]
                ? true
                : false
              : false;

type PureFunction<F> = F extends (...args: infer A) => infer R
  ? true extends Impure<A[number]> | Impure<R>
    ? false
    : true
  : true;

// True when every exported function of a module is pure; non-function exports are data.
export type PureModule<M> = false extends {
  [K in keyof M]: M[K] extends (...args: never[]) => unknown ? PureFunction<M[K]> : true;
}[keyof M]
  ? false
  : true;

export type Expect<T extends true> = T;

// The checker against itself.
export type DataIn = Expect<PureModule<{ f: (x: number, s: readonly string[]) => { a: boolean; n: { m: null } } }>>;
export type ReadOnlyStore = Expect<
  PureModule<{ f: (s: { get(k: string): number | undefined; has(k: string): boolean; size: number }) => number }>
>;
// @ts-expect-error a Promise return is a capability
export type AsyncOut = Expect<PureModule<{ f: () => Promise<number> }>>;
// @ts-expect-error a callback parameter is a capability
export type CallbackIn = Expect<PureModule<{ f: (cb: () => void) => void }>>;
// @ts-expect-error a function-valued property is a capability
export type FnProp = Expect<PureModule<{ f: (x: { send: (b: string) => void }) => void }>>;
// @ts-expect-error a class instance with a writing method is a capability
export type WriterIn = Expect<PureModule<{ f: (m: Map<string, number>) => void }>>;
// @ts-expect-error a capability nested in a list is still one
export type NestedOut = Expect<PureModule<{ f: () => { fetchers: readonly (() => void)[] }[] }>>;

// L1 modules (tools/layers.json "L1"). Each has an import and an assertion here.
import type * as Store from "../src/intel/store.js";
export type StoreIsPure = Expect<PureModule<typeof Store>>;

import type * as AgentTools from "../src/agent/tools.js";
export type AgentToolsArePure = Expect<PureModule<typeof AgentTools>>;

import type * as FqTypes from "../src/intel/fq/types.js";
export type FqTypesArePure = Expect<PureModule<typeof FqTypes>>;

import type * as FqValidate from "../src/intel/fq/validate.js";
export type FqValidateIsPure = Expect<PureModule<typeof FqValidate>>;

import type * as FqCost from "../src/intel/fq/cost.js";
export type FqCostIsPure = Expect<PureModule<typeof FqCost>>;

import type * as FqEval from "../src/intel/fq/eval.js";
export type FqEvalIsPure = Expect<PureModule<typeof FqEval>>;

import type * as FqCoverage from "../src/intel/fq/coverage.js";
export type FqCoverageIsPure = Expect<PureModule<typeof FqCoverage>>;

import type * as Claims from "../src/intel/claims.js";
export type ClaimsArePure = Expect<PureModule<typeof Claims>>;

import type * as CheckCommon from "../src/intel/check/common.js";
export type CheckCommonIsPure = Expect<PureModule<typeof CheckCommon>>;

import type * as CheckDid from "../src/intel/check/did.js";
export type CheckDidIsPure = Expect<PureModule<typeof CheckDid>>;

import type * as CheckAttempted from "../src/intel/check/attempted.js";
export type CheckAttemptedIsPure = Expect<PureModule<typeof CheckAttempted>>;

import type * as CheckMinted from "../src/intel/check/minted.js";
export type CheckMintedIsPure = Expect<PureModule<typeof CheckMinted>>;

import type * as CheckSessionOf from "../src/intel/check/session_of.js";
export type CheckSessionOfIsPure = Expect<PureModule<typeof CheckSessionOf>>;

import type * as CheckSameActor from "../src/intel/check/same_actor.js";
export type CheckSameActorIsPure = Expect<PureModule<typeof CheckSameActor>>;

import type * as CheckSameSource from "../src/intel/check/same_source.js";
export type CheckSameSourceIsPure = Expect<PureModule<typeof CheckSameSource>>;

import type * as CheckPrecedes from "../src/intel/check/precedes.js";
export type CheckPrecedesIsPure = Expect<PureModule<typeof CheckPrecedes>>;

import type * as CheckFirstUse from "../src/intel/check/first_use.js";
export type CheckFirstUseIsPure = Expect<PureModule<typeof CheckFirstUse>>;

import type * as CheckFromOutside from "../src/intel/check/from_outside.js";
export type CheckFromOutsideIsPure = Expect<PureModule<typeof CheckFromOutside>>;

import type * as CheckNotDeployer from "../src/intel/check/not_deployer.js";
export type CheckNotDeployerIsPure = Expect<PureModule<typeof CheckNotDeployer>>;

import type * as CheckEscalates from "../src/intel/check/escalates.js";
export type CheckEscalatesIsPure = Expect<PureModule<typeof CheckEscalates>>;

import type * as CheckFollowedByTamper from "../src/intel/check/followed_by_tamper.js";
export type CheckFollowedByTamperIsPure = Expect<PureModule<typeof CheckFollowedByTamper>>;

import type * as CheckCut from "../src/intel/check/cut.js";
export type CheckCutIsPure = Expect<PureModule<typeof CheckCut>>;

import type * as CheckDeniedThenAllowed from "../src/intel/check/denied_then_allowed.js";
export type CheckDeniedThenAllowedIsPure = Expect<PureModule<typeof CheckDeniedThenAllowed>>;

import type * as CheckRevokedThenUsed from "../src/intel/check/revoked_then_used.js";
export type CheckRevokedThenUsedIsPure = Expect<PureModule<typeof CheckRevokedThenUsed>>;

import type * as Patterns from "../src/intel/patterns.js";
export type PatternsArePure = Expect<PureModule<typeof Patterns>>;

import type * as Sentences from "../src/intel/sentences.js";
export type SentencesArePure = Expect<PureModule<typeof Sentences>>;

import type * as Cases from "../src/intel/cases.js";
export type CasesArePure = Expect<PureModule<typeof Cases>>;

import type * as Actor from "../src/intel/actor.js";
export type ActorIsPure = Expect<PureModule<typeof Actor>>;

import type * as Casefile from "../src/intel/casefile.js";
export type CasefileIsPure = Expect<PureModule<typeof Casefile>>;

import type * as Status from "../src/intel/status.js";
export type StatusIsPure = Expect<PureModule<typeof Status>>;

import type * as Severity from "../src/intel/severity.js";
export type SeverityIsPure = Expect<PureModule<typeof Severity>>;

import type * as CoveragePhase from "../src/intel/coverage-phase.js";
export type CoveragePhaseIsPure = Expect<PureModule<typeof CoveragePhase>>;

import type * as Blast from "../src/intel/blast.js";
export type BlastIsPure = Expect<PureModule<typeof Blast>>;

import type * as JewelActions from "../src/intel/jewel-actions.js";
export type JewelActionsIsPure = Expect<PureModule<typeof JewelActions>>;

// HUNT's lead bar, kinds, links and seeds.
import type * as Leads from "../src/intel/leads.js";
export type LeadsIsPure = Expect<PureModule<typeof Leads>>;

// HARDEN's ranking.
import type * as HardenRank from "../src/intel/harden-rank.js";
export type HardenRankIsPure = Expect<PureModule<typeof HardenRank>>;

import type * as CheckSeenActive from "../src/intel/check/seen_active.js";
export type CheckSeenActiveIsPure = Expect<PureModule<typeof CheckSeenActive>>;

import type * as CheckSeenBefore from "../src/intel/check/seen_before.js";
export type CheckSeenBeforeIsPure = Expect<PureModule<typeof CheckSeenBefore>>;

import type * as CheckQuietInterval from "../src/intel/check/quiet_interval.js";
export type CheckQuietIntervalIsPure = Expect<PureModule<typeof CheckQuietInterval>>;

import type * as CheckNotSeen from "../src/intel/check/not_seen.js";
export type CheckNotSeenIsPure = Expect<PureModule<typeof CheckNotSeen>>;

import type * as CheckNoPath from "../src/intel/check/no_path.js";
export type CheckNoPathIsPure = Expect<PureModule<typeof CheckNoPath>>;

import type * as Lineage from "../src/intel/lineage.js";
export type LineageIsPure = Expect<PureModule<typeof Lineage>>;

import type * as CheckWorkloadChild from "../src/intel/check/workload_child.js";
export type CheckWorkloadChildIsPure = Expect<PureModule<typeof CheckWorkloadChild>>;

import type * as CheckFanout from "../src/intel/check/coord/fanout.js";
export type CheckFanoutIsPure = Expect<PureModule<typeof CheckFanout>>;

import type * as CheckReplicates from "../src/intel/check/coord/replicates.js";
export type CheckReplicatesIsPure = Expect<PureModule<typeof CheckReplicates>>;

import type * as CheckPace from "../src/intel/check/coord/pace.js";
export type CheckPaceIsPure = Expect<PureModule<typeof CheckPace>>;

import type * as CheckLockstep from "../src/intel/check/coord/lockstep.js";
export type CheckLockstepIsPure = Expect<PureModule<typeof CheckLockstep>>;

import type * as Swarm from "../src/intel/swarm.js";
export type SwarmIsPure = Expect<PureModule<typeof Swarm>>;

import type * as Planreq from "../src/intel/planreq.js";
export type PlanreqIsPure = Expect<PureModule<typeof Planreq>>;

import type * as Fingerprint from "../src/intel/fingerprint.js";
export type FingerprintIsPure = Expect<PureModule<typeof Fingerprint>>;

import type * as CheckSameTooling from "../src/intel/check/coord/same_tooling.js";
export type CheckSameToolingIsPure = Expect<PureModule<typeof CheckSameTooling>>;

import type * as CheckOverlappingSessions from "../src/intel/check/coord/overlapping_sessions.js";
export type CheckOverlappingSessionsIsPure = Expect<PureModule<typeof CheckOverlappingSessions>>;

import type * as CheckSameOriginAsn from "../src/intel/check/coord/same_origin_asn.js";
export type CheckSameOriginAsnIsPure = Expect<PureModule<typeof CheckSameOriginAsn>>;

import type * as Oddities from "../src/intel/oddities.js";
export type OdditiesIsPure = Expect<PureModule<typeof Oddities>>;

import type * as Playbook from "../src/intel/playbook.js";
export type PlaybookIsPure = Expect<PureModule<typeof Playbook>>;
export const L1_MODULES: readonly string[] = [
  "src/intel/store.ts",
  "src/agent/tools.ts",
  "src/intel/fq/types.ts",
  "src/intel/fq/validate.ts",
  "src/intel/fq/cost.ts",
  "src/intel/fq/eval.ts",
  "src/intel/fq/coverage.ts",
  "src/intel/claims.ts",
  "src/intel/check/common.ts",
  "src/intel/check/did.ts",
  "src/intel/check/attempted.ts",
  "src/intel/check/minted.ts",
  "src/intel/check/session_of.ts",
  "src/intel/check/same_actor.ts",
  "src/intel/check/same_source.ts",
  "src/intel/check/precedes.ts",
  "src/intel/check/first_use.ts",
  "src/intel/check/from_outside.ts",
  "src/intel/check/not_deployer.ts",
  "src/intel/check/escalates.ts",
  "src/intel/check/followed_by_tamper.ts",
  "src/intel/check/denied_then_allowed.ts",
  "src/intel/check/revoked_then_used.ts",
  "src/intel/patterns.ts",
  "src/intel/sentences.ts",
  "src/intel/cases.ts",
  "src/intel/casefile.ts",
  "src/intel/status.ts",
  "src/intel/severity.ts",
  "src/intel/coverage-phase.ts",
  "src/intel/blast.ts",
  "src/intel/jewel-actions.ts",
  "src/intel/leads.ts",
  "src/intel/harden-rank.ts",
  "src/intel/actor.ts",
  "src/intel/check/seen_active.ts",
  "src/intel/check/quiet_interval.ts",
  "src/intel/check/not_seen.ts",
  "src/intel/check/no_path.ts",
  "src/intel/lineage.ts",
  "src/intel/check/workload_child.ts",
  "src/intel/check/coord/fanout.ts",
  "src/intel/check/coord/replicates.ts",
  "src/intel/check/coord/pace.ts",
  "src/intel/check/coord/lockstep.ts",
  "src/intel/swarm.ts",
  "src/intel/planreq.ts",
  "src/intel/fingerprint.ts",
  "src/intel/check/coord/same_tooling.ts",
  "src/intel/check/coord/overlapping_sessions.ts",
  "src/intel/check/coord/same_origin_asn.ts",
  "src/intel/oddities.ts",
  "src/intel/playbook.ts",
];
