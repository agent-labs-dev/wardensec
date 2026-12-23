// Entry point for the shared grading facts layer attached to every RuleCtx.
// `buildGradingFacts` composes the four fact dimensions (ownership, environment, use, reach) over
// a single per-run FactRecorder and exposes `grade()` for rule severity decisions plus `reads()`
// and `grades()` for verification and auditability without changing persisted finding schemas.
import type { DormantByDesign } from "../../policy/allowlists.js";
import type { RuleCtx } from "../types.js";
import { buildEnvironmentFacts, type EnvironmentFacts, type PresenceOpts } from "./environment.js";
import {
  clampSev,
  type GradeDecision,
  type GradeSpec,
  type GradeStep,
  gradeFromFacts,
  lowerOneStep,
  raiseOneStep,
} from "./grade.js";
import {
  ACCOUNT_RE,
  buildOwnershipFacts,
  type Membership,
  type OrgRole,
  type OrgSet,
  type OrgSource,
  type OwnershipFacts,
  type VerifiedMembership,
  type VerifiedOrgRole,
} from "./ownership.js";
import { buildReachFacts, caseJewelReach, type ReachFacts } from "./reach.js";
import {
  type AnyVerifiedFact,
  citationProvenance,
  type FactDimension,
  type FactOriginKind,
  type FactProvenance,
  type FactRead,
  type FactRecorder,
  type GradeTrace,
  isUnknown,
  isVerified,
  isVerifiedFalse,
  isVerifiedTrue,
  type UnknownFact,
  unknown,
  type VerifiedFact,
  type VerifiedValue,
  verified,
  verifiedValue,
} from "./types.js";
import { buildUseFacts, type SecurityGroupUsers, type UseFacts } from "./use.js";

export type {
  AnyVerifiedFact,
  DormantByDesign,
  EnvironmentFacts,
  FactDimension,
  FactOriginKind,
  FactProvenance,
  FactRead,
  FactRecorder,
  GradeDecision,
  GradeSpec,
  GradeStep,
  GradeTrace,
  Membership,
  OrgRole,
  OrgSet,
  OrgSource,
  OwnershipFacts,
  PresenceOpts,
  ReachFacts,
  SecurityGroupUsers,
  UnknownFact,
  UseFacts,
  VerifiedFact,
  VerifiedMembership,
  VerifiedOrgRole,
  VerifiedValue,
};

export {
  ACCOUNT_RE,
  caseJewelReach,
  citationProvenance,
  clampSev,
  isUnknown,
  isVerified,
  isVerifiedFalse,
  isVerifiedTrue,
  lowerOneStep,
  raiseOneStep,
  unknown,
  verified,
  verifiedValue,
};

export interface GradingFacts {
  readonly ownership: OwnershipFacts;
  readonly environment: EnvironmentFacts;
  readonly use: UseFacts;
  readonly reach: ReachFacts;
  grade(spec: GradeSpec): GradeDecision;
  reads(): readonly FactRead[];
  grades(): readonly GradeTrace[];
  matches(ctx: RuleCtx): boolean;
}

type CtxData = Omit<RuleCtx, "facts">;

// Normal scans keep the facts used to grade each finding without accumulating a second trace of the estate.
const DISCARD_TRACE: FactRecorder = {
  record: () => undefined,
  recordGrade: () => undefined,
  reads: () => [],
  grades: () => [],
};

export function buildGradingFacts(ctx: CtxData, recorder: FactRecorder = DISCARD_TRACE): GradingFacts {
  const ownership = buildOwnershipFacts(ctx, recorder);
  const environment = buildEnvironmentFacts(ctx, recorder);
  const use = buildUseFacts(ctx, recorder);
  const reach = buildReachFacts(ctx, ownership, recorder);

  return {
    ownership,
    environment,
    use,
    reach,
    grade(spec) {
      return gradeFromFacts(recorder, spec);
    },
    reads() {
      return recorder.reads();
    },
    grades() {
      return recorder.grades();
    },
    matches(other) {
      return (
        other.coverage === ctx.coverage &&
        other.snapshot === ctx.snapshot &&
        other.events === ctx.events &&
        other.policy === ctx.policy &&
        other.run === ctx.run &&
        other.clock === ctx.clock &&
        other.held === ctx.held &&
        other.aggregates === ctx.aggregates &&
        other.scoped_history === ctx.scoped_history &&
        other.vulns === ctx.vulns &&
        other.embers === ctx.embers
      );
    },
  };
}
