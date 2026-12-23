import { createHash } from "node:crypto";
import type { ClosingCode } from "../applier/closure.js";
import { capacityWords, MAX_APPROVAL_INTENTS } from "../authority/deployment-limits.js";
import { canon } from "../authority/kernel/canon.js";
import { isSha256 } from "../authority/kernel/kinds/read.js";
import { safeRequestId } from "../awslite/http.js";
import { lambdaCredentialSource, lambdaRegion } from "../awslite/lambda.js";
import { lambdaClient } from "../awslite/svc/lambda.js";
import type { DeploymentIntent } from "../install/deployment-intent.js";
import type { GateCode } from "./codes.js";

export const finalDeploymentFailures = {
  APPLIER_APPROVAL_CAPACITY: { code: "GATE_REQUEST_INVALID" },
  APPLIER_CHANGE_SET_FAILED: { code: "GATE_CHANGE_SET_FAILED" },
  APPLIER_CHANGE_SET_REFUSED: { code: "GATE_CHANGE_UNDECLARED" },
  APPLIER_PAGER_ROUTE_REQUIRED: {
    code: "GATE_PAGER_RECIPIENT_REQUIRED",
    recipient: "GATE_PAGER_RECIPIENT_REQUIRED",
    detail: "No confirmed Pager route would remain.",
  },
  APPLIER_STATE_CHANGED: {
    code: "GATE_PLAN_STALE",
    recipient: "GATE_PARAM_TRANSITION",
    detail: "The approved alert slots moved.",
  },
  APPLIER_SETTING_SCOPE_MISMATCH: {
    code: "GATE_PLAN_STALE",
    recipient: "GATE_PARAM_TRANSITION",
    detail: "The approved alert slots moved.",
  },
} as const satisfies Record<ClosingCode, { code: GateCode; recipient?: GateCode; detail?: string }>;

function deploymentFailureIssue(
  evidence: VerifiedNegative | "legacy",
  target: string,
  recipient: boolean,
  status: string,
  detail?: string,
) {
  if (evidence === "legacy")
    return {
      code: "GATE_PLAN_STALE" as const,
      detail: "This approval cannot be continued. Nothing was sent under it. Sign a fresh plan.",
    };
  if (
    evidence.code === "APPLIER_CHANGE_SET_FAILED" &&
    evidence.intent !== evidence.closureIntent &&
    status === "not-applied"
  ) {
    return {
      code: "GATE_PLAN_STALE" as const,
      detail:
        "This operation was not applied. An earlier operation closed the approval. Prepare and sign a new deployment review.",
    };
  }
  const map = finalDeploymentFailures[evidence.code];
  if (recipient && "recipient" in map) return { code: map.recipient, detail: map.detail };
  const words =
    status === "rolled-back"
      ? `${target} rolled back. Prepare and sign a new deployment review.`
      : status === "failed"
        ? `${target} did not complete. Read the operation failure, then prepare and sign a new deployment review.`
        : `${target} was not applied. Prepare and sign a new deployment review.`;
  return { code: map.code, detail: detail ? `${detail} ${words}` : words };
}
export const legacyDeploymentRefusal = deploymentFailureIssue("legacy", "", false, "pending");

export function mappedDeploymentRefusal(
  witness: VerifiedNegative,
  target: string,
  recipient: boolean,
  detail?: string,
) {
  return { ...deploymentFailureIssue(witness, target, recipient, witness.status, detail), decidedBy: witness };
}

function closingCode(value: unknown): value is ClosingCode {
  return typeof value === "string" && Object.hasOwn(finalDeploymentFailures, value);
}

const intentProof: unique symbol = Symbol("verified intent");
const negativeProof: unique symbol = Symbol("verified nonapplication");
export type VerifiedNegative = {
  readonly [negativeProof]: true;
  readonly status: string;
  readonly closureIntent: string;
  readonly code: import("../applier/closure.js").ClosingCode;
  readonly approval: string;
  readonly intent: string;
};
const approvalProof: unique symbol = Symbol("verified approval");
type VerifiedIntent = {
  readonly [intentProof]: true;
  readonly approval: string;
  readonly intent: string;
  readonly result: "applied" | "already-current";
};

export type VerifiedOutcome = {
  readonly [approvalProof]: true;
  readonly approval: string;
  readonly intents: readonly string[];
};

// A brand property distinguishes the types for callers. Only the identity of an issued object counts at runtime.
// Copying properties from a genuine outcome does not preserve that identity, and serialization discards the witness.
const issuedIntents = new WeakSet<VerifiedIntent>();
const issuedNegatives = new WeakSet<VerifiedNegative>();
const issuedApprovals = new WeakSet<VerifiedOutcome>();

async function invokeEvidence(deadlineMs: number, payload: Record<string, unknown>) {
  return await lambdaClient({
    region: lambdaRegion(process.env),
    credentials: lambdaCredentialSource(process.env),
    deadlineMs,
  }).invoke("wardensec-applier", null, payload);
}
export async function expiredActivationOutcome(
  deadlineMs: number,
  approval: string,
  intents: readonly DeploymentIntent[],
  digest: string,
) {
  if (!Number.isSafeInteger(deadlineMs) || deadlineMs <= 0 || !isSha256(approval)) return null;
  if (!isSha256(digest) || !intents.length || intents.length > 256) return null;
  try {
    const reply = JSON.parse(
      await invokeEvidence(deadlineMs, { op: "verify-unsent", approval_sha256: approval, intents: intents.map(canon) }),
    );
    if (reply?.approval_sha256 !== approval || reply.intent_sha256 !== digest) return null;
    if (reply.outcome === "never-submitted") return "unsent" as const;
    return reply.outcome === "expired-partial" ? ("partial" as const) : null;
  } catch {
    return null;
  }
}
/** The fixed applier outcome route reads its protected journal and the exact CloudFormation operation. */
async function readDeploymentIntentEvidence(
  deadlineMs: number,
  approval: string,
  intent: DeploymentIntent,
  verifyStart = false,
) {
  const intentText = canon(intent);
  const intentSha = createHash("sha256").update(intentText).digest("hex");
  const inconclusive = { status: "pending", evidence: null } as const;
  if (!isSha256(approval)) return inconclusive;
  if (!Number.isSafeInteger(deadlineMs) || deadlineMs <= 0) return inconclusive;
  const raw = await invokeEvidence(deadlineMs, {
    op: "outcome",
    approval_sha256: approval,
    intent: intentText,
    ...(verifyStart ? { verify_start: true } : {}),
  }).catch(() => null);
  if (raw === null) return inconclusive;
  let result: {
    outcome?: unknown;
    approval_sha256?: unknown;
    intent_sha256?: unknown;
    closed?: unknown;
    closureCode?: unknown;
    closureIntent?: unknown;
    closureReason?: unknown;
    proof?: {
      closure?: { approval?: unknown; refusing?: unknown; code?: unknown; reason?: unknown };
      count?: unknown;
      errorCode?: unknown;
      requestId?: unknown;
      operation?: unknown;
      v?: unknown;
      refusing?: unknown;
      state?: unknown;
      time?: unknown;
      approval?: unknown;
      intent?: unknown;
      reason?: unknown;
      resource?: unknown;
      token?: unknown;
    };
  } | null;
  try {
    result = JSON.parse(raw) as typeof result;
  } catch {
    return inconclusive;
  }
  if (result?.approval_sha256 !== approval || result.intent_sha256 !== intentSha) return inconclusive;
  const closure = result.proof?.closure;
  const closed = closure?.approval === approval && isSha256(closure.refusing) && closingCode(closure.code);
  switch (result.outcome) {
    case "applied":
    case "already-current": {
      const evidence: VerifiedIntent = Object.freeze({
        [intentProof]: true as const,
        approval,
        intent: intentSha,
        result: result.outcome,
      });
      issuedIntents.add(evidence);
      return { status: result.outcome, evidence, closed };
    }
    case "never-submitted":
      return verifyStart ? { status: "never-submitted" as const, evidence: null } : inconclusive;
    case "resume":
      return { status: "pending" as const, evidence: null, submissionOpen: true, claimed: true };
    case "capacity-refused": {
      const p = result.proof;
      if (
        !p ||
        p.reason !== "APPLIER_APPROVAL_CAPACITY" ||
        p.approval !== approval ||
        p.intent !== intentSha ||
        typeof p.count !== "number" ||
        !Number.isSafeInteger(p.count) ||
        p.count <= MAX_APPROVAL_INTENTS
      )
        return inconclusive;
      const negative: VerifiedNegative = Object.freeze({
        [negativeProof]: true as const,
        approval,
        intent: intentSha,
        closureIntent: intentSha,
        status: "not-applied",
        code: "APPLIER_APPROVAL_CAPACITY",
      });
      issuedNegatives.add(negative);
      return {
        status: "not-applied" as const,
        evidence: null,
        negative,
        refusalCode: negative.code,
        refusalReason: capacityWords(p.count),
      };
    }
    case "legacy-refused":
      return { status: "pending" as const, evidence: null, legacy: true };
    case "unobserved":
      return { status: "pending" as const, evidence: null, submissionOpen: true };
    case "refused":
    case "rolled-back":
    case "failed":
    case "not-applied": {
      const p = result.proof;
      if (!p || !closed || !closingCode(closure?.code) || !isSha256(closure?.refusing)) return inconclusive;
      if (result.outcome === "refused") {
        const token =
          intent.target.kind === "stack"
            ? "wardensec-" +
              createHash("sha256")
                .update(canon([approval, intentSha]))
                .digest("hex")
                .slice(0, 16)
            : "wd-applier-" +
              createHash("sha256")
                .update(intentSha + "/" + approval)
                .digest("hex")
                .slice(0, 40);
        const closureProof =
          p.v === 3 &&
          closed &&
          p.reason === closure?.code &&
          p.state === "unsent" &&
          p.refusing === closure?.refusing &&
          isSha256(p.refusing) &&
          Number.isSafeInteger(p.time);
        if (
          (!closureProof && (p.v !== 2 || p.token !== token)) ||
          p.approval !== approval ||
          p.intent !== intentSha ||
          ![
            "APPLIER_APPROVAL_CAPACITY",
            "APPLIER_PAGER_ROUTE_REQUIRED",
            "APPLIER_CHANGE_SET_REFUSED",
            "APPLIER_CHANGE_SET_FAILED",
            "APPLIER_STATE_CHANGED",
            "APPLIER_SETTING_SCOPE_MISMATCH",
          ].some((reason) => p.reason === reason)
        )
          return inconclusive;
      } else if (
        typeof p.resource !== "string" ||
        typeof p.token !== "string" ||
        (intent.target.kind === "stack"
          ? !p.resource.startsWith(
              `arn:aws:cloudformation:${intent.region}:${intent.account}:stack/${intent.target.name}/`,
            ) || !/^wardensec-[a-f0-9]{16}$/.test(p.token)
          : p.resource !== intent.target.stackset_id || !/^wd-applier-[a-f0-9]{40}$/.test(p.token))
      )
        return inconclusive;
      if (
        p.state === "not-accepted" &&
        (result.outcome !== "not-applied" ||
          !closed ||
          closure?.code !== "APPLIER_CHANGE_SET_FAILED" ||
          p.approval !== approval ||
          p.intent !== intentSha ||
          typeof p.requestId !== "string" ||
          !safeRequestId(p.requestId) ||
          (p.errorCode !== "AccessDenied" && p.errorCode !== "AccessDeniedException") ||
          p.operation !== (intent.target.kind === "stack" ? "ExecuteChangeSet" : "UpdateStackInstances"))
      )
        return inconclusive;
      const negative: VerifiedNegative = Object.freeze({
        [negativeProof]: true as const,
        approval,
        intent: intentSha,
        code: closure?.code,
        closureIntent: closure?.refusing,
        status: result.outcome === "refused" ? "not-applied" : result.outcome,
      });
      issuedNegatives.add(negative);
      return {
        status: result.outcome === "refused" ? ("not-applied" as const) : result.outcome,
        evidence: null,
        negative,
        refusalCode: closure?.code,
        refusalReason:
          typeof closure?.reason === "string" && closure?.reason.length <= 128 ? closure?.reason : undefined,
      };
    }
    default:
      return inconclusive;
  }
}

/** A partial set, evidence for another approval, and a replay of a different intent prove nothing. */
function completeDeploymentEvidence(
  approval: string,
  expected: readonly string[],
  outcomes: readonly VerifiedIntent[],
): VerifiedOutcome | null {
  const needed = new Set(expected);
  if (expected.length === 0 || needed.size !== expected.length || !expected.every(isSha256)) return null;
  for (const outcome of outcomes) {
    if (!issuedIntents.has(outcome) || outcome.approval !== approval || !needed.delete(outcome.intent)) return null;
  }
  if (needed.size !== 0) return null;
  const verified: VerifiedOutcome = Object.freeze({
    [approvalProof]: true as const,
    approval,
    intents: Object.freeze([...expected]),
  });
  issuedApprovals.add(verified);
  return verified;
}

export async function readVerifiedDeployment(
  deadlineMs: number,
  approval: string,
  intent: DeploymentIntent,
  verifyStart = false,
) {
  const read = await readDeploymentIntentEvidence(deadlineMs, approval, intent, verifyStart);
  if ("negative" in read && read.negative)
    return {
      status: read.status,
      negative: read.negative,

      refusalReason: read.refusalReason,
      evidence: null,
      submissionOpen: false as const,
    };
  return {
    status: read.status,
    ...("closed" in read && read.closed ? { closed: true as const } : {}),
    ...("legacy" in read && read.legacy ? { legacy: true as const } : {}),
    ...("claimed" in read && read.claimed ? { claimed: true as const } : {}),
    ...("submissionOpen" in read && read.submissionOpen ? { submissionOpen: true as const } : {}),
    evidence:
      read.evidence === null ? null : completeDeploymentEvidence(approval, [read.evidence.intent], [read.evidence]),
  };
}

export async function readVerifiedApproval(
  deadlineMs: number,
  approval: string,
  expected: readonly string[],
  intents: readonly DeploymentIntent[],
): Promise<VerifiedOutcome | null> {
  if (expected.length === 0 || expected.length !== intents.length) return null;
  const outcomes: VerifiedIntent[] = [];
  for (const intent of intents) {
    const { evidence } = await readDeploymentIntentEvidence(deadlineMs, approval, intent);
    if (evidence === null) return null;
    outcomes.push(evidence);
  }
  return completeDeploymentEvidence(approval, expected, outcomes);
}

export function verifiesApproval(outcome: VerifiedOutcome | null, approval: string): outcome is VerifiedOutcome {
  return outcome !== null && issuedApprovals.has(outcome) && outcome.approval === approval;
}

export function verifiesTerminalFailure(proof: VerifiedNegative | null | undefined, approval: string) {
  return (
    !!proof &&
    issuedNegatives.has(proof) &&
    proof.approval === approval &&
    proof.intent === proof.closureIntent &&
    proof.code === "APPLIER_CHANGE_SET_FAILED"
  );
}

export function verifiesRefusal(
  proof: VerifiedNegative | null | undefined,
  approval: string,
  code: GateCode | undefined,
  intent?: string,
): proof is VerifiedNegative {
  if (
    !proof ||
    !issuedNegatives.has(proof) ||
    proof.approval !== approval ||
    (intent !== undefined && intent !== proof.intent)
  )
    return false;
  if (code === "GATE_CHANGE_SET_FAILED") return verifiesTerminalFailure(proof, approval);
  return [false, true].some((recipient) => deploymentFailureIssue(proof, "", recipient, proof.status).code === code);
}

/** Only the verified operation that closed this approval can offer a fresh deployment review. */
export function verifiesStateChange(
  observation: { readonly status: string; readonly negative?: VerifiedNegative | undefined },
  approval: string,
  intent: string,
): boolean {
  const proof = observation.negative;
  return (
    observation.status === "not-applied" &&
    verifiesRefusal(proof, approval, "GATE_PLAN_STALE", intent) &&
    proof.code === "APPLIER_STATE_CHANGED" &&
    proof.status === "not-applied" &&
    proof.closureIntent === intent
  );
}
