import { createHash } from "node:crypto";
import { AwsError } from "../awslite/http.js";
import type { S3Client } from "../awslite/s3.js";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";
import {
  applierStackScope,
  type DeploymentIntent,
  deploymentIntentSetSha256,
  deploymentIntentSha256,
  readDeploymentIntent,
} from "../install/deployment-intent.js";
import { holdsState } from "../install/upgraded-stack.js";
import { canonicalJson, parseTemplateStrict } from "../release/canon.js";
import { closureLimit, denialReceipt, readClosure } from "./closure.js";
import { matchesMemberOperation, memberOperationId, readMemberState } from "./member.js";
import {
  outcomeAttemptKey,
  outcomeBytes,
  outcomeIndexKey,
  outcomeKey,
  parseOutcome,
  readOutcome,
  rejectedScopeKey,
  unsentBytes,
  unsentKey,
} from "./outcome.js";
import { readStartingState } from "./starting-state.js";
import { closureKey, retryEvidence, submissionToken, unpackAttempt } from "./submission.js";
import { WRITER_TAKEOVER_MS } from "./writer-lock.js";

export async function readApplierJournalObject(
  s3: Pick<S3Client, "getObject">,
  bucket: string,
  key: string,
  maxBytes: number,
) {
  try {
    return await s3.getObject(bucket, key, { maxBytes });
  } catch (error) {
    if (error instanceof AwsError && error.status === 404 && error.code === "NoSuchKey") return null;
    throw error;
  }
}

export async function deploymentOutcomeRequest(
  request: object,
  account: string,
  region: string,
  installId: string,
  s3: Pick<S3Client, "getObject" | "putObjectIfAbsent">,
  cfnIn: (region: string) => CloudFormationClient,
  earliest: () => Promise<number>,
  claimState: (
    intent: DeploymentIntent,
    approval: string,
  ) => Promise<"legacy" | "submission" | { refusal: string } | "absent" | "unknown">,
  retired: (approval: string, intent: DeploymentIntent) => Promise<boolean>,
  verifyIndex: (approval: string, bytes: Buffer) => Promise<{ intents: readonly string[] }>,
  rejectedScopeCount: (approval: string, intent: string, bytes: Buffer) => Promise<number>,
) {
  const unavailable = { ok: false, code: "APPLIER_EVIDENCE_UNREAD" } as const;
  const journalBucket = `wardensec-apply-${account}-${region}-${installId}`;
  if (
    !("op" in request) ||
    request.op !== "outcome" ||
    Object.keys(request).length !== ("verify_start" in request ? 4 : 3) ||
    ("verify_start" in request && request.verify_start !== true) ||
    !("approval_sha256" in request) ||
    typeof request.approval_sha256 !== "string" ||
    !/^[0-9a-f]{64}$/.test(request.approval_sha256) ||
    !("intent" in request) ||
    typeof request.intent !== "string"
  )
    return unavailable;
  const intent = readDeploymentIntent(request.intent);
  if (
    intent === null ||
    intent.account !== account ||
    intent.install_id !== installId ||
    (intent.target.kind === "stack"
      ? !applierStackScope(intent.target, intent.region, region)
      : intent.region !== region)
  )
    return unavailable;
  const approval = request.approval_sha256;
  const hash = deploymentIntentSha256(intent);
  const key = outcomeKey(approval, hash);
  const bound = (
    outcome:
      | "applied"
      | "already-current"
      | "not-applied"
      | "unobserved"
      | "never-submitted"
      | "resume"
      | "capacity-refused"
      | "legacy-refused"
      | "refused"
      | "failed"
      | "rolled-back",
  ) => ({
    outcome,
    approval_sha256: approval,
    intent_sha256: hash,
    ...(closed
      ? {
          closed: true as const,
          closureIntent: typeof closure === "object" && closure ? closure.refusing : undefined,
          closureCode: typeof closure === "object" && closure ? closure.code : undefined,
          closureReason: typeof closure === "object" && closure ? closure.reason : undefined,
        }
      : {}),
  });
  const read = (name: string, maxBytes = 4096) => readApplierJournalObject(s3, journalBucket, name, maxBytes);
  const evidence = async (name: string) => (await read(name))?.body ?? null;
  const closureRead = await read(closureKey(approval), closureLimit).catch((error: unknown) => {
    if (error instanceof AwsError && error.status === 403 && error.code === "AccessDenied") return undefined;
    throw error;
  });
  const closure = closureRead ? readClosure(closureRead.body, approval) : null;
  const pointer = await read(outcomeIndexKey(approval), 64 * 1024).catch((error: unknown) => {
    if (error instanceof AwsError && error.status === 403 && error.code === "AccessDenied") return undefined;
    throw error;
  });
  const index = pointer && (await verifyIndex(approval, pointer.body));
  if (index && !index.intents.includes(hash)) return unavailable;
  if (
    closure &&
    closure !== "legacy" &&
    (!index || canonicalJson([...index.intents]) !== canonicalJson(Object.keys(closure.intents).sort()))
  )
    return unavailable;
  const closed = closure !== null;
  const snapshot = closure && closure !== "legacy" ? closure.intents[hash] : undefined;
  if (closed || closureRead === undefined || pointer === undefined) {
    const receipt = await read(key);
    if (snapshot?.state === "not-accepted" && typeof closure === "object" && closure) {
      const matches =
        intent.target.kind === "stack"
          ? snapshot.operation === "ExecuteChangeSet" &&
            snapshot.resource.startsWith(
              `arn:aws:cloudformation:${intent.region}:${intent.account}:stack/${intent.target.name}/`,
            )
          : snapshot.operation === "UpdateStackInstances" && snapshot.resource === intent.target.stackset_id;
      if (!matches || submissionToken(approval, intent) !== snapshot.token) return unavailable;
      const bytes = denialReceipt(approval, hash, snapshot);
      if (!receipt || receipt.body.equals(bytes)) {
        if (!receipt) {
          const wrote = await s3.putObjectIfAbsent(journalBucket, key, bytes);
          if (!wrote.ok && (wrote.reason !== "exists" || !(await read(key))?.body.equals(bytes))) return unavailable;
        }
        return { ...bound("not-applied"), proof: { ...snapshot, approval, intent: hash } };
      }
    }
    if (receipt) {
      const final = parseOutcome(receipt.body, approval, hash);
      if (
        !final ||
        final.result === "attempted" ||
        ((closureRead === undefined || pointer === undefined) && final.result !== "no-change")
      )
        return unavailable;
      const status = await readOutcome(cfnIn(intent.region), approval, intent, receipt.body);
      if (status === "pending") return { outcome: status };
      if (status === "failed" || status === "rolled-back")
        return { ...bound(status), proof: { resource: final.resource, token: final.token } };
      return bound(status);
    }
    if (closureRead === undefined || pointer === undefined) return unavailable;
    if (closure && closure !== "legacy") {
      if (!snapshot || snapshot.state === "unknown") return { outcome: "pending" };
      if (snapshot.state === "unsent" && snapshot.noChange) return { outcome: "pending" };
      if (snapshot.state === "unsent")
        return {
          ...bound("refused"),
          proof: {
            v: 3,
            approval,
            intent: hash,
            refusing: closure.refusing,
            state: "unsent",
            reason: closure.code,
            time: closure.time,
          },
        };
    }
  }
  const initiated = await read(outcomeAttemptKey(approval, hash), 512 * 1024).catch((error: unknown) => {
    if (error instanceof AwsError && error.status === 403 && error.code === "AccessDenied") return undefined;
    throw error;
  });
  if (snapshot?.state === "attempted" && !initiated) {
    if (initiated === undefined) return unavailable;
    if (intent.target.kind !== "member-instances" || memberOperationId(intent, undefined, approval) !== snapshot.token)
      return { outcome: "pending" };
    if (!snapshot.slot || !snapshot.template) {
      const resource = intent.target.stackset_id,
        token = snapshot.token;
      const op = await cfnIn(intent.region).describeStackSetOperation(resource, token);
      return matchesMemberOperation(op, resource, token) && (op.status === "FAILED" || op.status === "STOPPED")
        ? { ...bound("failed"), proof: { resource, token } }
        : { outcome: "pending" };
    }
    const bytes = outcomeBytes(
      approval,
      intent,
      snapshot.slot,
      intent.target.stackset_id,
      snapshot.token,
      snapshot.template,
    );
    const status = await readOutcome(cfnIn(intent.region), approval, intent, bytes, async (final) => {
      const put = await s3.putObjectIfAbsent(journalBucket, key, final);
      if (!put.ok && put.reason !== "exists") throw Error("could not record recovered operation");
    });
    if (
      status === "pending" &&
      closureRead?.lastModified &&
      (await earliest()) >= closureRead.lastModified.getTime() + WRITER_TAKEOVER_MS
    ) {
      const id = intent.target.stackset_id;
      const missing = await cfnIn(intent.region)
        .describeStackSetOperation(id, snapshot.token)
        .then(
          () => false,
          (error: unknown) => {
            if (error instanceof AwsError && error.code === "OperationNotFoundException") return true;
            throw error;
          },
        );
      if (missing) return { ...bound("not-applied"), proof: { resource: id, token: snapshot.token } };
    }
    if (status === "pending") return { outcome: status };
    if (status === "failed" || status === "rolled-back")
      return { ...bound(status), proof: { resource: intent.target.stackset_id, token: snapshot.token } };
    return bound(status);
  }
  const attempt = initiated ?? (await read(key));
  if (initiated === undefined && attempt === null) return unavailable;
  const held = attempt && parseOutcome(attempt.body, approval, hash);
  if (attempt === null) {
    const capacity = await read(rejectedScopeKey(approval), 64 * 1024);
    if (capacity) {
      const count = await rejectedScopeCount(approval, hash, capacity.body);
      return {
        ...bound("capacity-refused"),
        proof: { approval, intent: hash, count, reason: "APPLIER_APPROVAL_CAPACITY" as const },
      };
    }
    if (intent.target.kind === "member-instances") {
      const pending = await read(`claims/member-pending/${approval}/${hash}.json`);
      if (pending !== null) {
        const token = memberOperationId(intent, undefined, approval);
        const id = intent.target.stackset_id;
        const expected = canonicalJson({ v: 2, intent_sha256: hash, stackset_id: id, operation: token });
        const recorded = pending.lastModified?.getTime();
        if (recorded === undefined || pending.body.toString() !== expected) return { outcome: "pending" };
        // The Lambda slot expires before some StackSet operations finish. Only AWS can say what happened to
        // the operation named by this receipt. An absent operation might have aged out of its history.
        const early = await earliest();
        if (early < recorded + WRITER_TAKEOVER_MS) return { outcome: "pending" };
        const operation = await cfnIn(region)
          .describeStackSetOperation(id, token)
          .catch((error: unknown) => {
            if (error instanceof AwsError && error.code === "OperationNotFoundException") return null;
            throw error;
          });
        return matchesMemberOperation(operation, id, token) &&
          (operation?.status === "FAILED" || operation?.status === "STOPPED")
          ? { ...bound("not-applied"), proof: { resource: id, token } }
          : { outcome: "pending" };
      }
    }
    const claim = await claimState(intent, approval);
    if (claim === "unknown") return { outcome: "pending" };
    if (claim === "legacy") return bound("legacy-refused");
    if (typeof claim === "object")
      return {
        ...bound("refused"),
        proof: JSON.parse(claim.refusal) as {
          approval: string;
          intent: string;
          reason: string;
          token: string;
          v: number;
        },
      };
    if (closed || (claim === "submission" && (await retired(approval, intent)))) return { outcome: "pending" };
    if ("verify_start" in request && claim === "absent") {
      const cloud = cfnIn(intent.region);
      if (intent.target.kind === "stack") {
        const live = await readStartingState(cloud, intent, intent.install_id, true);
        if (live && (await holdsState(live, intent.release_sha256, intent.before_sha256, evidence)))
          return bound("never-submitted");
      } else {
        const set = await cloud.describeStackSet(intent.target.name);
        const template = createHash("sha256")
          .update(canonicalJson(parseTemplateStrict(Buffer.from(set.template))))
          .digest("hex");
        const live = await readMemberState({ ...cloud, describeStackSet: async () => set }, intent, template);
        if (live?.before === intent.before_sha256) return bound("never-submitted");
      }
      return { outcome: "pending" };
    }
    return bound(claim === "submission" ? "resume" : "unobserved");
  }
  const recorded = initiated ? unpackAttempt(attempt.body, approval, intent) : null;
  const proof = recorded?.held ?? held;
  if (snapshot?.state === "attempted" && proof?.token !== snapshot.token) return unavailable;
  const negative = (kind: "not-applied" | "failed" | "rolled-back") =>
    proof?.token
      ? {
          ...bound(kind),
          proof: {
            resource: proof.resource,
            token: proof.token,
            ...(kind === "not-applied" ? { reason: "APPLIER_STATE_CHANGED" } : {}),
          },
        }
      : unavailable;
  const outcome = await readOutcome(
    cfnIn(intent.region),
    approval,
    intent,
    recorded?.evidence ?? attempt.body,
    initiated === undefined
      ? undefined
      : async (bytes) => {
          const wrote = await s3.putObjectIfAbsent(journalBucket, key, bytes);
          if (!wrote.ok && wrote.reason !== "exists") throw new Error("applier outcome could not be recorded");
        },
  );
  if (initiated === undefined && (outcome === "rolled-back" || outcome === "failed")) return unavailable;
  if (
    outcome === "pending" &&
    recorded &&
    initiated?.lastModified &&
    (closed || (await claimState(intent, approval)) === "submission")
  ) {
    const recovery = await retryEvidence(
      cfnIn(intent.region),
      intent,
      recorded,
      initiated.lastModified.getTime(),
      await earliest(),
      evidence,
    );
    if (await read(key)) return { outcome: "pending" };
    if (recovery === "redeliver")
      return closed || (await retired(approval, intent)) ? negative("not-applied") : bound("resume");
    if (recovery === "not-applied") return negative("not-applied");
  }
  if (outcome === "failed" || outcome === "rolled-back") return negative(outcome);
  return outcome === "pending" ? { outcome } : bound(outcome);
}

/** Lambda's closed response projection carries structured evidence in its proof field. */
export function peerOutcome(result: Awaited<ReturnType<typeof deploymentOutcomeRequest>> | { outcome: "pending" }) {
  if (!("closed" in result) || !result.closed) return result;
  return {
    ...result,
    proof: {
      ...("proof" in result ? result.proof : {}),
      closure: {
        approval: result.approval_sha256,
        refusing: result.closureIntent,
        code: result.closureCode,
        reason: result.closureReason,
      },
    },
  };
}
/** Seal the complete signed activation only after its window closes and every target still has its signed starting state. */
export async function verifyUnsentBatch(
  request: Readonly<Record<string, unknown>>,
  signed: (approval: string) => Promise<{ commitment: string; preparation: string } | null>,
  check: (
    approval: string,
    intent: DeploymentIntent,
  ) => Promise<{
    outcome?: string;
    approval_sha256?: string;
    intent_sha256?: string;
    closed?: boolean;
    proof?: object;
  }>,
  save: (key: string, bytes: Buffer) => Promise<void>,
) {
  const pending = { outcome: "pending" } as const;
  const approval = request.approval_sha256;
  if (
    request.op !== "verify-unsent" ||
    Object.keys(request).length !== 3 ||
    typeof approval !== "string" ||
    !/^[0-9a-f]{64}$/.test(approval) ||
    !Array.isArray(request.intents) ||
    !request.intents.length ||
    request.intents.length > 256
  )
    return pending;
  const intents: DeploymentIntent[] = [];
  let size = 0;
  for (const text of request.intents) {
    if (typeof text !== "string") return pending;
    size += Buffer.byteLength(text);
    if (size > 256 * 1024) return pending;
    const intent = readDeploymentIntent(text);
    if (!intent) return pending;
    intents.push(intent);
  }
  const expected = await signed(approval);
  const commitment = deploymentIntentSetSha256(intents.map(deploymentIntentSha256));
  if (!expected || !commitment || expected.commitment !== commitment) return pending;
  let applied = 0;
  let unsent = 0;
  let failed = 0;
  for (const intent of intents) {
    const observed = await check(approval, intent);
    if (observed.approval_sha256 !== approval || observed.intent_sha256 !== deploymentIntentSha256(intent))
      return pending;
    switch (observed.outcome) {
      case "never-submitted":
        unsent++;
        break;
      case "applied":
      case "already-current":
        applied++;
        break;
      case "failed":
      case "rolled-back":
      case "not-applied":
      case "refused":
        if (!observed.proof || observed.closed !== true) return pending;
        failed++;
        break;
      default:
        return pending;
    }
  }
  if (applied > 0 && unsent + failed > 0) {
    await save(
      `claims/applied/outcome/${approval}/expired-partial.json`,
      Buffer.from(
        canonicalJson({ v: 1, approval, commitment, preparation: expected.preparation, applied, unsent, failed }),
      ),
    );
    return { outcome: "expired-partial", approval_sha256: approval, intent_sha256: commitment } as const;
  }
  if (unsent !== intents.length) return pending;
  await save(unsentKey(approval), unsentBytes(approval, commitment, expected.preparation));
  return { outcome: "never-submitted", approval_sha256: approval, intent_sha256: commitment } as const;
}
