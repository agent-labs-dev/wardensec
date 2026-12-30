import { createHash } from "node:crypto";
import { MAX_APPROVAL_INTENTS } from "../authority/deployment-limits.js";
import { canon } from "../authority/kernel/canon.js";
import { isObject, isSha256 } from "../authority/kernel/kinds/read.js";
import { AwsError, safeRequestId } from "../awslite/http.js";
import type { Refusal } from "./apply.js";
import { type BootstrapCloseRefusal, bootstrapCloseRecovery } from "./bootstrap-close-refusal.js";
import { outcomeAttemptKey, outcomeKey, parseOutcome } from "./outcome.js";
import { deploymentAttemptKey, readDeploymentAttempt } from "./settled.js";
import { closureBytes, closureKey, stackSubmissionToken } from "./submission.js";

export const refusalPolicy = {
  APPLIER_SETTING_SCOPE_MISMATCH: "The signed settings no longer match.",
  APPLIER_STATE_CHANGED: "The signed starting state changed.",
  APPLIER_PAGER_ROUTE_REQUIRED: "No confirmed Pager route would remain.",
  APPLIER_CHANGE_SET_FAILED: "CloudFormation declined or failed the operation.",
  APPLIER_CHANGE_SET_REFUSED: "The change set contains an unapproved change.",
  // These end the bootstrap attempt for the observed inputs and do not close a signed approval.
  APPLIER_BOOTSTRAP_CLOSE_HOSTING: { bootstrap: bootstrapCloseRecovery.APPLIER_BOOTSTRAP_CLOSE_HOSTING },
  APPLIER_BOOTSTRAP_CLOSE_INPUTS: { bootstrap: bootstrapCloseRecovery.APPLIER_BOOTSTRAP_CLOSE_INPUTS },
  APPLIER_BOOTSTRAP_CLOSE_REFUSED: null,
  APPLIER_REGIONAL_AUDIT_REFUSED: null,
  APPLIER_REGIONAL_AUDIT_REBUILD_REQUIRED: null,
  APPLIER_EVIDENCE_UNREAD: null,
  APPLIER_HOSTING_UNREAD: null,
  APPLIER_REQUEST_INVALID: null,
  APPLIER_ROLLBACK_UNPROVEN: null,
  APPLIER_SIGNING_EVIDENCE_MISSING: null,
  APPLIER_INTENT_INVALID: null,
  APPLIER_APPROVAL_CAPACITY: "The signed approval exceeds the deployment capacity.",
  APPLIER_APPROVAL_MISSING: null,
  APPLIER_INTENT_MISMATCH: null,
  APPLIER_PAGER_ROUTE_UNREAD: null,
  APPLIER_BOOTSTRAP_CLOSED: null,
  APPLIER_GENERATION_UNAVAILABLE: null,
  APPLIER_DEFEND_STAGE_INVALID: null,
  APPLIER_RELEASE_UNVERIFIED: null,
  APPLIER_TEMPLATE_MISMATCH: null,
  APPLIER_PARAMETERS_INCOMPLETE: null,
  APPLIER_CODE_MISMATCH: null,
  APPLIER_BUSY: null,
  APPLIER_REPLAY: null,
  APPLIER_ALREADY_APPLIED: null,
  APPLIER_ATTEMPT_UNSETTLED: null,
  // An ambiguous reply leaves the same approval open for evidence about the recorded request.
  APPLIER_CFN_OUTCOME_UNKNOWN: null,
} as const satisfies Record<
  | Refusal
  | BootstrapCloseRefusal["code"]
  | "APPLIER_CFN_OUTCOME_UNKNOWN"
  | "APPLIER_BOOTSTRAP_CLOSE_REFUSED"
  | "APPLIER_REGIONAL_AUDIT_REFUSED"
  | "APPLIER_REGIONAL_AUDIT_REBUILD_REQUIRED"
  | "APPLIER_EVIDENCE_UNREAD"
  | "APPLIER_HOSTING_UNREAD"
  | "APPLIER_REQUEST_INVALID"
  | "APPLIER_ROLLBACK_UNPROVEN"
  | "APPLIER_SIGNING_EVIDENCE_MISSING",
  string | null | { readonly bootstrap: string }
>;
export type ClosingCode = { [K in Refusal]: (typeof refusalPolicy)[K] extends string ? K : never }[Refusal];
export type Denial = {
  state: "not-accepted";
  operation: "ExecuteChangeSet" | "UpdateStackInstances";
  resource: string;
  token: string;
  errorCode: "AccessDenied" | "AccessDeniedException";
  requestId: string;
};
export function dispatchDenial(
  error: unknown,
  operation: Denial["operation"],
  resource: string,
  token: string,
): Denial | null {
  if (
    !(error instanceof AwsError) ||
    error.service !== "cloudformation" ||
    error.operation !== operation ||
    error.status !== 403 ||
    (error.code !== "AccessDenied" && error.code !== "AccessDeniedException") ||
    !safeRequestId(error.requestId) ||
    !error.requestId
  )
    return null;
  return { state: "not-accepted", operation, resource, token, errorCode: error.code, requestId: error.requestId };
}
export function denialReceipt(approval: string, intent: string, denial: Denial) {
  return Buffer.from(canon({ v: 3, approval, intent, ...denial }));
}
type State =
  | Denial
  | { state: "unsent"; noChange?: true }
  | { state: "unknown" }
  | { state: "attempted"; token: string; template?: string; slot?: number };
export const closureConcurrency = 128;
export const closureLimit = 128 * 1024;
export interface Closure {
  v: 2;
  approval: string;
  refusing: string;
  code: ClosingCode;
  reason: string;
  time: number;
  intents: Record<string, State>;
}

export function readClosure(bytes: Buffer, approval: string): Closure | "legacy" {
  if (bytes.equals(closureBytes(approval))) return "legacy";
  const c = JSON.parse(bytes.toString()) as Closure;
  if (
    c.v !== 2 ||
    c.approval !== approval ||
    !isSha256(c.refusing) ||
    !Object.hasOwn(refusalPolicy, c.code) ||
    typeof refusalPolicy[c.code] !== "string" ||
    c.reason !== refusalPolicy[c.code] ||
    !Number.isSafeInteger(c.time) ||
    !isObject(c.intents) ||
    !Object.hasOwn(c.intents, c.refusing) ||
    Object.keys(c.intents).length > MAX_APPROVAL_INTENTS
  )
    throw Error("unread approval closure");
  for (const [hash, row] of Object.entries(c.intents)) {
    if (
      !isSha256(hash) ||
      !row ||
      !(
        (row.state === "not-accepted" &&
          c.code === "APPLIER_CHANGE_SET_FAILED" &&
          hash === c.refusing &&
          typeof row.requestId === "string" &&
          safeRequestId(row.requestId) &&
          (row.errorCode === "AccessDenied" || row.errorCode === "AccessDeniedException") &&
          typeof row.resource === "string" &&
          (row.operation === "ExecuteChangeSet"
            ? /^wardensec-[0-9a-f]{16}$/.test(row.token)
            : row.operation === "UpdateStackInstances" && /^wd-applier-[0-9a-f]{40}$/.test(row.token))) ||
        (row.state === "unsent" && (row.noChange === undefined || row.noChange === true)) ||
        row.state === "unknown" ||
        (row.state === "attempted" &&
          typeof row.token === "string" &&
          /^(wardensec-[a-f0-9]{16}|wd-applier-[a-f0-9]{40})$/.test(row.token) &&
          ((row.template === undefined && row.slot === undefined && row.token.startsWith("wd-applier-")) ||
            (isSha256(row.template) && typeof row.slot === "number" && Number.isSafeInteger(row.slot) && row.slot > 0)))
      )
    )
      throw Error("invalid closure observation");
  }
  return c;
}

export async function sealApproval(
  approval: string,
  refusing: string,
  code: ClosingCode,
  hashes: readonly string[],
  fresh: string | undefined,
  time: number,
  read: (key: string, maxBytes?: number) => Promise<Buffer | null>,
  save: (key: string, bytes: Buffer) => Promise<void>,
  denial?: Denial,
  legacyClaim?: (hash: string) => Promise<boolean>,
  terminalToken?: string,
  /** The refusing stack's one CREATE proposal failed and is deleted, so its operation was never sent. */
  neverSent = false,
) {
  if (!hashes.includes(refusing) || !Number.isSafeInteger(time)) throw Error("invalid closure scope");
  const intents: Record<string, Exclude<State, { state: "unknown" }>> = {};
  if (hashes.length > MAX_APPROVAL_INTENTS || new Set(hashes).size !== hashes.length)
    throw Error("invalid aggregate scope");
  async function classify(hash: string) {
    const attempt = await read(outcomeAttemptKey(approval, hash), 512 * 1024);
    const receipt = await read(outcomeKey(approval, hash));
    if (denial && code === "APPLIER_CHANGE_SET_FAILED" && fresh === refusing && hash === refusing) {
      const archive = attempt && JSON.parse(attempt.toString());
      const evidence = archive?.v === 2 && parseOutcome(Buffer.from(archive.evidence), approval, hash);
      if (!evidence || evidence.token !== denial.token || evidence.resource !== denial.resource || receipt)
        throw Error("dispatch denial has no matching first attempt");
      intents[hash] = denial;
      return;
    }
    if (attempt || receipt) {
      const archive = attempt && JSON.parse(attempt.toString());
      const fromAttempt =
        attempt && parseOutcome(archive.v === 2 ? Buffer.from(archive.evidence) : attempt, approval, hash);
      if (archive?.v === 2 && fromAttempt) {
        const call = archive.call;
        const stack = fromAttempt.operation === "stack";
        if (
          fromAttempt.result !== "attempted" ||
          !call ||
          (stack
            ? call.operation !== "ExecuteChangeSet" ||
              call.stack !== fromAttempt.resource ||
              call.token !== fromAttempt.token
            : call.operation !== "UpdateStackInstances" ||
              call.input?.stackSet !== fromAttempt.resource ||
              call.input?.operationId !== fromAttempt.token)
        )
          throw Error("unbound recorded dispatch");
      }
      const final = receipt && parseOutcome(receipt, approval, hash);
      if (
        (attempt && (!fromAttempt || !fromAttempt.token)) ||
        (receipt && (!final || final.result === "attempted")) ||
        (fromAttempt && final && (fromAttempt.token !== final.token || fromAttempt.resource !== final.resource))
      )
        throw Error("unread operation binding");
      const binding = fromAttempt ?? final;
      if (!binding) throw Error("unread closure evidence");
      intents[hash] =
        binding.token === null
          ? { state: "unsent", noChange: true }
          : { state: "attempted", token: binding.token, template: binding.template, slot: binding.slot };
      return;
    }
    const member =
      (await read(`claims/member-pending/${approval}/${hash}.json`)) ??
      (await read(`claims/applied/${approval}/${hash}.json`));
    if (member) {
      const row = JSON.parse(member.toString());
      const token = "wd-applier-" + createHash("sha256").update(`${hash}/${approval}`).digest("hex").slice(0, 40);
      if (
        row.v !== 2 ||
        row.intent_sha256 !== hash ||
        row.operation !== token ||
        typeof row.stackset_id !== "string" ||
        !member.equals(
          Buffer.from(canon({ v: 2, intent_sha256: hash, stackset_id: row.stackset_id, operation: token })),
        )
      )
        throw Error("unbound member operation");
      intents[hash] = { state: "attempted", token };
      return;
    }
    const old = await read(deploymentAttemptKey(hash));
    if (old) {
      const attempt = readDeploymentAttempt(old);
      if (!attempt || attempt.token === stackSubmissionToken(approval, hash))
        throw Error("could not establish prior submission");
    }
    if (await legacyClaim?.(hash)) throw Error("could not establish prior submission");
    intents[hash] = { state: "unsent" };
  }
  let cursor = 0,
    stopped = false;
  async function worker() {
    while (!stopped && cursor < hashes.length) {
      const hash = hashes[cursor++];
      if (!hash) return;
      try {
        await classify(hash);
      } catch (error) {
        stopped = true;
        throw error;
      }
    }
  }
  const results = await Promise.allSettled(Array.from({ length: Math.min(closureConcurrency, hashes.length) }, worker));
  for (const r of results) if (r.status === "rejected") throw r.reason;
  if (code === "APPLIER_CHANGE_SET_FAILED" && !denial) {
    const failed = intents[refusing];
    const bound = neverSent
      ? failed?.state === "unsent" && !failed.noChange
      : failed?.state === "attempted" && (terminalToken === undefined || failed.token === terminalToken);
    if (!bound) throw Error("terminal operation changed before closure");
  }
  const closure: Closure = { v: 2, approval, refusing, code, reason: refusalPolicy[code], time, intents };
  const bytes = Buffer.from(canon(closure as unknown as Parameters<typeof canon>[0]));
  if (bytes.length > closureLimit) throw Error("closure exceeds the protected reader bound");
  readClosure(bytes, approval);
  await save(closureKey(approval), bytes);
}
