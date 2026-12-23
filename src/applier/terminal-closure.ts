import { isSha256 } from "../authority/kernel/kinds/read.js";

import { type ClosingCode, refusalPolicy, sealApproval } from "./closure.js";
import { type DeploymentOutcome, outcomeIndexKey, type readOutcomeIndex } from "./outcome.js";

export const terminalFailureCodes = {
  failed: "APPLIER_CHANGE_SET_FAILED",
  "rolled-back": "APPLIER_CHANGE_SET_FAILED",
  "not-applied": "APPLIER_CHANGE_SET_FAILED",
} as const satisfies Record<Exclude<DeploymentOutcome, "applied" | "already-current" | "pending">, ClosingCode>;

type Observation = {
  outcome?: string;
  closed?: boolean;
  approval_sha256?: string;
  intent_sha256?: string;
  proof?: object;
};
function ending(result: Observation): ClosingCode | null {
  if (result.closed || !result.proof) return null;
  if (result.outcome === "not-applied" && "reason" in result.proof && result.proof.reason === "APPLIER_STATE_CHANGED")
    return "APPLIER_STATE_CHANGED";
  if (result.outcome && Object.hasOwn(terminalFailureCodes, result.outcome))
    return terminalFailureCodes[result.outcome as keyof typeof terminalFailureCodes];
  const code = ("reason" in result.proof ? result.proof.reason : undefined) as ClosingCode | undefined;
  return result.outcome === "refused" && code && Object.hasOwn(refusalPolicy, code) && refusalPolicy[code]
    ? code
    : null;
}

/** A service result establishes the individual outcome. Only an independently read closure stops the rest of the signed set. */
export async function finalObservation<T extends Observation | { ok: false }>(
  observe: () => Promise<T>,
  acquire: () => Promise<null | (() => Promise<void>)>,
  read: (key: string, max?: number) => Promise<Buffer | null>,
  save: (key: string, bytes: Buffer) => Promise<void>,
  now: () => number,
  legacy: (approval: string, hash: string) => Promise<boolean>,
  checkIndex: (approval: string, bytes: Buffer) => Promise<ReturnType<typeof readOutcomeIndex>>,
) {
  const first = await observe();
  if (!("outcome" in first) || !ending(first)) return first;
  const release = await acquire();
  const pending = { outcome: "pending" } as const;
  if (!release) return pending;
  try {
    const held = await observe();
    if (!("outcome" in held)) return held;
    const code = ending(held);
    if (!code) return held.closed || held.outcome === "applied" || held.outcome === "already-current" ? held : pending;
    const approval = held.approval_sha256,
      hash = held.intent_sha256;
    if (!isSha256(approval) || !isSha256(hash) || first.approval_sha256 !== approval || first.intent_sha256 !== hash)
      return pending;
    const bytes = await read(outcomeIndexKey(approval), 64 * 1024);
    const index = bytes && (await checkIndex(approval, bytes));
    if (!index?.intents.includes(hash)) return pending;
    const token = held.proof && "token" in held.proof ? held.proof.token : undefined;
    if (held.outcome !== "refused" && typeof token !== "string") return pending;
    await sealApproval(
      approval,
      hash,
      code,
      index.intents,
      undefined,
      now(),
      read,
      save,
      undefined,
      (key) => legacy(approval, key),
      held.outcome !== "refused" && typeof token === "string" ? token : undefined,
    );
    const final = await observe();
    return "outcome" in final &&
      final.closed === true &&
      final.approval_sha256 === approval &&
      final.intent_sha256 === hash
      ? final
      : pending;
  } finally {
    await release();
  }
}
