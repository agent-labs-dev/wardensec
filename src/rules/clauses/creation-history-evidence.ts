// Intake owns one build at a time per account. It writes each slice and generation once.
// The pointer selects one immutable generation. Readers use that generation's exact hash.
// The seen set keeps every observed creator until its last creation day ages out.

import type {
  GenerationRef,
  HistoryEvidence,
  HistoryHold,
  HistoryTrigger,
} from "../../defend/creation-history-contract.js";
import { DAY_MS } from "./creation-history.js";
import {
  builtInScope,
  encodeHistory,
  freshGeneration,
  type Generation,
  type HistoryRead,
  historyHash,
  readGeneration,
  readPointer,
} from "./creation-history-record.js";

export async function judgeCreationHistory(
  get: HistoryRead,
  q: HistoryTrigger & { account: string; scopeSince: number | null },
): Promise<HistoryEvidence> {
  let ref: GenerationRef | null = null;
  const answer = (reason: HistoryHold | null): HistoryEvidence => ({
    account: q.account,
    trigger_sha256: q.trigger_sha256,
    trigger_at: q.trigger_at,
    creator: q.creator,
    generation: ref,
    reason,
  });
  try {
    ref = (await readPointer(get, q.account))?.current ?? null;
    if (ref === null) return answer("no_generation");
    const generation = await readGeneration(get, q.account, ref);
    return answer(generationHold(generation, q, q.scopeSince));
  } catch {
    return answer("unreadable");
  }
}

function generationHold(g: Generation, t: HistoryTrigger, scopeSince: number | null): HistoryHold | null {
  if (!freshGeneration(g, t.trigger_at)) return "stale";
  if (g.disagrees) return "disagrees";
  if (t.creator === null) return "caller_unknown";
  const seen = g.seen[t.creator];
  if (seen !== undefined && seen[0] < t.trigger_at - DAY_MS) return "seen";
  return builtInScope(g.started, scopeSince) ? null : "scope";
}

export function historyBinding(h: HistoryEvidence): string {
  return historyHash(encodeHistory(h));
}

export async function verifyHistoryEvidence(
  get: HistoryRead,
  account: string,
  h: HistoryEvidence,
  triggerSha: unknown,
  triggerBinding: unknown,
  scopeSince: number | null,
): Promise<void> {
  if (h.account !== account) throw new Error("Creator history belongs to another account");
  const { generation, reason, creator } = h;
  if (reason !== null || creator === null || generation === null)
    throw new Error("Creator history did not allow this firing");
  if (h.trigger_sha256 !== triggerSha || historyBinding(h) !== triggerBinding)
    throw new Error("Creator history is not bound to this firing");
  const g = await readGeneration(get, account, generation);
  if (generationHold(g, h, scopeSince) !== null) throw new Error("Creator history no longer allows this firing");
}
