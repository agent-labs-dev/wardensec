// The current plan pointer and rebuild differences the console and live snapshot read.

import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { actionWords, targetWords } from "../../defend/plan-words.js";
import { currentPlanKey, latestPointer, nextPointer, priorOf, readCurrentPlan } from "./rebuild-wake.js";
import type { ResponsePlan, Step } from "./records.js";

export { currentPlanBytes, currentPlanKey, readCurrentPlan } from "./rebuild-wake.js";

/** Read just this case's ordered pointers. A partial listing or malformed successor must not revive the anchor. */
export async function casePointer(
  caseId: string,
  root: string,
  list: (dir: string) => Promise<{ readonly keys: readonly string[]; readonly complete: boolean }>,
  read: (key: string, limit: number) => Promise<Uint8Array | null>,
) {
  const dir = `${root}defend/plans/current/${caseId}/`;
  const listing = await list(dir);
  if (!listing.complete || listing.keys.some((key) => !key.startsWith(dir))) return null;
  const key = latestPointer(
    caseId,
    listing.keys.map((k) => k.slice(root.length)),
  );
  if (!key) return null;
  const id = readCurrentPlan(caseId, await read(key, 4096));
  if (id === null) return null;
  const matches = (plan: ResponsePlan) =>
    plan.case_id === caseId &&
    plan.plan_id === id &&
    (key === currentPlanKey(caseId) || key === nextPointer(plan, priorOf(key)));
  return { id, matches };
}

// ---- Differences between an expired plan and the one rebuilt now.

const stepKey = (s: Step): string => `${s.act}|${canon(s.target as unknown as Json)}`;
const stepLabel = (s: Step): string => `${actionWords(s.act).name}: ${targetWords(s.target)}`;

/** What changed between the plan that expired and the rebuilt one, in fixed words; one line when nothing did. */
export function planDifferences(old: ResponsePlan, now: ResponsePlan): string[] {
  const before = new Map(old.steps.map((s) => [stepKey(s), s]));
  const after = new Map(now.steps.map((s) => [stepKey(s), s]));
  const out: string[] = [];
  for (const [k, s] of after) if (!before.has(k)) out.push(`Added: ${stepLabel(s)}.`);
  for (const [k, s] of before) if (!after.has(k)) out.push(`No longer in the plan: ${stepLabel(s)}.`);
  for (const [k, s] of after) {
    const was = before.get(k);
    if (was === undefined) continue;
    if (was.tranche !== s.tranche) {
      out.push(
        `${s.tranche === "held" ? "Now held for a second approver" : "Now in the first signature"}: ${stepLabel(s)}.`,
      );
    } else if (was.class !== s.class) {
      out.push(`Now ${s.class}: ${stepLabel(s)}.`);
    }
  }
  if ((old.follow === null) !== (now.follow === null)) {
    out.push(now.follow === null ? "The follow clause is no longer in the plan." : "A follow clause was added.");
  }
  return out.length === 0 ? ["No step differs."] : out;
}
