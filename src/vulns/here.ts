import { type EvidenceKind, guardDutyKind } from "../model/workload-activity.js";

export {
  EVIDENCE_KINDS,
  type EvidenceKind,
  ecsImageTasks,
  GUARDDUTY_HERE,
  guardDutyInstance,
  guardDutyKind,
  guardDutyWorkload,
  isGuardDutyType,
} from "../model/workload-activity.js";

/** One piece of evidence on one resource. */
export type HereEvidence =
  | { source: "guardduty"; type: string; at: string }
  | { source: "exec"; principal_in_baseline: boolean; at: string };

export type AttackVector = "N" | "A" | "L" | "P";

function kindOf(e: HereEvidence): EvidenceKind | null {
  if (e.source === "guardduty") return guardDutyKind(e.type);
  // Running a shell in the workload from outside its baseline is code running there.
  return e.principal_in_baseline ? null : "remote_execution";
}

function fits(kind: EvidenceKind, av: AttackVector | null): boolean {
  if (kind === "privilege_escalation") return true;
  return av === "N" || av === "A";
}

/** The evidence that makes a match `here`, or an empty list. */
export function hereEvidence(
  evidence: readonly HereEvidence[],
  firstSeenRunning: string | undefined,
  av: AttackVector | null,
): HereEvidence[] {
  if (firstSeenRunning === undefined) return [];
  const since = Date.parse(firstSeenRunning);
  if (Number.isNaN(since)) return [];
  return evidence.filter((e) => {
    const k = kindOf(e);
    const at = Date.parse(e.at);
    return k !== null && !Number.isNaN(at) && at > since && fits(k, av);
  });
}
