import type { GateIssue } from "./api.js";

export interface DefendDeployment {
  readonly at_ms: number;
  readonly record: string | null;
  readonly stacks: "absent" | "partial" | "confirmed" | "unread";
  readonly release?: string;
  readonly stack_ids?: readonly string[];
  readonly since_ms: number | null;
  readonly issue?: GateIssue;
  /** What a person should see to while Defend stays deployed: none of it holds new work back. */
  readonly notices?: readonly string[];
}

export const MAX_DEFEND_NOTICES = 64;
/** The longest notice or issue detail the console reads from a run's journal. */
export const MAX_DEFEND_DETAIL = 500;

/** What clears a protected list that grew too long after Defend was turned on. */
export const PROTECTED_LIST_REMEDY =
  "Defend is on: remove identities under Settings, Defend, Limits. The next run of the install service reads the shorter list.";

export const DEFEND_PLAN_PREFIX = "defend deployment: ";

export const isDefendNetworkLimit = (detail: string): boolean =>
  /more than \d+ control-plane (subnets|route tables)/.test(detail);

export function defendDeployRemedy(detail: string): string {
  return isDefendNetworkLimit(detail)
    ? "Ask your AWS administrator to use Warden's own network or a cluster within that limit."
    : "Review the stack events in AWS, correct the reported cause, then run warden defend on again.";
}
