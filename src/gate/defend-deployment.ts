import type { GateIssue } from "./api.js";

export interface DefendDeployment {
  readonly at_ms: number;
  readonly record: string | null;
  readonly stacks: "absent" | "partial" | "confirmed" | "unread";
  readonly release?: string;
  readonly stack_ids?: readonly string[];
  readonly since_ms: number | null;
  readonly issue?: GateIssue;
}

export const DEFEND_PLAN_PREFIX = "defend deployment: ";

export const isDefendNetworkLimit = (detail: string): boolean =>
  /more than \d+ control-plane (subnets|route tables)/.test(detail);

export function defendDeployRemedy(detail: string): string {
  return isDefendNetworkLimit(detail)
    ? "Ask your AWS administrator to use Warden's own network or a cluster within that limit."
    : "Review the stack events in AWS, correct the reported cause, then run warden defend on again.";
}
