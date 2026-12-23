import { flagArns, footholdArns } from "../names.js";
import { glob } from "./judge.js";

// The fence: a latch read before every call and before an answer is handed back. Anything may trip it; nothing
// un-trips it. It is the in-process half of the stop; IAM's deny-all on every proof principal is the other.

export const FENCED = "FENCED";

export type FenceState =
  | { readonly fenced: false }
  | { readonly fenced: true; readonly reason: string; readonly at: string };

export interface Fence {
  state(): FenceState;
  trip(reason: string, at: Date): void;
}

export function latchFence(): Fence {
  let s: FenceState = { fenced: false };
  return {
    state: () => s,
    trip(reason, at) {
      if (!s.fenced) s = Object.freeze({ fenced: true, reason: reason.slice(0, 200), at: at.toISOString() });
    },
  };
}

export interface AnalyzerFinding {
  readonly id: string;
  readonly status: string;
  readonly findingType?: string | undefined;
  readonly resourceOwnerAccount: string;
  readonly resource?: string | undefined;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface AnalyzerScope {
  readonly accounts: readonly string[];
  readonly since: Date;
  readonly run: string;
}

// The analyzer kill switch: an active external-access finding in scope that appeared or changed since the run began,
// or one on a run-owned resource whenever it appeared. Older findings are the estate's own, listed at preflight.
export function analyzerStop(findings: readonly AnalyzerFinding[], scope: AnalyzerScope): string | null {
  const owned = [...flagArns(scope.run), ...footholdArns(scope.run)];
  for (const f of findings) {
    if (f.status !== "ACTIVE") continue;
    if (f.findingType !== undefined && f.findingType !== "ExternalAccess") continue;
    if (!scope.accounts.includes(f.resourceOwnerAccount)) continue;
    const resource = f.resource ?? "";
    const runs = owned.some((p) => glob(p, resource));
    const changed = Math.max(Date.parse(f.createdAt), Date.parse(f.updatedAt));
    if (runs || !(changed < scope.since.getTime())) {
      return `access analyzer: external access on ${resource || `a resource in ${f.resourceOwnerAccount}`}`;
    }
  }
  return null;
}
