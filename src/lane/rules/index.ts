// The lane rules LR-01 to LR-13.

import type { TrailEvent } from "../event.js";
import type { LaneWindow } from "../window.js";
import { lr01 } from "./lr-01.js";
import { lr02 } from "./lr-02.js";
import { lr03 } from "./lr-03.js";
import { lr04 } from "./lr-04.js";
import { lr05 } from "./lr-05.js";
import { lr06 } from "./lr-06.js";
import { lr07 } from "./lr-07.js";
import { lr08 } from "./lr-08.js";
import { lr09 } from "./lr-09.js";
import { lr10 } from "./lr-10.js";
import { lr11 } from "./lr-11.js";
import { lr12 } from "./lr-12.js";
import { lr13 } from "./lr-13.js";
import {
  type LaneHit,
  type LaneRule,
  type LaneRuleContext,
  type LaneRuleId,
  LaneRulesFault,
  type Severity,
} from "./lr-shared.js";

export {
  LANE_REASONS,
  LANE_RULE_IDS,
  type LaneHit,
  type LaneReason,
  type LaneRule,
  type LaneRuleContext,
  type LaneRuleId,
  LaneRulesFault,
  type Severity,
} from "./lr-shared.js";

export const LANE_RULES: Readonly<Record<LaneRuleId, LaneRule>> = Object.freeze({
  "LR-01": (e, _w, c) => lr01(e, c.trailProof, c.installDeploy),
  "LR-02": (e, _w, c) => lr02(e, c),
  "LR-03": (e) => lr03(e),
  "LR-04": lr04,
  "LR-05": lr05,
  "LR-06": (e, _w, c) => lr06(e, c),
  "LR-07": lr07,
  "LR-08": lr08,
  "LR-09": lr09,
  "LR-10": lr10,
  "LR-11": (e, _w, c) => lr11(e, c),
  "LR-12": lr12,
  "LR-13": lr13,
});

/** Public severity bounds, checked against the severities each rule emits. */
export const LANE_SEVERITY_BANDS = {
  "LR-01": ["critical", "critical"],
  "LR-02": ["info", "critical"],
  "LR-03": ["high", "high"],
  "LR-04": ["critical", "critical"],
  "LR-05": ["high", "high"],
  "LR-06": ["high", "high"],
  "LR-07": ["high", "high"],
  "LR-08": ["high", "high"],
  "LR-09": ["medium", "medium"],
  "LR-10": ["medium", "medium"],
  "LR-11": ["info", "critical"],
  "LR-12": ["medium", "medium"],
  "LR-13": ["medium", "critical"],
} as const satisfies Record<LaneRuleId, readonly [Severity, Severity]>;

// what each lane rule checks, one plain sentence the Rules page shows as written.
export const LANE_RULE_WHAT: Readonly<Record<LaneRuleId, string>> = Object.freeze({
  "LR-01":
    "Catches anyone stopping or changing a trail, detector, config recorder or flow logs, or cutting a finding feed or cluster audit log, even when refused.",
  "LR-02":
    "Catches any write with a decoy, and in the home Region a decoy secret or parameter read, role assumption or key identity check, even when refused.",
  "LR-03":
    "Checks successful IAM key or login profile creation and profile updates, and excludes creation for the caller's own user.",
  "LR-04":
    "Catches one line of identities creating three or more users, roles, keys or console passwords within 10 minutes.",
  "LR-05":
    "Catches administrator rights granted, rights to rewrite one's own policy, and role trust opened outside your accounts or to a public identity provider.",
  "LR-06":
    "Flags external snapshot and image shares, public grants, bucket policy or block changes requiring verification and unauthenticated function URLs.",
  "LR-07":
    "Catches GPU instances launched, more than 20 instances by one principal, or launches in three or more regions within 10 minutes.",
  "LR-08": "Catches root activity, console sign-ins without MFA and bursts of failed console sign-ins.",
  "LR-09": "Catches one session calling in six or more regions within 5 minutes.",
  "LR-10": "Catches one principal making all ten selected management reads in one account within 10 minutes.",
  "LR-11":
    "Catches any write on a Warden resource by a principal that is not Warden's, even when the attempt is refused.",
  "LR-12": "Catches a write by a principal on its first ever call from a network.",
  "LR-13":
    "Catches model invocation logging being changed, model access being opened and a principal's first model use.",
});

export function evaluate(e: TrailEvent, w: LaneWindow, ctx: LaneRuleContext): readonly LaneHit[] {
  const hits: LaneHit[] = [];
  const faulted: LaneRuleId[] = [];
  for (const [id, rule] of Object.entries(LANE_RULES) as [LaneRuleId, LaneRule][]) {
    try {
      const out = rule(e, w, ctx);
      if (out.length > 0) hits.push(out[0] as LaneHit);
    } catch {
      faulted.push(id);
    }
  }
  if (faulted.length > 0) throw new LaneRulesFault(hits, faulted);
  return hits;
}

/** The rule set over one carried window, in the drain's shape. */
export function laneRules(w: LaneWindow, ctx: LaneRuleContext): (e: TrailEvent) => readonly LaneHit[] {
  return (e) => evaluate(e, w, ctx);
}
