// Checks that pass another service's alert through with its grade, unconfirmed: every page counts them apart.

export interface PassThrough {
  readonly rule: string;
  readonly check: string;
  readonly title: string;
  readonly provider: string;
  // Titles of the same rule that are Warden's own detections, never the provider's claim.
  readonly own: readonly string[];
  readonly score: string;
  readonly activity: string;
  readonly bands: readonly { readonly from: number; readonly grade: "high" | "critical" }[];
}

export const PASS_THROUGH: readonly PassThrough[] = [
  {
    rule: "V-019",
    check: "GD_SEVERE",
    title: "GuardDuty finding of high or critical severity to triage",
    provider: "GuardDuty",
    own: ["Severe GuardDuty finding archived"],
    score: "gd_severity",
    activity: "native_last_activity",
    bands: [
      { from: 7, grade: "high" },
      { from: 9, grade: "critical" },
    ],
  },
];

/** The entry a finding belongs to: every row of its rule but the rule's own detections; one predicate for every page. */
export function passThroughOf(f: { readonly rule_id: string; readonly title: string }): PassThrough | undefined {
  return PASS_THROUGH.find((p) => p.rule === f.rule_id && !p.own.some((title) => f.title.startsWith(title)));
}
