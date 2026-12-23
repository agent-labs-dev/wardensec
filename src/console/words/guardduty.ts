// The words of the GuardDuty triage panel on Findings and the GuardDuty record card on a finding's page.

export const GUARD_DUTY_WORDS = Object.freeze({
  comparison_gap: "Comparison unavailable. The comparison returned no usable results. Check the latest scan in Runs.",
  recent_activity: "Recent activity",
  other_services: "Security Hub setup is outside Watch's current reads.",
  record_note: "The provider record is evidence for triage. Warden confirms a case using its own evidence.",
  before_install_review:
    "Its activity ended before watching began, so it opens no case. Review it here: archive it in GuardDuty once checked, or quiet it here with a signed exception.",
  activity_unknown_review:
    "GuardDuty reported no activity time for this record, so it opens no case. Review it here: archive it in GuardDuty once checked, or quiet it here with a signed exception.",
  more_in_group: "More records in this group are listed under Show every row.",
  summary: (count: number) => `GuardDuty · ${count} open findings of severity 7 or above`,
  open_findings: "Open GuardDuty findings",
  reconcile: "Check GuardDuty counts",
  counted:
    "Open severity 7 and above in the full scan, including backlog. Archived findings and lower-severity probes are counted separately by the scanner.",
  off: (regions: number, quiet: number): string =>
    `GuardDuty is off in ${regions} ${regions === 1 ? "region" : "regions"}: no detector, so nothing to triage there.${quiet === 0 ? "" : ` In the ${quiet} ${quiet === 1 ? "region" : "regions"} where it runs, it reported no open finding of severity 7 or above.`}`,
  quiet: (regions: number): string =>
    `GuardDuty reported no open finding of severity 7 or above in ${regions} ${regions === 1 ? "region" : "regions"}.`,
  scopes_shown: (shown: number, total: number) =>
    `Showing ${shown} of ${total} scopes to check. The totals add up the scopes shown.`,
  groups_shown: (shown: number, all: number): string =>
    `Showing ${shown} of ${all} groups. All records are listed under Show every row.`,
});
