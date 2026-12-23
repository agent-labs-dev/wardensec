import { NO_TRAIL_GROUP, NO_TRAIL_PLAN } from "../install/trail-group.js";

// The two trail alarms the hub stack renders when the trail log group lives in this account, by their alarm names.
export const TRAIL_ALARM_NAMES: readonly string[] = ["wardensec-unexpected-write", "wardensec-error-burst"];

type Committed = Readonly<Record<string, string>>;

/** Whether this plan installed without its trail alarms: no group, or a group outside this account. */
export function trailAlarmsSkipped(committed: Committed): boolean {
  return committed.TrailLogGroupName === NO_TRAIL_GROUP || committed.TrailLogGroupInAccount === "false";
}

/**
 * The plan words for a skipped trail, in compact and full form. One place words it, so the approval screen
 * and the detailed summary describe the same in-place change.
 */
export function trailAlarmPlanLines(committed: Committed, compact: boolean, trailNote?: string): string[] {
  if (!trailAlarmsSkipped(committed)) return [];
  const note = trailNote ?? NO_TRAIL_PLAN;
  const reason =
    compact && note === NO_TRAIL_PLAN
      ? "No trail to CloudWatch Logs. Setup skips two alarms."
      : `${note} The skipped alarms are ${TRAIL_ALARM_NAMES.join(" and ")}.`;
  return [
    `${reason} To add them later, send a CloudTrail trail to a CloudWatch Logs group in this account and Region. Have an administrator approve the group, then make a signed parameter update in Warden.`,
  ];
}
