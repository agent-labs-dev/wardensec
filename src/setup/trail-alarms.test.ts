import { describe, expect, it } from "vitest";
import { NO_TRAIL_GROUP } from "../install/trail-group.js";
import { trailAlarmPlanLines, trailAlarmsSkipped } from "./trail-alarms.js";

const GROUP = "/aws/cloudtrail/example-org";
const SKIPPED = { TrailLogGroupName: NO_TRAIL_GROUP, TrailLogGroupInAccount: "false" };

describe("the skipped trail alarms and their honest words", () => {
  it.each([
    [{ TrailLogGroupName: NO_TRAIL_GROUP, TrailLogGroupInAccount: "true" }, true],
    [{ TrailLogGroupName: GROUP, TrailLogGroupInAccount: "false" }, true],
    [{ TrailLogGroupName: GROUP, TrailLogGroupInAccount: "true" }, false],
  ])("reads skipped from either trail value alone", (committed, want) => {
    expect(trailAlarmsSkipped(committed)).toBe(want);
  });

  it("explains the signed update, in either form, and says nothing when alarms are planned", () => {
    const compact = trailAlarmPlanLines(SKIPPED, true).join(" ");
    expect(compact).toContain("No trail to CloudWatch Logs.");
    expect(compact).toContain("send a CloudTrail trail to a CloudWatch Logs group in this account and Region");
    expect(compact).toContain("signed parameter update");
    expect(compact).not.toContain("new approved");
    expect(compact).not.toContain("new install");
    const full = trailAlarmPlanLines(SKIPPED, false, "The trail is managed elsewhere.").join(" ");
    expect(full).toContain("The trail is managed elsewhere.");
    expect(full).toContain("wardensec-unexpected-write and wardensec-error-burst");
    expect(full).toContain("signed parameter update");
    expect(full).not.toContain("new approved");
    expect(trailAlarmPlanLines({ TrailLogGroupName: GROUP, TrailLogGroupInAccount: "true" }, false)).toEqual([]);
  });
});
