// CloudWatch Logs reserves names beginning with "aws/". Customers cannot create this group.
export const NO_TRAIL_GROUP = "aws/wardensec-no-trail";
export const NO_TRAIL_PLAN =
  "No trail was found configured to deliver to CloudWatch Logs in this account and Region. Warden installs without its two trail alarms.";

/** The signed group is always a name. The reserved setup sentinel cannot have local alarms. */
export function validTrailGroup(group: unknown): group is string {
  return (
    typeof group === "string" &&
    (group === NO_TRAIL_GROUP || (/^[A-Za-z0-9_./#-]{1,58}$/.test(group) && !group.startsWith("aws/")))
  );
}

export function validTrailLocation(group: unknown, location: unknown): location is "true" | "false" {
  return validTrailGroup(group) && (location === "false" || (location === "true" && group !== NO_TRAIL_GROUP));
}
