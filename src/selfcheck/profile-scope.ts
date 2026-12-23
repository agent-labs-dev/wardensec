import type { RunProfile } from "../model/profile.js";
import type { SelfCode } from "../rules/selfcodes.js";
import type { SelfCheckReceipt } from "./receipt.js";

// The self-check receipts a profile does not make, each with why; their signals are never dropped. The hourly check reads no cluster (model/profile.ts
// LOG_PROFILE_COLLECTORS), so a check over the scanner's own Kubernetes objects is the daily run's alone: on the hourly
// check it is not applicable, never "unobserved", which would hide a check that really could not read.
export const NOT_ON_PROFILE: Readonly<Record<RunProfile, Readonly<Partial<Record<SelfCode, string>>>>> = {
  full: {},
  log: {
    CONSOLE_EDGE_BINDING: "who is bound to the console's target groups is read from the cluster, by the daily run",
    // Its other half, the egress probe's direct route out, runs on every profile and files its signal hourly too.
    SELF_DRIFT: "the scan CronJob's declared image is read from the cluster, by the daily run",
    TICK_SCHEDULE_UNEXPECTED: "the scan CronJob's schedule is read from the cluster, by the daily run",
    PROXY_ALLOWLIST_DRIFT: "the egress proxy's ConfigMaps are read from the cluster, by the daily run",
  },
};

export function onProfile(profile: RunProfile, code: string): boolean {
  return !Object.hasOwn(NOT_ON_PROFILE[profile], code);
}

/** The receipts of the checks this profile runs, and the codes it leaves to another profile. */
export function profileReceipts(
  profile: RunProfile,
  receipts: readonly SelfCheckReceipt[],
): { receipts: SelfCheckReceipt[]; not_on_profile: SelfCode[] } {
  return {
    receipts: receipts.filter((r) => onProfile(profile, r.code)),
    not_on_profile: Object.keys(NOT_ON_PROFILE[profile]).sort() as SelfCode[],
  };
}
