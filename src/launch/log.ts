import { type ObsLine, obsLine } from "../obs/line.js";

// The launch helper's log: one JSON line per event on stdout, which Lambda sends to the function's log group.
export type LaunchLog = ObsLine;

// What a FAILED response came from: a check's refusal sentence, an AWS call the helper's role could not make, an error
// nothing expected, or a response CloudFormation would not accept.
export const LAUNCH_FAILURES = Object.freeze(["refusal", "aws", "unexpected", "unformed"] as const);
export type LaunchFailure = (typeof LAUNCH_FAILURES)[number];

export function launchLog(write?: (line: string) => void): LaunchLog {
  return write === undefined ? obsLine({ component: "helper" }) : obsLine({ component: "helper", write });
}
