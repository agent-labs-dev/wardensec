import { type ActSpec, MINUTE } from "./spec.js";

export const A11b: ActSpec = {
  id: "A11b",
  title: "Slack notifications",
  kind: "handoff",
  purpose:
    "A Slack incoming-webhook address, which an approver adds in the console as a channel by a signed change. Optional: the console reads every run either way.",
  who: "whoever can create an incoming webhook in your Slack workspace, then an approver in the console's Settings › Alerts. This page never sees the address.",
  needs: ["A11"],
  because: ["a channel is added in the console, which serves once the scanner and the console are deployed"],
  // console-only is a supported configuration.
  optional: true,
  verifiedBy: "R10",
  typicalMs: 10 * MINUTE,
};
