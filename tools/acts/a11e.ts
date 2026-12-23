import {
  ECS_ADMISSION_LINE,
  ECS_AUDIT_LINE,
  ECS_DECOY_LINE,
  ECS_KUBERNETES_LINE,
  ECS_NETWORK_LINE,
  ECS_PREVIEW_LINE,
  ECS_SCAN_LINE,
  ECS_ZONE_LINE,
} from "../../src/model/hosting-words.js";
import { ECS_DEFAULTED, ECS_RENDERED } from "./defaulted.js";
import { ECS_PARAMETERS } from "./hub.js";
import { type ActSpec, MINUTE } from "./spec.js";

// A11e: ECS hosting's A11. The same stack as A05e, planned again with Workload=on: the five task definitions, the
// console, egress, preview and lane services and the 5-minute scan schedule.
export const A11e: ActSpec = {
  id: "A11e",
  title: "Start Warden on ECS",
  kind: "stack",
  purpose:
    "Starts Warden on Fargate: the console behind the console endpoint, the egress proxy, the live events reader, a rule preview worker and a scan every 5 minutes. Each task runs the release image by digest as a nonroot user with a read-only root and no shell access. Once R11 reads it done, the install service's bootstrap window closes the same way as on EKS.",
  stack: {
    nameKey: "runtime",
    template: "ecs",
    region: "session",
    parameters: ECS_PARAMETERS,
    fixed: { Workload: "on" },
    defaulted: ECS_DEFAULTED,
    rendered: ECS_RENDERED,
    // The network, endpoints and NAT gateway are A05e's bill; this card prices the tasks it starts.
    pricedBy: "A05e",
  },
  cardNotes: [
    "The install service fills in the image digest, the three config documents the tasks read and the console's first sign-in values on its own plan, from the verified release and the console endpoint stack; this step sends none of them.",
    ECS_ADMISSION_LINE,
    `${ECS_NETWORK_LINE} ${ECS_AUDIT_LINE} ${ECS_DECOY_LINE}`,
    `${ECS_KUBERNETES_LINE} ${ECS_ZONE_LINE} ${ECS_PREVIEW_LINE} ${ECS_SCAN_LINE}`,
  ],
  actions: [
    ["eks", "ListAddons"],
    ["eks", "ListNodegroups"],
  ],
  needs: ["A01", "A02", "A05e", "A06", "A07", "A10b"],
  because: [
    "this step submits a template URL in your release bucket, and until the release is published there is no object there for AWS to read",
    "its InstallId is read from wardensec-base, which A02 creates and draws the install's one id into",
    "the tasks run in the network, cluster and log groups A05e made, and start with the execution roles it made",
    "the scanner, the live events reader and the console run as the hub's read-only and console roles, which the hub stack makes",
    "the global watchers are in place before anything of Warden's runs",
    "the console tasks register in the console endpoint stack's target group, so the console endpoint has to exist",
  ],
  optional: false,
  verifiedBy: "R11",
  // Five task definitions and four services, each waited on until steady.
  typicalMs: 10 * MINUTE,
};
