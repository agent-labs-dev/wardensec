import { ECS_ONE_ACCOUNT_LINE } from "../../src/model/hosting-words.js";
import { ECS_DEFAULTED, ECS_OFF_DEFAULTED } from "./defaulted.js";
import { ECS_PARAMETERS } from "./hub.js";
import { type ActSpec, MINUTE } from "./spec.js";

// A05e: ECS hosting's A05. The install service plans stack wardensec-ecs with Workload=off, through the same plan and
// apply as every other stack act; the tasks come later, at A11e, from the same template.
export const A05e: ActSpec = {
  id: "A05e",
  title: "Warden's ECS network",
  kind: "stack",
  purpose:
    "Builds the network Warden runs in on ECS: its own VPC with private subnets in two zones, one NAT gateway only the egress proxy uses, private endpoints for image pulls, logs and task secrets, the security groups, the cluster wardensec, its log groups and the roles ECS starts the tasks with. No task runs yet.",
  stack: {
    nameKey: "runtime",
    template: "ecs",
    region: "session",
    parameters: ECS_PARAMETERS,
    fixed: { Workload: "off" },
    defaulted: { ...ECS_DEFAULTED, ...ECS_OFF_DEFAULTED },
  },
  cardNotes: [
    "The two zones are read from this region's subnets before you approve, and a later run keeps the ones the stack holds, since a subnet cannot move zone. The NAT gateway and the endpoints sit in the first zone only: if that zone fails, the console and the scans stop until it returns.",
    "Once A11e has started the tasks, run A11e again rather than this step: this step's Workload=off would remove them, and the change list check stops it before anything executes.",
    "After the first signature this release cannot change the ECS stack in place: the install service signs no change to it, so a different footprint or a repaired rollout needs `warden uninstall` and a fresh install.",
    ECS_ONE_ACCOUNT_LINE,
  ],
  needs: ["A01", "A02"],
  because: [
    "this step submits a template URL in your release bucket, and until the release is published there is no object there for AWS to read",
    "its InstallId is read from wardensec-base, which A02 creates and draws the install's one id into, and its S3 prefix list is the one A02 read into the install service's stack",
  ],
  optional: false,
  verifiedBy: "R9",
  // The NAT gateway is about two minutes and the four interface endpoints about three.
  typicalMs: 8 * MINUTE,
};
