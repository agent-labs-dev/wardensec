import { ADMIN_DOOR_ACTIONS } from "../../src/setup/doors.js";
import { type ActSpec, MINUTE } from "./spec.js";

// A06c connects the gate to the authority bucket.
export const A06c: ActSpec = {
  id: "A06c",
  title: "The install service learns the hub",
  kind: "local",
  purpose:
    "Sets the install service's authority bucket so it can see the first signature. On EKS it also sets the gate's node role and checks the role recorded in the administrator's base stack.",
  cardNotes: [
    "Warden reads the values from stack outputs and shows AWS's change list before execution.",
    "A change that would remove or replace a resource stops the step.",
    "After the first signature, the administrator's recovery path can set the gate's authority bucket alone.",
  ],
  modifies: [
    {
      logicalId: "AuthorityBucket",
      what: "wardensec-gate AuthorityBucket",
      from: "bootstrap value",
      to: "the hub's authority bucket",
      sentence: "Warden reads the bucket name from the hub stack.",
    },
    {
      logicalId: "NodeRoleArn",
      what: "wardensec-gate NodeRoleArn",
      from: "bootstrap value",
      to: "the cluster's node role",
      sentence: "This change applies on EKS.",
    },
  ],
  actions: [
    ["cloudformation", "DescribeEvents"],
    ["cloudformation", "SetStackPolicy"],
    ["ec2", "DescribeNetworkInterfaces"],
    ["lambda", "InvokeFunction"],
    ["s3", "GetObject"],
    ["s3", "HeadObject"],
    ["cloudformation", "DescribeStackResources"],
    ["cloudformation", "DescribeChangeSet"],
    ["cloudformation", "GetTemplate"],
    ...ADMIN_DOOR_ACTIONS,
  ],
  needs: ["A05", "A06"],
  because: [
    "the node role is the cluster stack's output, so the cluster has to exist",
    "the ledger bucket is the hub stack's output, so the hub has to exist",
  ],
  optional: false,
  verifiedBy: "R0d",
  typicalMs: 4 * MINUTE,
};
