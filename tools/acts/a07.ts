import { DEPLOY_ROLE_RENDERED, GLOBAL_DEFAULTED } from "./defaulted.js";
import { type ActSpec, MINUTE } from "./spec.js";

export const A07: ActSpec = {
  id: "A07",
  title: "The global watchers",
  kind: "stack",
  purpose: "The watchers that can only live in us-east-1, because that is where the events they watch are raised.",
  stack: {
    nameKey: "hubGlobal",
    template: "hub-global",
    region: "global",
    parameters: [
      { name: "EdgeZoneIds", from: "globalWatcherZones" },
      { name: "HubRegion", from: "auditHubRegion" },
      { name: "PagerEndpoint", from: "alertEmail" },
    ],
    rendered: DEPLOY_ROLE_RENDERED,
    defaulted: GLOBAL_DEFAULTED,
  },
  needs: ["A01", "A06"],
  because: [
    "this step submits a template URL in your release bucket, and until the release is published there is no object there for AWS to read",
    "the global watchers point at the hub's topic and log group, which the hub stack creates",
  ],
  optional: false,
  verifiedBy: "R6",
  typicalMs: 2 * MINUTE,
};
