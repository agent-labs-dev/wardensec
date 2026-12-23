import { type ActSpec, MINUTE } from "./spec.js";

export const A08: ActSpec = {
  id: "A08",
  title: "Your address",
  kind: "stack",
  // no function runs in this stack.
  purpose:
    "The zone Warden's names live in. Before the step summary, setup reads the name, the domain's public DNS and the cluster network with your own session, and refuses a cluster with no load-balancer controller before anything is built on it.",
  stack: {
    nameKey: "address",
    template: "address",
    region: "session",
    parameters: [
      { name: "InstallId", from: "installId" },
      { name: "ZoneName", from: "zone" },
      { name: "WhereDnsLives", from: "whereDnsLives" },
      { name: "ExistingZoneId", from: "addressExistingZoneId" },
    ],
  },
  needs: ["A01", "A02"],
  because: [
    "this step submits a template URL in your release bucket, and until the release is published there is no object there for AWS to read",
    "its InstallId is read from wardensec-base, which A02 creates and draws the install's one id into, so until A02 has run nothing can say which id the stack carries",
  ],
  optional: false,
  verifiedBy: "R1",
  typicalMs: 3 * MINUTE,
};
